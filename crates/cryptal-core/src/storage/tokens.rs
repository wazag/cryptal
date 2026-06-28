use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{hash_token, random_token, token_sha256, verify_token_hash};
use crate::domain::{AccessTokenMeta, AccessTokenMint, Capability, Identity};
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

/// Row type fetched when scanning tokens for verification (with scope).
type TokenRow = (String, String, Vec<u8>, String, Option<i64>);
/// Row type fetched when scanning tokens for verification (without scope).
type TokenRowNoScope = (String, String, Vec<u8>, Option<i64>);

impl Storage {
    pub fn mint_token(
        &self,
        identity_id: &str,
        scope: &[Capability],
        expires_at: Option<i64>,
        actor_id: Option<&str>,
    ) -> Result<AccessTokenMint> {
        if scope.is_empty() {
            return Err(CoreError::Invalid("token scope cannot be empty".into()));
        }
        // Verify identity exists up-front so we return NotFound rather than
        // surfacing a FK violation later.
        self.get_identity(identity_id)?;

        let id = Ulid::new().to_string();
        let plaintext = random_token();
        let phc = hash_token(&plaintext)?;
        let sha = token_sha256(&plaintext);
        let now = now_ms();
        let scope_strings: Vec<String> = scope.iter().map(|c| c.as_string()).collect();
        let scope_json = serde_json::to_string(&scope_strings)
            .map_err(|e| CoreError::Invalid(format!("scope serialize: {e}")))?;

        self.with_tx(|c| {
            c.execute(
                "INSERT INTO access_token
                   (id, identity_id, token_hash, scope, expires_at, created_at, last_used_at,
                    token_sha256)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
                params![
                    id,
                    identity_id,
                    phc.as_bytes(),
                    scope_json,
                    expires_at,
                    now,
                    sha
                ],
            )?;
            self.record_event(
                c,
                actor_id,
                "token:mint",
                None,
                None,
                &format!("tokens/{id}"),
                serde_json::json!({
                    "scope": scope_strings,
                    "expires_at": expires_at,
                }),
            )?;
            Ok(())
        })?;

        Ok(AccessTokenMint {
            token: plaintext,
            meta: AccessTokenMeta {
                id,
                identity_id: identity_id.into(),
                scope: scope_strings,
                expires_at,
                created_at: now,
                last_used_at: None,
            },
        })
    }

    pub fn list_tokens_for_identity(&self, identity_id: &str) -> Result<Vec<AccessTokenMeta>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, scope, expires_at, created_at, last_used_at
                   FROM access_token
                  WHERE identity_id = ?1
                  ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map(params![identity_id], |r| {
                    let scope_json: String = r.get(2)?;
                    let scope: Vec<String> = serde_json::from_str(&scope_json).map_err(|_| {
                        rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Text,
                            Box::new(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "scope column is not valid JSON",
                            )),
                        )
                    })?;
                    Ok(AccessTokenMeta {
                        id: r.get(0)?,
                        identity_id: r.get(1)?,
                        scope,
                        expires_at: r.get(3)?,
                        created_at: r.get(4)?,
                        last_used_at: r.get(5)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn revoke_token(&self, token_id: &str, actor_id: Option<&str>) -> Result<()> {
        self.with_tx(|c| {
            let changed = c.execute("DELETE FROM access_token WHERE id = ?1", params![token_id])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("access_token:{token_id}")));
            }
            self.record_event(
                c,
                actor_id,
                "token:revoke",
                None,
                None,
                &format!("tokens/{token_id}"),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }

    /// Resolve a plaintext token to its owning Identity. Returns NotFound for
    /// any non-positive outcome (malformed prefix, hash miss, expired token,
    /// revoked / deleted row). Updates `last_used_at` on the matched row on
    /// success — best-effort, errors there are ignored. Not exposed via HTTP.
    pub fn verify_token(&self, plaintext: &str) -> Result<Identity> {
        if !plaintext.starts_with("cryp_") {
            return Err(CoreError::NotFound("access_token:malformed".into()));
        }
        let now = now_ms();
        let sha = token_sha256(plaintext);

        // ── Fast path: index lookup on token_sha256 (new rows) ───────────────
        let fast_rows: Vec<TokenRowNoScope> = self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, token_hash, expires_at
                   FROM access_token
                  WHERE token_sha256 = ?1",
            )?;
            stmt.query_map(params![sha], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(CoreError::Storage)
        })?;

        for (token_id, identity_id, phc_bytes, expires_at) in fast_rows {
            let Ok(phc_str) = std::str::from_utf8(&phc_bytes) else {
                continue;
            };
            if !verify_token_hash(plaintext, phc_str) {
                continue;
            }
            if let Some(exp) = expires_at
                && exp < now
            {
                return Err(CoreError::NotFound("access_token:expired".into()));
            }
            let _ = self.with_conn(|c| {
                c.execute(
                    "UPDATE access_token SET last_used_at = ?1 WHERE id = ?2",
                    params![now, token_id],
                )?;
                Ok(())
            });
            return self.get_identity(&identity_id);
        }

        // ── Fallback path: scan legacy rows that have no sha256 yet ──────────
        let legacy_rows: Vec<TokenRowNoScope> = self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, token_hash, expires_at
                   FROM access_token
                  WHERE token_sha256 IS NULL
                  LIMIT 1000",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(CoreError::Storage)
        })?;

        for (token_id, identity_id, phc_bytes, expires_at) in legacy_rows {
            let Ok(phc_str) = std::str::from_utf8(&phc_bytes) else {
                continue;
            };
            if !verify_token_hash(plaintext, phc_str) {
                continue;
            }
            if let Some(exp) = expires_at
                && exp < now
            {
                return Err(CoreError::NotFound("access_token:expired".into()));
            }
            // Opportunistically backfill token_sha256 so future verifies use the fast path.
            let _ = self.with_conn(|c| {
                c.execute(
                    "UPDATE access_token SET last_used_at = ?1, token_sha256 = ?2 WHERE id = ?3",
                    params![now, sha, token_id],
                )?;
                Ok(())
            });
            return self.get_identity(&identity_id);
        }
        Err(CoreError::NotFound("access_token:not_found".into()))
    }

    /// Like `verify_token` but also returns the matched token's scope strings.
    pub fn verify_token_with_scopes(
        &self,
        plaintext: &str,
    ) -> Result<(crate::domain::Identity, Vec<String>)> {
        if !plaintext.starts_with("cryp_") {
            return Err(CoreError::NotFound("access_token:malformed".into()));
        }
        let now = now_ms();
        let sha = token_sha256(plaintext);

        // ── Fast path: index lookup on token_sha256 (new rows) ───────────────
        let fast_rows: Vec<TokenRow> = self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, token_hash, scope, expires_at
                   FROM access_token
                  WHERE token_sha256 = ?1",
            )?;
            stmt.query_map(params![sha], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(CoreError::Storage)
        })?;

        for (token_id, identity_id, phc_bytes, scope_json, expires_at) in fast_rows {
            let Ok(phc_str) = std::str::from_utf8(&phc_bytes) else {
                continue;
            };
            if !crate::crypto::verify_token_hash(plaintext, phc_str) {
                continue;
            }
            if let Some(exp) = expires_at
                && exp < now
            {
                return Err(CoreError::NotFound("access_token:expired".into()));
            }
            let _ = self.with_conn(|c| {
                c.execute(
                    "UPDATE access_token SET last_used_at = ?1 WHERE id = ?2",
                    params![now, token_id],
                )?;
                Ok(())
            });
            let scopes: Vec<String> = serde_json::from_str(&scope_json).map_err(|_| {
                CoreError::Invalid(format!("corrupt scope JSON for token {token_id}"))
            })?;
            let identity = self.get_identity(&identity_id)?;
            return Ok((identity, scopes));
        }

        // ── Fallback path: scan legacy rows that have no sha256 yet ──────────
        let legacy_rows: Vec<TokenRow> = self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, token_hash, scope, expires_at
                   FROM access_token
                  WHERE token_sha256 IS NULL
                  LIMIT 1000",
            )?;
            stmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(CoreError::Storage)
        })?;

        for (token_id, identity_id, phc_bytes, scope_json, expires_at) in legacy_rows {
            let Ok(phc_str) = std::str::from_utf8(&phc_bytes) else {
                continue;
            };
            if !crate::crypto::verify_token_hash(plaintext, phc_str) {
                continue;
            }
            if let Some(exp) = expires_at
                && exp < now
            {
                return Err(CoreError::NotFound("access_token:expired".into()));
            }
            // Opportunistically backfill token_sha256 so future verifies use the fast path.
            let _ = self.with_conn(|c| {
                c.execute(
                    "UPDATE access_token SET last_used_at = ?1, token_sha256 = ?2 WHERE id = ?3",
                    params![now, sha, token_id],
                )?;
                Ok(())
            });
            let scopes: Vec<String> = serde_json::from_str(&scope_json).map_err(|_| {
                CoreError::Invalid(format!("corrupt scope JSON for token {token_id}"))
            })?;
            let identity = self.get_identity(&identity_id)?;
            return Ok((identity, scopes));
        }
        Err(CoreError::NotFound("access_token:not_found".into()))
    }
}
