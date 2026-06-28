use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{Aead256, NONCE_LEN, aad_dynamic_config};
use crate::error::CoreError;
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

// ── Options structs ────────────────────────────────────────────────────────────

/// Options for [`Storage::put_provider_config`].
///
/// The `connection_json` field contains a sealed DSN and is redacted in `Debug` output.
#[derive(Clone)]
pub struct PutProviderConfigOptions<'a> {
    /// Human-readable name for this provider (unique per project).
    pub name: &'a str,
    /// Provider kind (e.g. `"postgres"`).
    pub kind: &'a str,
    /// Default TTL in seconds for leases issued by this provider.
    pub default_ttl_secs: i64,
    /// Raw JSON bytes for the connection configuration (will be AEAD-sealed at rest).
    pub connection_json: &'a [u8],
    /// SQL template used to create ephemeral credentials.
    pub creation_sql: &'a str,
    /// SQL template used to revoke ephemeral credentials.
    pub revocation_sql: &'a str,
    /// Identity id of the actor performing the write (for audit).
    pub actor_id: Option<&'a str>,
}

impl std::fmt::Debug for PutProviderConfigOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PutProviderConfigOptions")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("default_ttl_secs", &self.default_ttl_secs)
            .field(
                "connection_json",
                &format_args!("<{} bytes redacted>", self.connection_json.len()),
            )
            .field("creation_sql", &self.creation_sql)
            .field("revocation_sql", &self.revocation_sql)
            .field("actor_id", &self.actor_id)
            .finish()
    }
}

// ── Public structs ─────────────────────────────────────────────────────────────

/// A registered dynamic-secret provider config (sealed_connection is NOT included).
#[derive(Debug, Clone)]
pub struct DynamicProviderConfig {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub kind: String,
    pub default_ttl_secs: i64,
    pub creation_sql: String,
    pub revocation_sql: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// One issued credential (password is NEVER stored or included here).
#[derive(Debug, Clone)]
pub struct DynamicLease {
    pub id: String,
    pub config_id: String,
    pub project_id: String,
    pub username: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub revoke_error: Option<String>,
}

// ── impl Storage ───────────────────────────────────────────────────────────────

impl Storage {
    /// Create or replace a provider config; seals `opts.connection_json` under the project DEK.
    ///
    /// If a config with the same (project_id, name) already exists, reuses its id and
    /// re-seals the connection under that stable id's AAD, then UPDATEs the row.
    /// Otherwise INSERTs a new row with a fresh ulid.
    ///
    /// Audit action: `dynamic:config-put` (metadata: name, kind — NO dsn).
    pub fn put_provider_config(
        &self,
        project_slug: &str,
        opts: PutProviderConfigOptions<'_>,
    ) -> Result<DynamicProviderConfig> {
        let PutProviderConfigOptions {
            name,
            kind,
            default_ttl_secs,
            connection_json,
            creation_sql,
            revocation_sql,
            actor_id,
        } = opts;
        let project_id = self.lookup_project_id(project_slug)?;
        let pdk = {
            let kms = self.kms_key();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();

        self.with_tx(|c| {
            // Check if a row with (project_id, name) already exists to reuse its id.
            let existing_id: Option<String> = c
                .query_row(
                    "SELECT id FROM dynamic_provider_config
                      WHERE project_id = ?1 AND name = ?2",
                    params![project_id, name],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;

            let (config_id, created_at) = match &existing_id {
                Some(id) => {
                    // Reuse stable id; retrieve original created_at.
                    let orig_created_at: i64 = c.query_row(
                        "SELECT created_at FROM dynamic_provider_config WHERE id = ?1",
                        params![id],
                        |r| r.get(0),
                    )?;
                    (id.clone(), orig_created_at)
                }
                None => (Ulid::new().to_string(), now),
            };

            // Seal connection_json under the (stable) config id's AAD.
            let aad = aad_dynamic_config(&config_id);
            let (ct, nonce) = aead.seal(connection_json, &aad)?;
            // Store as nonce || ct (same convention as wrap_key).
            let mut sealed = Vec::with_capacity(NONCE_LEN + ct.len());
            sealed.extend_from_slice(&nonce);
            sealed.extend_from_slice(&ct);

            if existing_id.is_some() {
                c.execute(
                    "UPDATE dynamic_provider_config
                        SET kind = ?1, default_ttl_secs = ?2, sealed_connection = ?3,
                            creation_sql = ?4, revocation_sql = ?5, updated_at = ?6
                      WHERE id = ?7",
                    params![
                        kind,
                        default_ttl_secs,
                        sealed,
                        creation_sql,
                        revocation_sql,
                        now,
                        config_id
                    ],
                )?;
            } else {
                c.execute(
                    "INSERT INTO dynamic_provider_config
                       (id, project_id, name, kind, default_ttl_secs, sealed_connection,
                        creation_sql, revocation_sql, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![
                        config_id,
                        project_id,
                        name,
                        kind,
                        default_ttl_secs,
                        sealed,
                        creation_sql,
                        revocation_sql,
                        now,
                    ],
                )?;
            }

            self.record_event(
                c,
                actor_id,
                "dynamic:config-put",
                Some(&project_id),
                None,
                &format!("projects/{project_slug}/dynamic-secrets/providers/{name}"),
                serde_json::json!({"name": name, "kind": kind}),
            )?;

            Ok(DynamicProviderConfig {
                id: config_id,
                project_id,
                name: name.to_string(),
                kind: kind.to_string(),
                default_ttl_secs,
                creation_sql: creation_sql.to_string(),
                revocation_sql: revocation_sql.to_string(),
                created_at,
                updated_at: now,
            })
        })
    }

    pub fn list_provider_configs(&self, project_slug: &str) -> Result<Vec<DynamicProviderConfig>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, project_id, name, kind, default_ttl_secs,
                        creation_sql, revocation_sql, created_at, updated_at
                   FROM dynamic_provider_config
                  WHERE project_id = ?1
                  ORDER BY name",
            )?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(DynamicProviderConfig {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(3)?,
                        default_ttl_secs: r.get(4)?,
                        creation_sql: r.get(5)?,
                        revocation_sql: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn get_provider_config(
        &self,
        project_slug: &str,
        name: &str,
    ) -> Result<DynamicProviderConfig> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, name, kind, default_ttl_secs,
                        creation_sql, revocation_sql, created_at, updated_at
                   FROM dynamic_provider_config
                  WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
                |r| {
                    Ok(DynamicProviderConfig {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(3)?,
                        default_ttl_secs: r.get(4)?,
                        creation_sql: r.get(5)?,
                        revocation_sql: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("dynamic_provider_config:{project_slug}/{name}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn get_provider_config_by_id(&self, config_id: &str) -> Result<DynamicProviderConfig> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, name, kind, default_ttl_secs,
                        creation_sql, revocation_sql, created_at, updated_at
                   FROM dynamic_provider_config
                  WHERE id = ?1",
                params![config_id],
                |r| {
                    Ok(DynamicProviderConfig {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(3)?,
                        default_ttl_secs: r.get(4)?,
                        creation_sql: r.get(5)?,
                        revocation_sql: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("dynamic_provider_config:{config_id}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn delete_provider_config(
        &self,
        project_slug: &str,
        name: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_tx(|c| {
            let changed = c.execute(
                "DELETE FROM dynamic_provider_config WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "dynamic_provider_config:{project_slug}/{name}"
                )));
            }
            self.record_event(
                c,
                actor_id,
                "dynamic:config-delete",
                Some(&project_id),
                None,
                &format!("projects/{project_slug}/dynamic-secrets/providers/{name}"),
                serde_json::json!({"name": name}),
            )?;
            Ok(())
        })
    }

    /// Decrypt and return the connection JSON bytes for a config (by id). Daemon-only use.
    pub fn open_provider_connection(&self, config_id: &str) -> Result<Vec<u8>> {
        // Load the row and project_id.
        let (project_id, sealed_connection): (String, Vec<u8>) = self.with_conn(|c| {
            c.query_row(
                "SELECT project_id, sealed_connection
                   FROM dynamic_provider_config WHERE id = ?1",
                params![config_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("dynamic_provider_config:{config_id}"))
                }
                other => CoreError::Storage(other),
            })
        })?;

        // Load the project DEK.
        let pdk = {
            let kms = self.kms_key();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        // Unseal: nonce || ct convention.
        if sealed_connection.len() < NONCE_LEN {
            return Err(CoreError::Crypto("sealed_connection blob too short".into()));
        }
        let (nonce, ct) = sealed_connection.split_at(NONCE_LEN);
        let aad = aad_dynamic_config(config_id);
        aead.open(ct, nonce, &aad)
    }

    /// Record a freshly-issued lease (password is NOT passed in — never stored).
    ///
    /// Audit action: `dynamic:lease-issue` (metadata: username, config_id — NO password).
    pub fn record_lease(
        &self,
        config_id: &str,
        project_id: &str,
        username: &str,
        created_at: i64,
        expires_at: i64,
        actor_id: Option<&str>,
    ) -> Result<DynamicLease> {
        let id = Ulid::new().to_string();
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO dynamic_lease
                   (id, config_id, project_id, username, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, config_id, project_id, username, created_at, expires_at],
            )?;
            self.record_event(
                c,
                actor_id,
                "dynamic:lease-issue",
                Some(project_id),
                None,
                &format!("dynamic-secrets/leases/{id}"),
                serde_json::json!({"username": username, "config_id": config_id}),
            )?;
            Ok(DynamicLease {
                id,
                config_id: config_id.to_string(),
                project_id: project_id.to_string(),
                username: username.to_string(),
                created_at,
                expires_at,
                revoked_at: None,
                revoke_error: None,
            })
        })
    }

    pub fn list_leases(
        &self,
        project_slug: &str,
        include_revoked: bool,
    ) -> Result<Vec<DynamicLease>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let sql = if include_revoked {
                "SELECT id, config_id, project_id, username, created_at, expires_at,
                        revoked_at, revoke_error
                   FROM dynamic_lease
                  WHERE project_id = ?1
                  ORDER BY created_at DESC"
            } else {
                "SELECT id, config_id, project_id, username, created_at, expires_at,
                        revoked_at, revoke_error
                   FROM dynamic_lease
                  WHERE project_id = ?1 AND revoked_at IS NULL
                  ORDER BY created_at DESC"
            };
            let mut stmt = c.prepare(sql)?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(DynamicLease {
                        id: r.get(0)?,
                        config_id: r.get(1)?,
                        project_id: r.get(2)?,
                        username: r.get(3)?,
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                        revoked_at: r.get(6)?,
                        revoke_error: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn get_lease(&self, lease_id: &str) -> Result<DynamicLease> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, config_id, project_id, username, created_at, expires_at,
                        revoked_at, revoke_error
                   FROM dynamic_lease WHERE id = ?1",
                params![lease_id],
                |r| {
                    Ok(DynamicLease {
                        id: r.get(0)?,
                        config_id: r.get(1)?,
                        project_id: r.get(2)?,
                        username: r.get(3)?,
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                        revoked_at: r.get(6)?,
                        revoke_error: r.get(7)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("dynamic_lease:{lease_id}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    /// Active leases past `expires_at` (revoked_at IS NULL AND expires_at <= now). For the sweeper.
    pub fn list_expired_unrevoked_leases(&self, now: i64, limit: u32) -> Result<Vec<DynamicLease>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, config_id, project_id, username, created_at, expires_at,
                        revoked_at, revoke_error
                   FROM dynamic_lease
                  WHERE revoked_at IS NULL AND expires_at <= ?1
                  ORDER BY expires_at
                  LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![now, limit], |r| {
                    Ok(DynamicLease {
                        id: r.get(0)?,
                        config_id: r.get(1)?,
                        project_id: r.get(2)?,
                        username: r.get(3)?,
                        created_at: r.get(4)?,
                        expires_at: r.get(5)?,
                        revoked_at: r.get(6)?,
                        revoke_error: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Mark a lease revoked (sets revoked_at). Audit: `dynamic:lease-revoke`.
    ///
    /// Idempotent: if the lease is already revoked (`revoked_at IS NOT NULL`),
    /// returns `Ok(())` without emitting a duplicate audit event.
    pub fn mark_lease_revoked(
        &self,
        lease_id: &str,
        revoked_at: i64,
        actor_id: Option<&str>,
    ) -> Result<()> {
        self.with_tx(|c| {
            // Load project_id for audit. Returns NotFound if the lease doesn't exist.
            let project_id: String = c
                .query_row(
                    "SELECT project_id FROM dynamic_lease WHERE id = ?1",
                    params![lease_id],
                    |r| r.get::<_, String>(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("dynamic_lease:{lease_id}"))
                    }
                    other => CoreError::Storage(other),
                })?;

            // Only update rows that haven't been revoked yet (idempotent).
            let changed = c.execute(
                "UPDATE dynamic_lease SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![revoked_at, lease_id],
            )?;

            // If changed == 0 the lease was already revoked — no duplicate audit.
            if changed == 0 {
                return Ok(());
            }

            self.record_event(
                c,
                actor_id,
                "dynamic:lease-revoke",
                Some(&project_id),
                None,
                &format!("dynamic-secrets/leases/{lease_id}"),
                serde_json::json!({"lease_id": lease_id}),
            )?;
            Ok(())
        })
    }

    /// Set revoke_error on a lease (leaves revoked_at NULL — lease is retried next sweep).
    pub fn mark_lease_revoke_error(&self, lease_id: &str, error: &str) -> Result<()> {
        self.with_tx(|c| {
            let changed = c.execute(
                "UPDATE dynamic_lease SET revoke_error = ?1 WHERE id = ?2",
                params![error, lease_id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("dynamic_lease:{lease_id}")));
            }
            Ok(())
        })
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Key32;
    use tempfile::tempdir;

    /// Open a fresh Storage with one project ("acme") already created.
    fn open_storage_with_project() -> (Storage, String) {
        let dir = tempdir().unwrap();
        let rk = Key32::random();
        let storage = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
        let project = storage.create_project("acme", "Acme Corp", None).unwrap();
        (storage, project.id)
    }

    const CONN_JSON: &[u8] = br#"{"dsn":"postgres://admin:s3cr3t@localhost/db"}"#;
    const CREATE_SQL: &str = "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}';";
    const REVOKE_SQL: &str = "DROP ROLE IF EXISTS \"{{username}}\";";

    fn put_config(storage: &Storage) -> DynamicProviderConfig {
        storage
            .put_provider_config(
                "acme",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 3600,
                    connection_json: CONN_JSON,
                    creation_sql: CREATE_SQL,
                    revocation_sql: REVOKE_SQL,
                    actor_id: Some("operator"),
                },
            )
            .unwrap()
    }

    // ── config put/get round-trip ────────────────────────────────────────────

    #[test]
    fn put_and_get_config_round_trip() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);

        assert!(!cfg.id.is_empty());
        assert_eq!(cfg.project_id, project_id);
        assert_eq!(cfg.name, "primary");
        assert_eq!(cfg.kind, "postgres");
        assert_eq!(cfg.default_ttl_secs, 3600);
        assert_eq!(cfg.creation_sql, CREATE_SQL);
        assert_eq!(cfg.revocation_sql, REVOKE_SQL);

        let fetched = storage.get_provider_config("acme", "primary").unwrap();
        assert_eq!(fetched.id, cfg.id);
        assert_eq!(fetched.name, cfg.name);
        assert_eq!(fetched.kind, cfg.kind);
    }

    #[test]
    fn list_provider_configs_returns_it() {
        let (storage, _) = open_storage_with_project();
        put_config(&storage);

        let configs = storage.list_provider_configs("acme").unwrap();
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].name, "primary");
    }

    #[test]
    fn get_config_not_found() {
        let (storage, _) = open_storage_with_project();
        let err = storage
            .get_provider_config("acme", "nonexistent")
            .unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    // ── open_provider_connection round-trip ──────────────────────────────────

    #[test]
    fn open_provider_connection_returns_exact_bytes() {
        let (storage, _) = open_storage_with_project();
        let cfg = put_config(&storage);

        let decrypted = storage.open_provider_connection(&cfg.id).unwrap();
        assert_eq!(decrypted, CONN_JSON);
    }

    // ── upsert: same name twice → stable id, re-seal still decrypts ─────────

    #[test]
    fn put_same_name_twice_updates_stable_id() {
        let (storage, _) = open_storage_with_project();
        let cfg1 = put_config(&storage);

        let new_json = br#"{"dsn":"postgres://admin:newpassword@localhost/db"}"#;
        let cfg2 = storage
            .put_provider_config(
                "acme",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 7200,
                    connection_json: new_json,
                    creation_sql: CREATE_SQL,
                    revocation_sql: REVOKE_SQL,
                    actor_id: Some("operator"),
                },
            )
            .unwrap();

        // Same stable id.
        assert_eq!(cfg1.id, cfg2.id);
        // TTL updated.
        assert_eq!(cfg2.default_ttl_secs, 7200);

        // Only one row in the DB.
        let configs = storage.list_provider_configs("acme").unwrap();
        assert_eq!(configs.len(), 1);

        // Re-seal still decrypts to the new connection JSON.
        let decrypted = storage.open_provider_connection(&cfg2.id).unwrap();
        assert_eq!(decrypted, new_json.as_ref());
    }

    // ── delete ───────────────────────────────────────────────────────────────

    #[test]
    fn delete_provider_config_removes_it() {
        let (storage, _) = open_storage_with_project();
        put_config(&storage);

        storage
            .delete_provider_config("acme", "primary", Some("operator"))
            .unwrap();

        let err = storage.get_provider_config("acme", "primary").unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    #[test]
    fn delete_nonexistent_config_returns_not_found() {
        let (storage, _) = open_storage_with_project();
        let err = storage
            .delete_provider_config("acme", "ghost", Some("operator"))
            .unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    // ── record_lease + list_leases + get_lease ───────────────────────────────

    fn seed_lease(storage: &Storage, project_id: &str, config_id: &str) -> DynamicLease {
        let now = now_ms();
        storage
            .record_lease(
                config_id,
                project_id,
                "cryptal_testuser",
                now,
                now + 3_600_000,
                Some("actor"),
            )
            .unwrap()
    }

    #[test]
    fn record_lease_and_get_lease() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let lease = seed_lease(&storage, &project_id, &cfg.id);

        assert!(!lease.id.is_empty());
        assert_eq!(lease.config_id, cfg.id);
        assert_eq!(lease.project_id, project_id);
        assert_eq!(lease.username, "cryptal_testuser");
        assert!(lease.revoked_at.is_none());
        assert!(lease.revoke_error.is_none());

        let fetched = storage.get_lease(&lease.id).unwrap();
        assert_eq!(fetched.id, lease.id);
        assert_eq!(fetched.username, lease.username);
    }

    #[test]
    fn list_leases_include_revoked_false_excludes_revoked() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let active = seed_lease(&storage, &project_id, &cfg.id);
        let to_revoke = seed_lease(&storage, &project_id, &cfg.id);

        storage
            .mark_lease_revoked(&to_revoke.id, now_ms(), None)
            .unwrap();

        let active_only = storage.list_leases("acme", false).unwrap();
        assert_eq!(active_only.len(), 1);
        assert_eq!(active_only[0].id, active.id);

        let all = storage.list_leases("acme", true).unwrap();
        assert_eq!(all.len(), 2);
    }

    // ── list_expired_unrevoked_leases ────────────────────────────────────────

    #[test]
    fn list_expired_unrevoked_leases_boundary() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);

        let past = 1_000i64;
        let future = 9_999_999_999_999i64;
        let now_ts = 5_000i64;

        // expired, unrevoked
        let exp1 = storage
            .record_lease(&cfg.id, &project_id, "user_exp1", 1, past, None)
            .unwrap();
        // expired, unrevoked  (expires earlier)
        let exp2 = storage
            .record_lease(&cfg.id, &project_id, "user_exp2", 1, past - 1, None)
            .unwrap();
        // active (not expired)
        let _active = storage
            .record_lease(&cfg.id, &project_id, "user_active", 1, future, None)
            .unwrap();
        // expired but revoked — must be excluded
        let revoked = storage
            .record_lease(&cfg.id, &project_id, "user_rev", 1, past, None)
            .unwrap();
        storage
            .mark_lease_revoked(&revoked.id, now_ms(), None)
            .unwrap();

        let expired = storage.list_expired_unrevoked_leases(now_ts, 100).unwrap();

        // Only the two unrevoked expired leases.
        assert_eq!(expired.len(), 2);
        // Ordered by expires_at asc (exp2 expired earlier).
        assert_eq!(expired[0].id, exp2.id);
        assert_eq!(expired[1].id, exp1.id);
    }

    #[test]
    fn list_expired_unrevoked_leases_respects_limit() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);

        for i in 0..5 {
            storage
                .record_lease(&cfg.id, &project_id, &format!("user_{i}"), 1, i, None)
                .unwrap();
        }

        let result = storage.list_expired_unrevoked_leases(10, 3).unwrap();
        assert_eq!(result.len(), 3);
    }

    // ── mark_lease_revoked / mark_lease_revoke_error ─────────────────────────

    #[test]
    fn mark_lease_revoked_sets_revoked_at() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let lease = seed_lease(&storage, &project_id, &cfg.id);

        let revoke_ts = now_ms();
        storage
            .mark_lease_revoked(&lease.id, revoke_ts, None)
            .unwrap();

        let fetched = storage.get_lease(&lease.id).unwrap();
        assert_eq!(fetched.revoked_at, Some(revoke_ts));

        // Should be excluded from expired query after revocation.
        let expired = storage
            .list_expired_unrevoked_leases(revoke_ts + 1_000_000, 100)
            .unwrap();
        assert!(!expired.iter().any(|l| l.id == lease.id));
    }

    #[test]
    fn mark_lease_revoke_error_sets_error_leaves_revoked_at_null() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let lease = seed_lease(&storage, &project_id, &cfg.id);

        storage
            .mark_lease_revoke_error(&lease.id, "connection refused")
            .unwrap();

        let fetched = storage.get_lease(&lease.id).unwrap();
        assert!(
            fetched.revoked_at.is_none(),
            "revoked_at should remain NULL"
        );
        assert_eq!(fetched.revoke_error.as_deref(), Some("connection refused"));
    }

    #[test]
    fn mark_lease_revoked_not_found_returns_error() {
        let (storage, _) = open_storage_with_project();
        let err = storage
            .mark_lease_revoked("01JNONEXISTENT", now_ms(), None)
            .unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    // ── audit: no dsn/password in audit metadata ─────────────────────────────

    #[test]
    fn audit_put_config_contains_no_dsn_or_password() {
        let (storage, project_id) = open_storage_with_project();
        put_config(&storage);

        let events = storage
            .list_audit_events(
                Some(&project_id),
                None,
                Some("dynamic:config-put"),
                None,
                None,
                10,
                0,
            )
            .unwrap();
        assert!(!events.is_empty(), "expected at least one audit event");
        for ev in &events {
            let meta = ev.metadata_json.as_deref().unwrap_or("");
            // The sentinel DSN must not appear in audit metadata.
            assert!(
                !meta.contains("postgres://admin:s3cr3t@localhost/db"),
                "DSN found in audit metadata: {meta}"
            );
            assert!(
                !meta.contains("s3cr3t"),
                "password found in audit metadata: {meta}"
            );
        }
    }

    #[test]
    fn audit_record_lease_contains_no_password() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        seed_lease(&storage, &project_id, &cfg.id);

        let events = storage
            .list_audit_events(
                Some(&project_id),
                None,
                Some("dynamic:lease-issue"),
                None,
                None,
                10,
                0,
            )
            .unwrap();
        assert!(!events.is_empty());
        for ev in &events {
            let meta = ev.metadata_json.as_deref().unwrap_or("");
            assert!(
                !meta.contains("password"),
                "password found in audit metadata: {meta}"
            );
        }
    }

    #[test]
    fn audit_mark_lease_revoked_emits_event() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let lease = seed_lease(&storage, &project_id, &cfg.id);

        storage
            .mark_lease_revoked(&lease.id, now_ms(), Some("test-actor"))
            .unwrap();

        let events = storage
            .list_audit_events(
                Some(&project_id),
                None,
                Some("dynamic:lease-revoke"),
                None,
                None,
                10,
                0,
            )
            .unwrap();
        assert!(!events.is_empty());
        let ev = &events[0];
        let meta = ev.metadata_json.as_deref().unwrap_or("");
        assert!(
            meta.contains(&lease.id),
            "expected lease_id in revoke audit: {meta}"
        );
        assert!(
            !meta.contains("password"),
            "password in revoke audit: {meta}"
        );
        assert_eq!(
            ev.actor_id.as_deref(),
            Some("test-actor"),
            "actor_id must be threaded to audit event"
        );
    }

    #[test]
    fn mark_lease_revoked_idempotent_single_audit() {
        let (storage, project_id) = open_storage_with_project();
        let cfg = put_config(&storage);
        let lease = seed_lease(&storage, &project_id, &cfg.id);

        // First revocation — succeeds and emits audit.
        storage
            .mark_lease_revoked(&lease.id, now_ms(), Some("actor1"))
            .unwrap();
        // Second revocation on already-revoked lease — must succeed without error.
        storage
            .mark_lease_revoked(&lease.id, now_ms(), Some("actor2"))
            .unwrap();

        // Only one audit row should have been emitted.
        let events = storage
            .list_audit_events(
                Some(&project_id),
                None,
                Some("dynamic:lease-revoke"),
                None,
                None,
                10,
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected exactly one revoke audit event for idempotent revocation"
        );
    }
}
