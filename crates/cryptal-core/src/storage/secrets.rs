use super::folders::resolve_folder_id;
use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{Aead256, aad_secret_value};
use crate::domain::{Secret, SecretVersionMeta, SecretVersionWithValue, SecretWithValue};
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

const SECRET_TYPE: &str = "shared";

impl Storage {
    /// Upsert: create if absent, otherwise bump version + update value.
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<Secret> {
        validate_secret_name(name)?;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();
        let folder_path_string = path.as_str().to_string();

        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            let existing: Option<(String, i64)> = c
                .query_row(
                    "SELECT id, current_version FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?;
            let (secret_id, version) = match existing {
                Some((id, ver)) => (id, ver + 1),
                None => (Ulid::new().to_string(), 1),
            };
            let aad = aad_secret_value(&secret_id, version as u32);
            let (ct, nonce) = aead.seal(value.as_bytes(), &aad)?;
            if version == 1 {
                c.execute(
                    "INSERT INTO secret (id, folder_id, name, value_ct, value_nonce, type,
                                         current_version, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                    params![
                        secret_id,
                        folder_id,
                        name,
                        ct,
                        nonce.to_vec(),
                        SECRET_TYPE,
                        version,
                        now
                    ],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::AlreadyExists(format!("secret:{}/{}", folder_path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            } else {
                c.execute(
                    "UPDATE secret
                        SET value_ct        = ?1,
                            value_nonce     = ?2,
                            current_version = ?3,
                            updated_at      = ?4
                      WHERE id = ?5",
                    params![ct, nonce.to_vec(), version, now, secret_id],
                )?;
            }
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    version,
                    ct,
                    nonce.to_vec(),
                    comment,
                    now
                ],
            )?;
            Ok(Secret {
                id: secret_id,
                folder_id,
                path: folder_path_string.clone(),
                name: name.to_string(),
                current_version: version,
                created_at: now,
                updated_at: now,
            })
        })
    }

    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        include_tags: bool,
    ) -> Result<SecretWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let _ = include_tags;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let path_string = path.as_str().to_string();

        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, current_version, created_at, updated_at
                       FROM secret
                      WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let (id, ct, nonce, version, created_at, updated_at) = row;
            let aad = aad_secret_value(&id, version as u32);
            let pt = aead.open(&ct, &nonce, &aad)?;
            let value = String::from_utf8(pt)
                .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
            Ok(SecretWithValue {
                id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                value,
                current_version: version,
                created_at,
                updated_at,
                tags: Vec::new(),
            })
        })
    }

    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
        include_tags: bool,
        filter_tags: &[String],
    ) -> Result<Vec<SecretWithValue>> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        // Validate path resolves (gives 404 cleanly even when recursive).
        self.resolve_folder_id_for(&env_id, path)?;
        let _ = include_tags;
        let _ = filter_tags;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            type Row = (
                String,
                String,
                String,
                String,
                Vec<u8>,
                Vec<u8>,
                i64,
                i64,
                i64,
            );
            let rows: Vec<Row> = if recursive {
                // Match descendants by prefix equality, NOT LIKE — folder names may
                // contain '_' which is a single-char wildcard in SQL LIKE.
                // Root case: all folders in env. Non-root: path itself + path||'/' prefix.
                if path.is_root() {
                    let mut stmt = c.prepare(
                        "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                                s.current_version, s.created_at, s.updated_at
                           FROM secret s
                           JOIN folder f ON f.id = s.folder_id
                          WHERE f.environment_id = ?1
                            AND s.type = ?2
                          ORDER BY f.path, s.name",
                    )?;
                    stmt.query_map(params![env_id, SECRET_TYPE], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Vec<u8>>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                        ))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?
                } else {
                    let path_str = path.as_str().to_string();
                    let descendant_prefix = format!("{path_str}/");
                    let prefix_len = descendant_prefix.len() as i64;
                    let mut stmt = c.prepare(
                        "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                                s.current_version, s.created_at, s.updated_at
                           FROM secret s
                           JOIN folder f ON f.id = s.folder_id
                          WHERE f.environment_id = ?1
                            AND s.type = ?2
                            AND (f.path = ?3 OR substr(f.path, 1, ?4) = ?5)
                          ORDER BY f.path, s.name",
                    )?;
                    stmt.query_map(
                        params![env_id, SECRET_TYPE, path_str, prefix_len, descendant_prefix],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, String>(3)?,
                                r.get::<_, Vec<u8>>(4)?,
                                r.get::<_, Vec<u8>>(5)?,
                                r.get::<_, i64>(6)?,
                                r.get::<_, i64>(7)?,
                                r.get::<_, i64>(8)?,
                            ))
                        },
                    )?
                    .collect::<std::result::Result<Vec<_>, _>>()?
                }
            } else {
                let path_string = path.as_str().to_string();
                let mut stmt = c.prepare(
                    "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                            s.current_version, s.created_at, s.updated_at
                       FROM secret s
                       JOIN folder f ON f.id = s.folder_id
                      WHERE f.environment_id = ?1
                        AND s.type = ?2
                        AND f.path = ?3
                      ORDER BY s.name",
                )?;
                stmt.query_map(params![env_id, SECRET_TYPE, path_string], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?
            };

            let mut out = Vec::with_capacity(rows.len());
            for (id, folder_id, fpath, name, ct, nonce, version, created_at, updated_at) in rows {
                let aad = aad_secret_value(&id, version as u32);
                let pt = aead.open(&ct, &nonce, &aad)?;
                let value = String::from_utf8(pt)
                    .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
                out.push(SecretWithValue {
                    id,
                    folder_id,
                    path: fpath,
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                    tags: Vec::new(),
                });
            }
            Ok(out)
        })
    }

    pub fn delete_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<()> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_conn(|c| {
            let changed = c.execute(
                "DELETE FROM secret WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                params![folder_id, name, SECRET_TYPE],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "secret:{}/{}",
                    path_string, name
                )));
            }
            Ok(())
        })
    }

    pub fn list_versions(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<Vec<SecretVersionMeta>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_conn(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let mut stmt = c.prepare(
                "SELECT id, version, created_at, comment
                   FROM secret_version
                  WHERE secret_id = ?1
                  ORDER BY version DESC",
            )?;
            let rows = stmt
                .query_map(params![secret_id], |r| {
                    Ok(SecretVersionMeta {
                        id: r.get(0)?,
                        version: r.get(1)?,
                        created_at: r.get(2)?,
                        comment: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn get_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
    ) -> Result<SecretVersionWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();

        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let (sv_id, ct, nonce, comment, created_at): (
                String,
                Vec<u8>,
                Vec<u8>,
                Option<String>,
                i64,
            ) = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, comment, created_at
                       FROM secret_version
                      WHERE secret_id = ?1 AND version = ?2",
                    params![secret_id, version],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret_version:{}:v{}", name, version))
                    }
                    other => CoreError::Storage(other),
                })?;
            let aad = aad_secret_value(&secret_id, version as u32);
            let pt = aead.open(&ct, &nonce, &aad)?;
            let value = String::from_utf8(pt)
                .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
            Ok(SecretVersionWithValue {
                id: sv_id,
                version,
                value,
                comment,
                created_at,
            })
        })
    }

    pub fn restore_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<Secret> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();

        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();

        let default_comment = format!("restored from v{version}");
        let effective_comment: &str = comment.unwrap_or(&default_comment);

        self.with_tx(|c| {
            // 1. Resolve secret_id; 404 if missing.
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;

            // 2. Load old version row; 404 if missing.
            let (old_ct, old_nonce): (Vec<u8>, Vec<u8>) = c
                .query_row(
                    "SELECT value_ct, value_nonce FROM secret_version
                       WHERE secret_id = ?1 AND version = ?2",
                    params![secret_id, version],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret_version:{}:v{}", name, version))
                    }
                    other => CoreError::Storage(other),
                })?;

            // 3. Decrypt old ciphertext with old AAD.
            let old_aad = aad_secret_value(&secret_id, version as u32);
            let plaintext = aead.open(&old_ct, &old_nonce, &old_aad)?;

            // 4. Compute new monotone version.
            let current_max: i64 = c.query_row(
                "SELECT MAX(version) FROM secret_version WHERE secret_id = ?1",
                params![secret_id],
                |r| r.get(0),
            )?;
            let new_version = current_max + 1;

            // 5. Re-seal under the new version's AAD so the live row is AEAD-consistent.
            let new_aad = aad_secret_value(&secret_id, new_version as u32);
            let (new_ct, new_nonce) = aead.seal(&plaintext, &new_aad)?;

            // 6. Insert new secret_version row.
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    new_version,
                    new_ct,
                    new_nonce.to_vec(),
                    effective_comment,
                    now
                ],
            )?;

            // 7. Update live secret row.
            c.execute(
                "UPDATE secret
                    SET value_ct        = ?1,
                        value_nonce     = ?2,
                        current_version = ?3,
                        updated_at      = ?4
                  WHERE id = ?5",
                params![new_ct, new_nonce.to_vec(), new_version, now, secret_id],
            )?;

            Ok(Secret {
                id: secret_id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                current_version: new_version,
                created_at: 0, // not load-bearing; live row's true created_at unchanged
                updated_at: now,
            })
        })
    }
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(CoreError::Invalid(
            "secret name must be 1..=128 chars".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(CoreError::Invalid(
            "secret name must match [A-Za-z0-9_.-]+".into(),
        ));
    }
    Ok(())
}
