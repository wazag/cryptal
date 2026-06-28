use super::folders::resolve_folder_id;
use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{Aead256, aad_secret_value};
use crate::domain::{Secret, SecretVersionMeta, SecretVersionWithValue, SecretWithValue};
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::{OptionalExtension, params};
use std::fmt;
use ulid::Ulid;

const SECRET_TYPE: &str = "shared";
const PERSONAL_TYPE: &str = "personal";

// ── Options structs ────────────────────────────────────────────────────────────

/// Options for [`Storage::list_secrets_with_viewer`].
#[derive(Clone)]
pub struct ListSecretsOptions<'a> {
    /// Folder path to list from.
    pub path: &'a FolderPath,
    /// Whether to recurse into sub-folders.
    pub recursive: bool,
    /// Whether to include tag metadata on each secret.
    pub include_tags: bool,
    /// If non-empty, only secrets carrying at least one of these tag slugs are returned.
    pub filter_tags: &'a [String],
    /// Whether to overlay imported secrets (via folder imports).
    pub include_imports: bool,
    /// When `Some(id)`, personal secrets owned by this identity are overlaid on top of
    /// shared secrets. Ignored when `include_imports` is `false`.
    pub viewer: Option<&'a str>,
}

impl fmt::Debug for ListSecretsOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListSecretsOptions")
            .field("path", &self.path)
            .field("recursive", &self.recursive)
            .field("include_tags", &self.include_tags)
            .field("filter_tags", &self.filter_tags)
            .field("include_imports", &self.include_imports)
            .field("viewer", &self.viewer)
            .finish()
    }
}

/// Options for [`Storage::put_personal_secret`].
///
/// The `value` field contains a plaintext secret and is redacted in `Debug` output.
#[derive(Clone)]
pub struct PutPersonalSecretOptions<'a> {
    /// Folder path under which the secret lives.
    pub path: &'a FolderPath,
    /// Secret name (must satisfy the secret-name validation rules).
    pub name: &'a str,
    /// Plaintext secret value.
    pub value: &'a str,
    /// Optional version comment.
    pub comment: Option<&'a str>,
    /// Identity id that owns this personal secret.
    pub owner_identity_id: &'a str,
    /// Identity id of the actor performing the write (for audit).
    pub actor_id: Option<&'a str>,
}

impl fmt::Debug for PutPersonalSecretOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutPersonalSecretOptions")
            .field("path", &self.path)
            .field("name", &self.name)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("comment", &self.comment)
            .field("owner_identity_id", &self.owner_identity_id)
            .field("actor_id", &self.actor_id)
            .finish()
    }
}

/// Options for [`Storage::restore_personal_version`].
#[derive(Debug, Clone)]
pub struct RestorePersonalVersionOptions<'a> {
    /// Folder path containing the secret.
    pub path: &'a FolderPath,
    /// Secret name.
    pub name: &'a str,
    /// Version number to restore from.
    pub version: i64,
    /// Optional comment for the new version; defaults to `"restored from vN"`.
    pub comment: Option<&'a str>,
    /// Identity id that owns this personal secret.
    pub owner_identity_id: &'a str,
    /// Identity id of the actor performing the restore (for audit).
    pub actor_id: Option<&'a str>,
}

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
        actor_id: Option<&str>,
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
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id IS NULL",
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
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    version,
                    ct,
                    nonce.to_vec(),
                    comment,
                    actor_id,
                    now
                ],
            )?;
            self.record_event(
                c,
                actor_id,
                "secret:put",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"version": version}),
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
        include_imports: bool,
    ) -> Result<SecretWithValue> {
        self.get_secret_with_viewer(
            project_slug,
            env_slug,
            path,
            name,
            include_tags,
            include_imports,
            None,
        )
    }

    /// Like `get_secret` but additionally overlays the viewer's personal secrets when
    /// `include_imports=true`. When `include_imports=false`, the viewer param is ignored
    /// (use `get_secret_resolved` for the single-secret personal-shadow path).
    pub fn get_secret_with_viewer(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        include_tags: bool,
        include_imports: bool,
        viewer: Option<&str>,
    ) -> Result<SecretWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let path_string = path.as_str().to_string();

        // Resolver path — when include_imports=true, walk the import graph.
        if include_imports {
            let result = self.with_conn(|c| {
                let mut visited = std::collections::HashSet::new();
                let all = resolve_secrets_at(
                    c,
                    &aead,
                    &env_id,
                    &folder_id,
                    &path_string,
                    ResolveOpts {
                        include_tags,
                        filter_tags: &[],
                        viewer,
                    },
                    &mut visited,
                )?;
                Ok(all.into_iter().find(|s| s.name == name))
            })?;
            if let Some(s) = result {
                return Ok(s);
            }
            // Not found via resolver — fall through to local-only 404.
        }

        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, current_version, created_at, updated_at
                       FROM secret
                      WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                        AND owner_identity_id IS NULL",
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
            let secret = SecretWithValue {
                id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                value,
                current_version: version,
                created_at,
                updated_at,
                tags: Vec::new(),
                imported_from: None,
            };
            if include_tags {
                let tags = fetch_tags_for_secret(c, &secret.id)?;
                Ok(SecretWithValue { tags, ..secret })
            } else {
                Ok(secret)
            }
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
        include_imports: bool,
    ) -> Result<Vec<SecretWithValue>> {
        self.list_secrets_with_viewer(
            project_slug,
            env_slug,
            ListSecretsOptions {
                path,
                recursive,
                include_tags,
                filter_tags,
                include_imports,
                viewer: None,
            },
        )
    }

    /// Like `list_secrets` but additionally overlays the viewer's personal secrets when
    /// `opts.include_imports=true`. When `include_imports=false`, `viewer` is ignored.
    pub fn list_secrets_with_viewer(
        &self,
        project_slug: &str,
        env_slug: &str,
        opts: ListSecretsOptions<'_>,
    ) -> Result<Vec<SecretWithValue>> {
        let ListSecretsOptions {
            path,
            recursive,
            include_tags,
            filter_tags,
            include_imports,
            viewer,
        } = opts;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        // Validate path resolves (gives 404 cleanly even when recursive).
        self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            if !include_imports {
                // Fast path — unchanged, viewer ignored (personal+imports requires both axes).
                let rows = list_candidate_secrets(c, &env_id, path, recursive, filter_tags)?;
                let mut out = Vec::with_capacity(rows.len());
                for (id, folder_id, fpath, name, ct, nonce, version, created_at, updated_at) in rows
                {
                    let aad = aad_secret_value(&id, version as u32);
                    let pt = aead.open(&ct, &nonce, &aad)?;
                    let value = String::from_utf8(pt).map_err(|_| {
                        CoreError::Crypto("secret plaintext is not valid UTF-8".into())
                    })?;
                    let tags = if include_tags {
                        fetch_tags_for_secret(c, &id)?
                    } else {
                        Vec::new()
                    };
                    out.push(SecretWithValue {
                        id,
                        folder_id,
                        path: fpath,
                        name,
                        value,
                        current_version: version,
                        created_at,
                        updated_at,
                        tags,
                        imported_from: None,
                    });
                }
                Ok(out)
            } else {
                // Resolver path: per-candidate-folder resolution.
                let folders = candidate_folders(c, &env_id, path, recursive)?;
                let mut out: Vec<SecretWithValue> = Vec::new();
                for (folder_id, folder_path) in folders {
                    let mut visited = std::collections::HashSet::new();
                    let resolved = resolve_secrets_at(
                        c,
                        &aead,
                        &env_id,
                        &folder_id,
                        &folder_path,
                        ResolveOpts {
                            include_tags,
                            filter_tags,
                            viewer,
                        },
                        &mut visited,
                    )?;
                    out.extend(resolved);
                }
                Ok(out)
            }
        })
    }

    pub fn delete_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_tx(|c| {
            let changed = c.execute(
                "DELETE FROM secret WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                   AND owner_identity_id IS NULL",
                params![folder_id, name, SECRET_TYPE],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "secret:{}/{}",
                    path_string, name
                )));
            }
            self.record_event(
                c,
                actor_id,
                "secret:delete",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({}),
            )?;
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
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id IS NULL",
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
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id IS NULL",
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
        actor_id: Option<&str>,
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
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id IS NULL",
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
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    new_version,
                    new_ct,
                    new_nonce.to_vec(),
                    effective_comment,
                    actor_id,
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

            self.record_event(
                c,
                actor_id,
                "secret:restore",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"restored_from": version, "new_version": new_version}),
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

    pub fn restore_personal_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        opts: RestorePersonalVersionOptions<'_>,
    ) -> Result<Secret> {
        let RestorePersonalVersionOptions {
            path,
            name,
            version,
            comment,
            owner_identity_id,
            actor_id,
        } = opts;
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
            // 1. Resolve secret_id by personal+owner; 404 if missing.
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3 AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("personal_secret:{}/{}", path_string, name))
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

            // 4. Compute new monotone version (mirrors restore_version: MAX+1).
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
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    new_version,
                    new_ct,
                    new_nonce.to_vec(),
                    effective_comment,
                    actor_id,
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

            self.record_event(
                c,
                actor_id,
                "personal_secret:restore",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"restored_from": version, "new_version": new_version}),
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

    pub fn put_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        opts: PutPersonalSecretOptions<'_>,
    ) -> Result<Secret> {
        let PutPersonalSecretOptions {
            path,
            name,
            value,
            comment,
            owner_identity_id,
            actor_id,
        } = opts;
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
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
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
                                         owner_identity_id, current_version, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![
                        secret_id, folder_id, name, ct, nonce.to_vec(),
                        PERSONAL_TYPE, owner_identity_id, version, now
                    ],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::Invalid(format!(
                            "personal secret {}/{}: constraint violation (unknown identity or duplicate)",
                            folder_path_string, name
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            } else {
                c.execute(
                    "UPDATE secret
                        SET value_ct = ?1, value_nonce = ?2, current_version = ?3, updated_at = ?4
                      WHERE id = ?5",
                    params![ct, nonce.to_vec(), version, now, secret_id],
                )?;
            }
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(), secret_id, version, ct, nonce.to_vec(),
                    comment, actor_id, now
                ],
            )?;
            self.record_event(
                c,
                actor_id,
                "personal_secret:put",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"version": version}),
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

    pub fn list_personal_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        owner_identity_id: &str,
    ) -> Result<Vec<SecretWithValue>> {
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
            let mut stmt = c.prepare(
                "SELECT id, name, value_ct, value_nonce, current_version, created_at, updated_at
                   FROM secret
                  WHERE folder_id = ?1 AND type = ?2 AND owner_identity_id = ?3
                  ORDER BY name",
            )?;
            let raw = stmt
                .query_map(params![folder_id, PERSONAL_TYPE, owner_identity_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let mut out = Vec::with_capacity(raw.len());
            for (id, name, ct, nonce, version, created_at, updated_at) in raw {
                let aad = aad_secret_value(&id, version as u32);
                let pt = aead.open(&ct, &nonce, &aad)?;
                let value = String::from_utf8(pt)
                    .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
                out.push(SecretWithValue {
                    id,
                    folder_id: folder_id.clone(),
                    path: path_string.clone(),
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                    tags: Vec::new(),
                    imported_from: None,
                });
            }
            Ok(out)
        })
    }

    pub fn delete_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        owner_identity_id: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_tx(|c| {
            let changed = c.execute(
                "DELETE FROM secret
                   WHERE folder_id = ?1 AND name = ?2 AND type = ?3 AND owner_identity_id = ?4",
                params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "personal_secret:{}/{}",
                    path_string, name
                )));
            }
            self.record_event(
                c,
                actor_id,
                "personal_secret:delete",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }

    /// Personal-shadows-shared resolver. Returns (secret, is_personal).
    ///
    /// When `include_imports=false` (existing behavior):
    ///   - viewer=Some(id) with a personal override → that override (is_personal=true).
    ///   - Else the local shared value (is_personal=false).
    ///   - viewer=None → shared only.
    ///
    /// When `include_imports=true` (new #39 composition):
    ///   - Walks the full import graph via `resolve_secrets_at` with the viewer overlaid
    ///     at each folder, then picks `name`. The result is the effective value after
    ///     personal-shadows-shared at each source location, carried through imports.
    ///   - `is_personal` reflects whether the winning entry was a personal override.
    ///
    /// Precedence (full composition):
    ///   local personal > local shared > imported personal > imported shared
    pub fn get_secret_resolved(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        viewer_identity_id: Option<&str>,
        include_imports: bool,
    ) -> Result<(SecretWithValue, bool)> {
        if include_imports {
            // Compose personal + imports via the import resolver.
            let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
            let folder_id = self.resolve_folder_id_for(&env_id, path)?;
            let pdk = {
                let kms = self.kms_key().clone();
                let pid = project_id.clone();
                self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
            };
            let aead = Aead256::new(&pdk);
            let path_string = path.as_str().to_string();

            let found = self.with_conn(|c| {
                let mut visited = std::collections::HashSet::new();
                let all = resolve_secrets_at(
                    c,
                    &aead,
                    &env_id,
                    &folder_id,
                    &path_string,
                    ResolveOpts {
                        include_tags: false,
                        filter_tags: &[],
                        viewer: viewer_identity_id,
                    },
                    &mut visited,
                )?;
                Ok(all.into_iter().find(|s| s.name == name))
            })?;

            return match found {
                Some(sec) => {
                    // Determine is_personal: if viewer provided, check whether the winning
                    // value came from a personal override. We detect this by checking whether
                    // a personal secret for this name exists at the winning folder.
                    let is_personal = if let Some(owner) = viewer_identity_id {
                        self.with_conn(|c| {
                            let winning_folder_id = &sec.folder_id;
                            let count: i64 = c.query_row(
                                "SELECT COUNT(*) FROM secret
                                  WHERE folder_id = ?1 AND name = ?2
                                    AND type = 'personal' AND owner_identity_id = ?3",
                                params![winning_folder_id, name, owner],
                                |r| r.get(0),
                            )?;
                            Ok(count > 0)
                        })?
                    } else {
                        false
                    };
                    Ok((sec, is_personal))
                }
                None => Err(CoreError::NotFound(format!(
                    "secret:{}/{}",
                    path.as_str(),
                    name
                ))),
            };
        }

        // include_imports=false — original single-secret personal-shadow path.
        if let Some(owner) = viewer_identity_id {
            match self.get_personal_secret(project_slug, env_slug, path, name, owner) {
                Ok(sec) => return Ok((sec, true)),
                Err(CoreError::NotFound(_)) => {} // fall through to shared
                Err(e) => return Err(e),
            }
        }
        let shared = self.get_secret(project_slug, env_slug, path, name, false, false)?;
        Ok((shared, false))
    }

    pub fn get_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        owner_identity_id: &str,
    ) -> Result<SecretWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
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
                      WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                        AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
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
                        CoreError::NotFound(format!("personal_secret:{}/{}", path_string, name))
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
                imported_from: None,
            })
        })
    }

    /// Delete old versions, keeping the `keep_last` most-recent (always including current).
    /// `older_than`: if Some(t), only delete prune candidates with `created_at < t`.
    /// Returns the number of versions deleted.
    pub fn prune_versions(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        keep_last: i64,
        older_than: Option<i64>,
        actor_id: Option<&str>,
    ) -> Result<u64> {
        let keep_last = keep_last.max(1);
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();

        self.with_tx(|c| {
            // 1. Resolve secret_id; 404 if absent.
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id IS NULL",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;

            // 2. Delete prune candidates = all EXCEPT the newest keep_last by version DESC.
            //    The inner SELECT picks the `keep_last` row IDs to KEEP (sorted newest-first);
            //    we delete everything NOT in that set. Apply `older_than` if present.
            let deleted: u64 = if let Some(cutoff) = older_than {
                let n = c.execute(
                    "DELETE FROM secret_version
                      WHERE secret_id = ?1
                        AND id NOT IN (
                            SELECT id FROM secret_version
                             WHERE secret_id = ?1
                             ORDER BY version DESC
                             LIMIT ?2
                        )
                        AND created_at < ?3",
                    params![secret_id, keep_last, cutoff],
                )?;
                n as u64
            } else {
                let n = c.execute(
                    "DELETE FROM secret_version
                      WHERE secret_id = ?1
                        AND id NOT IN (
                            SELECT id FROM secret_version
                             WHERE secret_id = ?1
                             ORDER BY version DESC
                             LIMIT ?2
                        )",
                    params![secret_id, keep_last],
                )?;
                n as u64
            };

            // 3. Emit audit event (even if deleted == 0).
            self.record_event(
                c,
                actor_id,
                "secret_version:prune",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({
                    "deleted": deleted,
                    "keep_last": keep_last,
                    "older_than": older_than,
                }),
            )?;

            Ok(deleted)
        })
    }
}

fn fetch_tags_for_secret(
    conn: &rusqlite::Connection,
    secret_id: &str,
) -> Result<Vec<crate::domain::Tag>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.project_id, t.slug, t.color
           FROM tag t
           JOIN secret_tag st ON st.tag_id = t.id
          WHERE st.secret_id = ?1
          ORDER BY t.slug",
    )?;
    let rows = stmt
        .query_map(params![secret_id], |r| {
            Ok(crate::domain::Tag {
                id: r.get(0)?,
                project_id: r.get(1)?,
                slug: r.get(2)?,
                color: r.get(3)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Row shape returned by `list_candidate_secrets`:
/// (id, folder_id, folder_path, name, value_ct, value_nonce, current_version, created_at, updated_at)
type SecretRow = (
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

fn list_candidate_secrets(
    conn: &rusqlite::Connection,
    env_id: &str,
    path: &FolderPath,
    recursive: bool,
    filter_tags: &[String],
) -> Result<Vec<SecretRow>> {
    let mut sql = String::from(
        "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                s.current_version, s.created_at, s.updated_at
           FROM secret s
           JOIN folder f ON f.id = s.folder_id ",
    );
    let has_filter = !filter_tags.is_empty();
    if has_filter {
        sql.push_str(
            "JOIN secret_tag st ON st.secret_id = s.id
             JOIN tag t       ON t.id = st.tag_id ",
        );
    }
    sql.push_str(
        "WHERE f.environment_id = :env AND s.type = 'shared' AND s.owner_identity_id IS NULL AND ",
    );

    let path_str = path.as_str().to_string();
    let descendant_prefix = if !path.is_root() {
        format!("{path_str}/")
    } else {
        String::new()
    };
    let prefix_len = descendant_prefix.len() as i64;

    if recursive {
        if path.is_root() {
            sql.push_str("1 = 1");
        } else {
            sql.push_str("(f.path = :path OR substr(f.path, 1, :prefix_len) = :prefix)");
        }
    } else {
        sql.push_str("f.path = :path");
    }

    if has_filter {
        sql.push_str(" AND t.slug IN (");
        for i in 0..filter_tags.len() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!(":tag{i}"));
        }
        sql.push(')');
        sql.push_str(" GROUP BY s.id HAVING COUNT(DISTINCT t.slug) = :tagcount");
    }

    sql.push_str(" ORDER BY f.path, s.name");

    let mut stmt = conn.prepare(&sql)?;

    // Build named params dynamically. Box keeps owned values alive across the .as_ref() borrow.
    let mut owned: Vec<(String, Box<dyn rusqlite::ToSql>)> = Vec::new();
    owned.push((":env".to_string(), Box::new(env_id.to_string())));
    if recursive {
        if !path.is_root() {
            owned.push((":path".to_string(), Box::new(path_str.clone())));
            owned.push((":prefix_len".to_string(), Box::new(prefix_len)));
            owned.push((":prefix".to_string(), Box::new(descendant_prefix.clone())));
        }
    } else {
        owned.push((":path".to_string(), Box::new(path_str.clone())));
    }
    for (i, tag) in filter_tags.iter().enumerate() {
        owned.push((format!(":tag{i}"), Box::new(tag.clone())));
    }
    if has_filter {
        owned.push((":tagcount".to_string(), Box::new(filter_tags.len() as i64)));
    }

    let params_refs: Vec<(&str, &dyn rusqlite::ToSql)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_ref()))
        .collect();

    let rows = stmt
        .query_map(params_refs.as_slice(), |r| {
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
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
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

// ---- Folder-import resolver (1.C3) ----

use std::collections::{HashMap, HashSet};

/// Read options threaded through the recursive `resolve_secrets_at` call graph.
#[derive(Clone, Copy)]
struct ResolveOpts<'a> {
    include_tags: bool,
    filter_tags: &'a [String],
    /// When `Some(id)`, personal secrets for this identity overlay shared secrets.
    viewer: Option<&'a str>,
}

/// Precedence (highest to lowest) within a single folder:
///   1. viewer's personal secret (local personal)
///   2. shared secret (local shared)
///
/// Across the import graph:
///   3. local (personal-or-shared) > imported (personal-or-shared at the source folder)
///
/// `opts.viewer=None` → shared-only (byte-for-byte identical to pre-#39 behavior).
fn resolve_secrets_at(
    conn: &rusqlite::Connection,
    aead: &Aead256,
    env_id: &str,
    folder_id: &str,
    folder_path: &str,
    opts: ResolveOpts<'_>,
    visited: &mut HashSet<(String, String)>,
) -> Result<Vec<SecretWithValue>> {
    let ResolveOpts {
        include_tags,
        filter_tags,
        viewer,
    } = opts;
    if !visited.insert((env_id.to_string(), folder_id.to_string())) {
        return Err(CoreError::Invalid(format!(
            "folder import cycle: env_id={env_id} folder_id={folder_id}"
        )));
    }

    let mut by_name: HashMap<String, SecretWithValue> = HashMap::new();

    // 1. Local shared secrets (seed first; personal overlay below will replace by name).
    let local_rows = list_local_secrets_in_folder(conn, folder_id, filter_tags)?;
    for (id, name, ct, nonce, version, created_at, updated_at) in local_rows {
        let aad = aad_secret_value(&id, version as u32);
        let pt = aead.open(&ct, &nonce, &aad)?;
        let value = String::from_utf8(pt)
            .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
        let tags = if include_tags {
            fetch_tags_for_secret(conn, &id)?
        } else {
            Vec::new()
        };
        let secret = SecretWithValue {
            id: id.clone(),
            folder_id: folder_id.to_string(),
            path: folder_path.to_string(),
            name: name.clone(),
            value,
            current_version: version,
            created_at,
            updated_at,
            tags,
            imported_from: None,
        };
        by_name.insert(name, secret);
    }

    // 2. Viewer's personal secrets — overlay (insert or replace) at this folder.
    //    Personal secrets always shadow the same-named shared secret at this location.
    //    Personal-only secrets (no shared counterpart) surface for the viewer, nobody else.
    //    This must happen BEFORE the import loop so that a local personal secret is never
    //    overwritten by an import.
    if let Some(owner) = viewer {
        let personal_rows = list_personal_secrets_in_folder(conn, aead, folder_id, owner)?;
        for (name, value, version, created_at, updated_at) in personal_rows {
            // Personal always wins over same-named shared at this folder (insert or replace).
            // Personal-only secrets (no shared counterpart) appear only for this viewer.
            by_name.insert(
                name.clone(),
                SecretWithValue {
                    id: String::new(), // personal secrets surface value only in resolved view
                    folder_id: folder_id.to_string(),
                    path: folder_path.to_string(),
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                    tags: Vec::new(),
                    imported_from: None,
                },
            );
        }
    }

    // 3. Imports DESC by position (first writer wins → highest position wins among imports).
    //    Local (personal-or-shared) always wins over imports because by_name is already seeded
    //    and we use entry().or_insert() here.
    let imports = crate::storage::imports::list_imports_for_folder(conn, folder_id)?;

    for imp in imports {
        // Resolve source folder by (env_id, path) — UNIQUE(environment_id, path) index.
        let source_folder = conn
            .query_row(
                "SELECT id, path FROM folder
                   WHERE environment_id = ?1 AND path = ?2",
                params![imp.source_env_id, imp.source_path],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .ok();
        let Some((source_folder_id, source_folder_path)) = source_folder else {
            continue; // dangling source — silent skip
        };

        let target_folders: Vec<(String, String)> = if imp.source_recursive {
            let mut v = vec![(source_folder_id.clone(), source_folder_path.clone())];
            v.extend(list_descendant_folders(
                conn,
                &imp.source_env_id,
                &source_folder_path,
            )?);
            v
        } else {
            vec![(source_folder_id, source_folder_path)]
        };

        for (tf_id, tf_path) in target_folders {
            let sub = resolve_secrets_at(
                conn,
                aead,
                &imp.source_env_id,
                &tf_id,
                &tf_path,
                opts,
                visited,
            )?;
            for mut sub_secret in sub {
                // Stamp imported_from with the DIRECT edge (overwrites transitive chain's value).
                sub_secret.imported_from = Some(crate::domain::ImportSource {
                    env: imp.source_env_slug.clone(),
                    path: imp.source_path.clone(),
                });
                by_name.entry(sub_secret.name.clone()).or_insert(sub_secret);
            }
        }
    }

    Ok(by_name.into_values().collect())
}

/// `(name, plaintext_value, version, created_at, updated_at)`
type PersonalSecretRow = (String, String, i64, i64, i64);

/// Read all personal secrets for `owner` in `folder_id`, decrypting each with the correct AAD.
fn list_personal_secrets_in_folder(
    conn: &rusqlite::Connection,
    aead: &Aead256,
    folder_id: &str,
    owner: &str,
) -> Result<Vec<PersonalSecretRow>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, value_ct, value_nonce, current_version, created_at, updated_at
           FROM secret
          WHERE folder_id = ?1 AND type = 'personal' AND owner_identity_id = ?2
          ORDER BY name",
    )?;
    let raw = stmt
        .query_map(params![folder_id, owner], |r| {
            Ok((
                r.get::<_, String>(0)?,  // id
                r.get::<_, String>(1)?,  // name
                r.get::<_, Vec<u8>>(2)?, // value_ct
                r.get::<_, Vec<u8>>(3)?, // value_nonce
                r.get::<_, i64>(4)?,     // current_version
                r.get::<_, i64>(5)?,     // created_at
                r.get::<_, i64>(6)?,     // updated_at
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(raw.len());
    for (id, name, ct, nonce, version, created_at, updated_at) in raw {
        let aad = aad_secret_value(&id, version as u32);
        let pt = aead.open(&ct, &nonce, &aad)?;
        let value = String::from_utf8(pt)
            .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
        out.push((name, value, version, created_at, updated_at));
    }
    Ok(out)
}

type LocalSecretRow = (String, String, Vec<u8>, Vec<u8>, i64, i64, i64);

fn list_local_secrets_in_folder(
    conn: &rusqlite::Connection,
    folder_id: &str,
    filter_tags: &[String],
) -> Result<Vec<LocalSecretRow>> {
    if filter_tags.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, name, value_ct, value_nonce, current_version, created_at, updated_at
               FROM secret
              WHERE folder_id = ?1 AND type = 'shared' AND owner_identity_id IS NULL
              ORDER BY name",
        )?;
        let rows = stmt
            .query_map(params![folder_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(rows);
    }

    // Tag-filtered variant.
    let mut sql = String::from(
        "SELECT s.id, s.name, s.value_ct, s.value_nonce, s.current_version,
                s.created_at, s.updated_at
           FROM secret s
           JOIN secret_tag st ON st.secret_id = s.id
           JOIN tag t       ON t.id = st.tag_id
          WHERE s.folder_id = :folder_id AND s.type = 'shared' AND s.owner_identity_id IS NULL
            AND t.slug IN (",
    );
    for i in 0..filter_tags.len() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(&format!(":tag{i}"));
    }
    sql.push_str(") GROUP BY s.id HAVING COUNT(DISTINCT t.slug) = :tagcount ORDER BY s.name");

    let mut stmt = conn.prepare(&sql)?;
    let mut owned: Vec<(String, Box<dyn rusqlite::ToSql>)> = Vec::new();
    owned.push((":folder_id".to_string(), Box::new(folder_id.to_string())));
    for (i, tag) in filter_tags.iter().enumerate() {
        owned.push((format!(":tag{i}"), Box::new(tag.clone())));
    }
    owned.push((":tagcount".to_string(), Box::new(filter_tags.len() as i64)));
    let params_refs: Vec<(&str, &dyn rusqlite::ToSql)> = owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_ref()))
        .collect();

    let rows = stmt
        .query_map(&params_refs[..], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Descendants of a given folder path (NOT including it).
fn list_descendant_folders(
    conn: &rusqlite::Connection,
    env_id: &str,
    parent_path: &str,
) -> Result<Vec<(String, String)>> {
    let prefix = format!("{parent_path}/");
    let prefix_len = prefix.len() as i64;
    let mut stmt = conn.prepare(
        "SELECT id, path FROM folder
           WHERE environment_id = ?1
             AND substr(path, 1, ?2) = ?3
          ORDER BY path",
    )?;
    let rows = stmt
        .query_map(params![env_id, prefix_len, prefix], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Returns (folder_id, folder_path) pairs that match the list_secrets path predicate.
fn candidate_folders(
    conn: &rusqlite::Connection,
    env_id: &str,
    path: &FolderPath,
    recursive: bool,
) -> Result<Vec<(String, String)>> {
    if recursive {
        if path.is_root() {
            let mut stmt = conn
                .prepare("SELECT id, path FROM folder WHERE environment_id = ?1 ORDER BY path")?;
            let rows = stmt
                .query_map(params![env_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let path_str = path.as_str().to_string();
            let prefix = format!("{path_str}/");
            let prefix_len = prefix.len() as i64;
            let mut stmt = conn.prepare(
                "SELECT id, path FROM folder
                   WHERE environment_id = ?1
                     AND (path = ?2 OR substr(path, 1, ?3) = ?4)
                   ORDER BY path",
            )?;
            let rows = stmt
                .query_map(params![env_id, path_str, prefix_len, prefix], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    } else {
        let path_str = path.as_str().to_string();
        let mut stmt =
            conn.prepare("SELECT id, path FROM folder WHERE environment_id = ?1 AND path = ?2")?;
        let rows = stmt
            .query_map(params![env_id, path_str], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
