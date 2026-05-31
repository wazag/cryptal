use super::{Storage, now_ms};
use crate::Result;
use crate::domain::Folder;
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::{Connection, params};
use ulid::Ulid;

impl Storage {
    pub fn create_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
        name: &str,
        actor_id: Option<&str>,
    ) -> Result<Folder> {
        let new_path = parent_path.join(name)?;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let now = now_ms();
        let folder_id = Ulid::new().to_string();
        let parent_id = self.with_tx(|c| {
            let parent_id = resolve_folder_id(c, &env_id, parent_path)?;
            c.execute(
                "INSERT INTO folder (id, environment_id, parent_id, name, path, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![folder_id, env_id, parent_id, name, new_path.as_str(), now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("folder:{}", new_path.as_str()))
                }
                other => CoreError::Storage(other),
            })?;
            self.record_event(
                c,
                actor_id,
                "folder:create",
                Some(&project_id),
                Some(&env_id),
                &format!("projects/{project_slug}/environments/{env_slug}/folders{}", new_path.as_str()),
                serde_json::json!({}),
            )?;
            Ok(parent_id)
        })?;
        Ok(Folder {
            id: folder_id,
            environment_id: env_id,
            parent_id: Some(parent_id),
            name: name.to_string(),
            path: new_path.as_str().to_string(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn list_folders(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
    ) -> Result<Vec<Folder>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_conn(|c| {
            let parent_id = resolve_folder_id(c, &env_id, parent_path)?;
            let mut stmt = c.prepare(
                "SELECT id, environment_id, parent_id, name, path, created_at, updated_at
                   FROM folder
                  WHERE environment_id = ?1 AND parent_id = ?2
                  ORDER BY name",
            )?;
            let rows = stmt
                .query_map(params![env_id, parent_id], |r| {
                    Ok(Folder {
                        id: r.get(0)?,
                        environment_id: r.get(1)?,
                        parent_id: r.get(2)?,
                        name: r.get(3)?,
                        path: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        new_name: Option<&str>,
        new_parent_path: Option<&FolderPath>,
        actor_id: Option<&str>,
    ) -> Result<Folder> {
        if path.is_root() {
            return Err(CoreError::Invalid(
                "cannot move or rename root folder".into(),
            ));
        }
        if new_name.is_none() && new_parent_path.is_none() {
            return self.get_folder_by_path(project_slug, env_slug, path);
        }
        // Reject moving a folder onto/into its own subtree — would create a parent_id cycle.
        if let Some(np) = new_parent_path {
            let path_str = path.as_str();
            let np_str = np.as_str();
            let descendant_prefix = format!("{path_str}/");
            if np_str == path_str || np_str.starts_with(&descendant_prefix) {
                return Err(CoreError::Invalid(format!(
                    "cannot move folder {path_str} into its own subtree at {np_str}"
                )));
            }
        }
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let now = now_ms();
        let new_full_path = compute_target_path(path, new_name, new_parent_path)?;

        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            let new_parent_id = if let Some(np) = new_parent_path {
                Some(resolve_folder_id(c, &env_id, np)?)
            } else {
                None
            };
            c.execute(
                "UPDATE folder
                    SET name       = COALESCE(?1, name),
                        path       = ?2,
                        parent_id  = COALESCE(?3, parent_id),
                        updated_at = ?4
                  WHERE id = ?5",
                params![
                    new_name,
                    new_full_path.as_str(),
                    new_parent_id,
                    now,
                    folder_id
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("folder:{}", new_full_path.as_str()))
                }
                other => CoreError::Storage(other),
            })?;
            let old_prefix = path.as_str().to_string();
            let new_prefix = new_full_path.as_str().to_string();
            // Match descendants by prefix equality, NOT LIKE — folder names may
            // contain '_' which is a single-char wildcard in SQL LIKE.
            let descendant_prefix = format!("{old_prefix}/");
            let prefix_len = descendant_prefix.len() as i64;
            c.execute(
                "UPDATE folder
                    SET path       = ?1 || substr(path, ?2),
                        updated_at = ?3
                  WHERE environment_id = ?4
                    AND substr(path, 1, ?5) = ?6",
                params![
                    new_prefix,
                    old_prefix.len() as i64 + 1,
                    now,
                    env_id,
                    prefix_len,
                    descendant_prefix,
                ],
            )?;
            let mut changed: Vec<&str> = Vec::new();
            if new_name.is_some() {
                changed.push("name");
            }
            if new_parent_path.is_some() {
                changed.push("parent_path");
            }
            self.record_event(
                c,
                actor_id,
                "folder:update",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/folders{}",
                    path.as_str()
                ),
                serde_json::json!({"changed": changed}),
            )?;
            Ok(())
        })?;
        self.get_folder_by_path(project_slug, env_slug, &new_full_path)
    }

    pub fn delete_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        actor_id: Option<&str>,
    ) -> Result<()> {
        if path.is_root() {
            return Err(CoreError::Invalid("cannot delete root folder".into()));
        }
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            c.execute("DELETE FROM folder WHERE id = ?1", params![folder_id])?;
            self.record_event(
                c,
                actor_id,
                "folder:delete",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/folders{}",
                    path.as_str()
                ),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }

    pub fn get_folder_by_path(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
    ) -> Result<Folder> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, environment_id, parent_id, name, path, created_at, updated_at
                   FROM folder WHERE environment_id = ?1 AND path = ?2",
                params![env_id, path.as_str()],
                |r| {
                    Ok(Folder {
                        id: r.get(0)?,
                        environment_id: r.get(1)?,
                        parent_id: r.get(2)?,
                        name: r.get(3)?,
                        path: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder:{}", path.as_str()))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub(crate) fn resolve_folder_id_for(&self, env_id: &str, path: &FolderPath) -> Result<String> {
        self.with_conn(|c| resolve_folder_id(c, env_id, path))
    }
}

pub(crate) fn resolve_folder_id(
    conn: &Connection,
    env_id: &str,
    path: &FolderPath,
) -> Result<String> {
    conn.query_row(
        "SELECT id FROM folder WHERE environment_id = ?1 AND path = ?2",
        params![env_id, path.as_str()],
        |r| r.get::<_, String>(0),
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => {
            CoreError::NotFound(format!("folder:{}", path.as_str()))
        }
        other => CoreError::Storage(other),
    })
}

fn compute_target_path(
    current: &FolderPath,
    new_name: Option<&str>,
    new_parent_path: Option<&FolderPath>,
) -> Result<FolderPath> {
    let parent = match new_parent_path {
        Some(p) => p.clone(),
        None => current
            .parent()
            .ok_or_else(|| CoreError::Invalid("cannot recompute parent of root".into()))?,
    };
    let name = match new_name {
        Some(n) => n.to_string(),
        None => current
            .segments()
            .last()
            .ok_or_else(|| CoreError::Invalid("cannot recompute name of root".into()))?
            .to_string(),
    };
    parent.join(&name)
}
