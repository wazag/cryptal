use super::{Storage, now_ms};
use crate::Result;
use crate::domain::{Environment, Folder};
use crate::error::CoreError;
use rusqlite::{Connection, params};
use ulid::Ulid;

const ROOT_FOLDER_NAME: &str = "";
const ROOT_FOLDER_PATH: &str = "/";

impl Storage {
    pub fn create_environment(
        &self,
        project_slug: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
        actor_id: Option<&str>,
    ) -> Result<Environment> {
        validate_env_slug(slug)?;
        let project_id = self.lookup_project_id(project_slug)?;
        let now = now_ms();
        let env_id = Ulid::new().to_string();
        let env_position = self.with_conn(|c| {
            if let Some(p) = position {
                Ok(p)
            } else {
                let max: Option<i64> = c
                    .query_row(
                        "SELECT MAX(position) FROM environment WHERE project_id = ?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .ok();
                Ok(max.map(|m| m + 1).unwrap_or(0))
            }
        })?;
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO environment (id, project_id, slug, name, position, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![env_id, project_id, slug, name, env_position, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("environment:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            insert_root_folder(c, &env_id, now)?;
            self.record_event(
                c,
                actor_id,
                "environment:create",
                Some(&project_id),
                Some(&env_id),
                &format!("projects/{project_slug}/environments/{slug}"),
                serde_json::json!({"slug": slug, "name": name}),
            )?;
            Ok(())
        })?;
        Ok(Environment {
            id: env_id,
            project_id,
            slug: slug.to_string(),
            name: name.to_string(),
            position: env_position,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_environment(&self, project_slug: &str, env_slug: &str) -> Result<Environment> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, slug, name, position, created_at, updated_at
                   FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| {
                    Ok(Environment {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        name: r.get(3)?,
                        position: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_environments(&self, project_slug: &str) -> Result<Vec<Environment>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, project_id, slug, name, position, created_at, updated_at
                   FROM environment WHERE project_id = ?1
                  ORDER BY position, slug",
            )?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(Environment {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        name: r.get(3)?,
                        position: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_environment(
        &self,
        project_slug: &str,
        env_slug: &str,
        new_name: Option<&str>,
        new_position: Option<i64>,
        actor_id: Option<&str>,
    ) -> Result<Environment> {
        if new_name.is_none() && new_position.is_none() {
            return self.get_environment(project_slug, env_slug);
        }
        let now = now_ms();
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_tx(|c| {
            let changed_rows = c.execute(
                "UPDATE environment
                    SET name       = COALESCE(?1, name),
                        position   = COALESCE(?2, position),
                        updated_at = ?3
                  WHERE project_id = ?4 AND slug = ?5",
                params![new_name, new_position, now, project_id, env_slug],
            )?;
            if changed_rows == 0 {
                return Err(CoreError::NotFound(format!(
                    "environment:{project_slug}/{env_slug}"
                )));
            }
            let mut changed: Vec<&str> = Vec::new();
            if new_name.is_some() {
                changed.push("name");
            }
            if new_position.is_some() {
                changed.push("position");
            }
            self.record_event(
                c,
                actor_id,
                "environment:update",
                Some(&project_id),
                Some(&env_id),
                &format!("projects/{project_slug}/environments/{env_slug}"),
                serde_json::json!({"changed": changed}),
            )?;
            Ok(())
        })?;
        self.get_environment(project_slug, env_slug)
    }

    pub fn delete_environment(
        &self,
        project_slug: &str,
        env_slug: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_tx(|c| {
            let changed = c.execute(
                "DELETE FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "environment:{project_slug}/{env_slug}"
                )));
            }
            self.record_event(
                c,
                actor_id,
                "environment:delete",
                Some(&project_id),
                Some(&env_id),
                &format!("projects/{project_slug}/environments/{env_slug}"),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }

    pub(crate) fn lookup_project_id(&self, project_slug: &str) -> Result<String> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM project WHERE slug = ?1",
                params![project_slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("project:{project_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub(crate) fn lookup_env_id(
        &self,
        project_slug: &str,
        env_slug: &str,
    ) -> Result<(String, String)> {
        let project_id = self.lookup_project_id(project_slug)?;
        let env_id = self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })?;
        Ok((project_id, env_id))
    }
}

pub(crate) fn insert_root_folder(conn: &Connection, env_id: &str, now: i64) -> Result<Folder> {
    let folder_id = Ulid::new().to_string();
    conn.execute(
        "INSERT INTO folder (id, environment_id, parent_id, name, path, created_at, updated_at)
         VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?5)",
        params![folder_id, env_id, ROOT_FOLDER_NAME, ROOT_FOLDER_PATH, now],
    )?;
    Ok(Folder {
        id: folder_id,
        environment_id: env_id.to_string(),
        parent_id: None,
        name: ROOT_FOLDER_NAME.to_string(),
        path: ROOT_FOLDER_PATH.to_string(),
        created_at: now,
        updated_at: now,
    })
}

fn validate_env_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("env slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "env slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
