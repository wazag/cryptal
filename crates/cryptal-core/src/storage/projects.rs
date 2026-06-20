use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{Key32, aad_project_dek, wrap_key};
use crate::domain::Project;
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_project(
        &self,
        slug: &str,
        name: &str,
        actor_id: Option<&str>,
    ) -> Result<Project> {
        validate_slug(slug)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        let dek = Key32::random();
        let kms = self.kms_key();
        let wrapped = wrap_key(&kms, &dek, &aad_project_dek(&id))?;
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO project (id, slug, name, dek_wrapped, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, slug, name, wrapped, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            for (pos, (env_slug, env_name)) in [
                ("dev",     "Development"),
                ("staging", "Staging"),
                ("prod",    "Production"),
            ]
            .into_iter()
            .enumerate()
            {
                let env_id = Ulid::new().to_string();
                c.execute(
                    "INSERT INTO environment (id, project_id, slug, name, position, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![env_id, id, env_slug, env_name, pos as i64, now],
                )?;
                super::environments::insert_root_folder(c, &env_id, now)?;
            }
            self.record_event(
                c,
                actor_id,
                "project:create",
                Some(&id),
                None,
                &format!("projects/{slug}"),
                serde_json::json!({"name": name}),
            )?;
            Ok(())
        })?;
        Ok(Project {
            id,
            slug: slug.to_string(),
            name: name.to_string(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_project(&self, slug: &str) -> Result<Project> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, slug, name, created_at, updated_at FROM project WHERE slug = ?1",
                params![slug],
                |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_projects(&self) -> Result<Vec<Project>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, slug, name, created_at, updated_at FROM project ORDER BY slug",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_project_name(
        &self,
        slug: &str,
        new_name: &str,
        actor_id: Option<&str>,
    ) -> Result<Project> {
        let now = now_ms();
        let project_id = self.lookup_project_id(slug)?;
        self.with_tx(|c| {
            let changed = c.execute(
                "UPDATE project SET name = ?1, updated_at = ?2 WHERE slug = ?3",
                params![new_name, now, slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            self.record_event(
                c,
                actor_id,
                "project:update",
                Some(&project_id),
                None,
                &format!("projects/{slug}"),
                serde_json::json!({"changed": ["name"]}),
            )?;
            Ok(())
        })?;
        self.get_project(slug)
    }

    pub fn delete_project(&self, slug: &str, actor_id: Option<&str>) -> Result<()> {
        let project_id = self.lookup_project_id(slug)?;
        self.with_tx(|c| {
            let changed = c.execute("DELETE FROM project WHERE slug = ?1", params![slug])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            self.record_event(
                c,
                actor_id,
                "project:delete",
                Some(&project_id),
                None,
                &format!("projects/{slug}"),
                serde_json::json!({}),
            )?;
            Ok(())
        })?;
        // Cache invalidation stays AFTER the transaction.
        self.pdk_cache().invalidate(&project_id);
        Ok(())
    }
}

fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
