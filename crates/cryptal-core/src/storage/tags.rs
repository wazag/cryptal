use super::{Storage, now_ms};
use crate::Result;
use crate::domain::Tag;
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_tag(
        &self,
        project_slug: &str,
        slug: &str,
        color: Option<&str>,
    ) -> Result<Tag> {
        validate_tag_slug(slug)?;
        validate_tag_color(color)?;
        let project_id = self.lookup_project_id(project_slug)?;
        let id = Ulid::new().to_string();
        let _ = now_ms(); // tag table has no timestamps in V001; unused but keeps pattern
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO tag (id, project_id, slug, color) VALUES (?1, ?2, ?3, ?4)",
                params![id, project_id, slug, color],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Tag {
            id,
            project_id,
            slug: slug.to_string(),
            color: color.map(|s| s.to_string()),
        })
    }

    pub fn get_tag(&self, project_slug: &str, slug: &str) -> Result<Tag> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, slug, color FROM tag
                   WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
                |r| {
                    Ok(Tag {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        color: r.get(3)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_tags(&self, project_slug: &str) -> Result<Vec<Tag>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, project_id, slug, color FROM tag
                   WHERE project_id = ?1
                  ORDER BY slug",
            )?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(Tag {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        color: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_tag(
        &self,
        project_slug: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> Result<Tag> {
        if let Some(ns) = new_slug {
            validate_tag_slug(ns)?;
        }
        if let Some(nc) = new_color {
            validate_tag_color(Some(nc))?;
        }
        if new_slug.is_none() && new_color.is_none() {
            return self.get_tag(project_slug, slug);
        }
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let changed = c
                .execute(
                    "UPDATE tag
                        SET slug  = COALESCE(?1, slug),
                            color = COALESCE(?2, color)
                      WHERE project_id = ?3 AND slug = ?4",
                    params![new_slug, new_color, project_id, slug],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::AlreadyExists(format!(
                            "tag:{}",
                            new_slug.unwrap_or(slug)
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("tag:{slug}")));
            }
            Ok(())
        })?;
        let resolved_slug = new_slug.unwrap_or(slug);
        self.get_tag(project_slug, resolved_slug)
    }

    pub fn delete_tag(&self, project_slug: &str, slug: &str) -> Result<()> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let changed = c.execute(
                "DELETE FROM tag WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("tag:{slug}")));
            }
            Ok(())
        })
    }

    pub(crate) fn lookup_tag_id(&self, project_id: &str, slug: &str) -> Result<String> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM tag WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn attach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        let tag_id = self.lookup_tag_id(&project_id, tag_slug)?;

        self.with_tx(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = 'shared'",
                    params![folder_id, secret_name],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(
                        format!("secret:{}/{}", path_string, secret_name),
                    ),
                    other => CoreError::Storage(other),
                })?;
            // Idempotent — second attach silently succeeds.
            c.execute(
                "INSERT OR IGNORE INTO secret_tag (secret_id, tag_id) VALUES (?1, ?2)",
                params![secret_id, tag_id],
            )?;
            Ok(())
        })
    }

    pub fn detach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        let tag_id = self.lookup_tag_id(&project_id, tag_slug)?;

        self.with_tx(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = 'shared'",
                    params![folder_id, secret_name],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(
                        format!("secret:{}/{}", path_string, secret_name),
                    ),
                    other => CoreError::Storage(other),
                })?;
            // Idempotent — zero rows affected is still Ok.
            c.execute(
                "DELETE FROM secret_tag WHERE secret_id = ?1 AND tag_id = ?2",
                params![secret_id, tag_id],
            )?;
            Ok(())
        })
    }
}

fn validate_tag_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("tag slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(CoreError::Invalid(
            "tag slug must match [A-Za-z0-9_.-]+".into(),
        ));
    }
    Ok(())
}

fn validate_tag_color(color: Option<&str>) -> Result<()> {
    let Some(c) = color else { return Ok(()) };
    if !c.starts_with('#') {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    let hex = &c[1..];
    if !matches!(hex.len(), 3 | 4 | 6 | 8) {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    if !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    Ok(())
}
