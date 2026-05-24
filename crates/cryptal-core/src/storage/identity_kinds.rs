use super::{Storage, now_ms};
use crate::Result;
use crate::domain::IdentityKind;
use crate::error::CoreError;
use rusqlite::params;

impl Storage {
    pub fn create_identity_kind(
        &self,
        slug: &str,
        description: Option<&str>,
        actor_id: Option<&str>,
    ) -> Result<IdentityKind> {
        validate_kind_slug(slug)?;
        let now = now_ms();
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO identity_kind (slug, description, created_at)
                 VALUES (?1, ?2, ?3)",
                params![slug, description, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("identity_kind:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            self.record_event(
                c,
                actor_id,
                "identity_kind:create",
                None,
                None,
                &format!("identity-kinds/{slug}"),
                serde_json::json!({"description": description}),
            )?;
            Ok(())
        })?;
        Ok(IdentityKind {
            slug: slug.into(),
            description: description.map(|s| s.to_string()),
            created_at: now,
        })
    }

    pub fn list_identity_kinds(&self) -> Result<Vec<IdentityKind>> {
        self.with_conn(|c| {
            let mut stmt =
                c.prepare("SELECT slug, description, created_at FROM identity_kind ORDER BY slug")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(IdentityKind {
                        slug: r.get(0)?,
                        description: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn delete_identity_kind(&self, slug: &str, actor_id: Option<&str>) -> Result<()> {
        self.with_tx(|c| {
            let changed = c
                .execute("DELETE FROM identity_kind WHERE slug = ?1", params![slug])
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::Invalid(format!("identity_kind:{slug} is in use"))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity_kind:{slug}")));
            }
            self.record_event(
                c,
                actor_id,
                "identity_kind:delete",
                None,
                None,
                &format!("identity-kinds/{slug}"),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }
}

fn validate_kind_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid(
            "identity_kind slug must be 1..=64 bytes".into(),
        ));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "identity_kind slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
