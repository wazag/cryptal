use super::{Storage, now_ms};
use crate::Result;
use crate::domain::Identity;
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_identity(
        &self,
        name: &str,
        kind: &str,
        actor_id: Option<&str>,
    ) -> Result<Identity> {
        validate_identity_name(name)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO identity (id, name, kind, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![id, name, kind, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::Invalid(format!("identity kind '{kind}' not found"))
                }
                other => CoreError::Storage(other),
            })?;
            self.record_event(
                c,
                actor_id,
                "identity:create",
                None,
                None,
                &format!("identities/{id}"),
                serde_json::json!({"name": name, "kind": kind}),
            )?;
            Ok(())
        })?;
        Ok(Identity {
            id,
            name: name.into(),
            kind: kind.into(),
            created_at: now,
        })
    }

    pub fn get_identity(&self, id: &str) -> Result<Identity> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, name, kind, created_at FROM identity WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Identity {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        kind: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("identity:{id}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_identities(&self) -> Result<Vec<Identity>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, name, kind, created_at FROM identity ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Identity {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        kind: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_identity(
        &self,
        id: &str,
        new_name: Option<&str>,
        new_kind: Option<&str>,
        actor_id: Option<&str>,
    ) -> Result<Identity> {
        if let Some(name) = new_name {
            validate_identity_name(name)?;
        }
        self.with_tx(|c| {
            let changed = c
                .execute(
                    "UPDATE identity
                        SET name = COALESCE(?1, name),
                            kind = COALESCE(?2, kind)
                      WHERE id = ?3",
                    params![new_name, new_kind, id],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::Invalid(format!(
                            "identity kind '{}' not found",
                            new_kind.unwrap_or("?")
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity:{id}")));
            }
            let mut changed_fields: Vec<&str> = Vec::new();
            if new_name.is_some() {
                changed_fields.push("name");
            }
            if new_kind.is_some() {
                changed_fields.push("kind");
            }
            self.record_event(
                c,
                actor_id,
                "identity:update",
                None,
                None,
                &format!("identities/{id}"),
                serde_json::json!({"changed": changed_fields}),
            )?;
            Ok(())
        })?;
        self.get_identity(id)
    }

    pub fn delete_identity(&self, id: &str, actor_id: Option<&str>) -> Result<()> {
        self.with_tx(|c| {
            let changed = c.execute("DELETE FROM identity WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity:{id}")));
            }
            self.record_event(
                c,
                actor_id,
                "identity:delete",
                None,
                None,
                &format!("identities/{id}"),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }
}

fn validate_identity_name(name: &str) -> Result<()> {
    if name.is_empty() || name.chars().count() > 128 {
        return Err(CoreError::Invalid(
            "identity name must be 1..=128 chars".into(),
        ));
    }
    Ok(())
}
