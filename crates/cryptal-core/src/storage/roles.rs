//! Storage operations for role assignments.
//!
//! The enforcement primitive is `effective_capabilities`: it gathers all role
//! assignments applicable to an (identity, optional project) pair, maps each
//! role through `role_capabilities` (the single source of truth), and returns
//! the deduped union of capabilities.

use super::{Storage, now_ms};
use crate::Result;
use crate::domain::{Capability, RoleAssignment};
use crate::error::CoreError;
use crate::rbac::{Role, role_capabilities};
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    /// Assign `role` to `identity_id`, optionally scoped to a project slug.
    ///
    /// - `project`: `None` → instance scope; `Some(slug)` → project scope.
    /// - Resolves the project slug to an id (returns `NotFound` if missing).
    /// - Returns `Invalid` if the assignment already exists (UNIQUE violation).
    /// - Audits `role:assign` inside the same transaction.
    pub fn assign_role(
        &self,
        identity_id: &str,
        project: Option<&str>,
        role: Role,
        actor_id: Option<&str>,
    ) -> Result<RoleAssignment> {
        // Verify identity exists.
        self.get_identity(identity_id)?;

        // Resolve project slug → id (or None for instance scope).
        let project_id: Option<String> = project.map(|s| self.lookup_project_id(s)).transpose()?;

        let id = Ulid::new().to_string();
        let now = now_ms();
        let role_str = role.as_str();

        self.with_tx(|c| {
            c.execute(
                "INSERT INTO role_assignment (id, identity_id, project_id, role, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, identity_id, project_id, role_str, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::Invalid(format!(
                        "role '{role_str}' already assigned to identity '{identity_id}' \
                         in scope '{}'",
                        project.unwrap_or("(instance)")
                    ))
                }
                other => CoreError::Storage(other),
            })?;

            let metadata = serde_json::json!({
                "role": role_str,
                "project": project,
            });
            self.record_event(
                c,
                actor_id,
                "role:assign",
                project_id.as_deref(),
                None,
                &format!("members/{identity_id}"),
                metadata,
            )?;
            Ok(())
        })?;

        Ok(RoleAssignment {
            id,
            identity_id: identity_id.to_string(),
            project_id,
            role: role_str.to_string(),
            created_at: now,
        })
    }

    /// List role assignments, optionally filtered by identity and/or project.
    ///
    /// - `identity`: when `Some`, restrict to that identity.
    /// - `project`: when `Some(slug)`, restrict to that project's scope;
    ///   when `None`, returns ALL scopes (instance + all projects).
    pub fn list_role_assignments(
        &self,
        identity: Option<&str>,
        project: Option<&str>,
    ) -> Result<Vec<RoleAssignment>> {
        // Resolve project slug to id when a project filter is requested.
        let project_id: Option<String> = project.map(|s| self.lookup_project_id(s)).transpose()?;

        self.with_conn(|c| {
            let mut conditions: Vec<String> = Vec::new();
            let mut bind: Vec<rusqlite::types::Value> = Vec::new();

            if let Some(iid) = identity {
                conditions.push(format!("identity_id = ?{}", bind.len() + 1));
                bind.push(rusqlite::types::Value::Text(iid.to_string()));
            }
            if let Some(pid) = &project_id {
                conditions.push(format!("project_id = ?{}", bind.len() + 1));
                bind.push(rusqlite::types::Value::Text(pid.clone()));
            }

            let where_clause = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            let sql = format!(
                "SELECT id, identity_id, project_id, role, created_at \
                   FROM role_assignment \
                 {where_clause} \
                 ORDER BY created_at ASC, id ASC"
            );

            let mut stmt = c.prepare(&sql)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
                    Ok(RoleAssignment {
                        id: r.get(0)?,
                        identity_id: r.get(1)?,
                        project_id: r.get(2)?,
                        role: r.get(3)?,
                        created_at: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    /// Remove role assignment(s) for an identity in a given scope.
    ///
    /// - `project`: `None` → instance scope; `Some(slug)` → project scope.
    /// - `role`: `None` removes **all** of the identity's roles in that scope;
    ///   `Some(r)` removes only that specific role.
    /// - Audits `role:revoke` once (even if multiple rows are deleted).
    /// - Returns the number of rows deleted (0 is not an error; callers decide).
    pub fn remove_role(
        &self,
        identity_id: &str,
        project: Option<&str>,
        role: Option<Role>,
        actor_id: Option<&str>,
    ) -> Result<u64> {
        let project_id: Option<String> = project.map(|s| self.lookup_project_id(s)).transpose()?;

        self.with_tx(|c| {
            // Build DELETE with optional role filter.
            let deleted = if let Some(r) = role {
                c.execute(
                    "DELETE FROM role_assignment
                      WHERE identity_id = ?1
                        AND (project_id = ?2 OR (project_id IS NULL AND ?2 IS NULL))
                        AND role = ?3",
                    params![identity_id, project_id, r.as_str()],
                )?
            } else {
                c.execute(
                    "DELETE FROM role_assignment
                      WHERE identity_id = ?1
                        AND (project_id = ?2 OR (project_id IS NULL AND ?2 IS NULL))",
                    params![identity_id, project_id],
                )?
            };

            if deleted > 0 {
                let metadata = serde_json::json!({
                    "role": role.map(|r| r.as_str()),
                    "project": project,
                    "count": deleted,
                });
                self.record_event(
                    c,
                    actor_id,
                    "role:revoke",
                    project_id.as_deref(),
                    None,
                    &format!("members/{identity_id}"),
                    metadata,
                )?;
            }

            Ok(deleted as u64)
        })
    }

    /// Compute the effective capability set for an identity, optionally scoped
    /// to a project.
    ///
    /// Gathers all assignments where:
    /// - `project_id IS NULL` (instance scope — always applies), OR
    /// - `project_id = <resolved project id>` (when a project slug is given).
    ///
    /// Maps each role through `role_capabilities`, deduplicates, and returns
    /// the union. Returns an empty vec if the identity has no applicable
    /// assignments (deny by default).
    ///
    /// This is the **enforcement primitive**: the daemon calls this, intersects
    /// with the token's explicit scope list if non-empty, and allows/denies.
    pub fn effective_capabilities(
        &self,
        identity_id: &str,
        project: Option<&str>,
    ) -> Result<Vec<Capability>> {
        let project_id: Option<String> = project.map(|s| self.lookup_project_id(s)).transpose()?;

        let role_strings: Vec<String> = self.with_conn(|c| {
            let rows: Vec<String> = if let Some(pid) = &project_id {
                let mut stmt = c.prepare(
                    "SELECT role FROM role_assignment
                      WHERE identity_id = ?1
                        AND (project_id IS NULL OR project_id = ?2)",
                )?;
                stmt.query_map(params![identity_id, pid], |r| r.get(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?
            } else {
                // No project: only instance-scope assignments apply.
                let mut stmt = c.prepare(
                    "SELECT role FROM role_assignment
                      WHERE identity_id = ?1
                        AND project_id IS NULL",
                )?;
                stmt.query_map(params![identity_id], |r| r.get(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?
            };
            Ok(rows)
        })?;

        // Map roles → capabilities → deduped union.
        let mut seen = std::collections::HashSet::new();
        let mut caps: Vec<Capability> = Vec::new();
        for role_str in role_strings {
            let role = Role::parse(&role_str)?;
            for cap in role_capabilities(role) {
                let key = cap.as_string();
                if seen.insert(key) {
                    caps.push(cap);
                }
            }
        }
        Ok(caps)
    }

    /// Reverse-lookup: project internal id → project slug.
    /// Used by handlers that need to convert stored project_id to a
    /// user-visible slug for the DTO.
    pub fn lookup_project_slug(&self, project_id: &str) -> Result<String> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT slug FROM project WHERE id = ?1",
                rusqlite::params![project_id],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    crate::error::CoreError::NotFound(format!("project-id:{project_id}"))
                }
                other => crate::error::CoreError::Storage(other),
            })
        })
    }
}
