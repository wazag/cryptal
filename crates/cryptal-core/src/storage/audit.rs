use super::{Storage, now_ms};
use crate::Result;
use crate::domain::{AuditEvent, AuthOutcome};
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn record_auth_event(
        &self,
        actor_id: Option<&str>,
        outcome: AuthOutcome,
        resource_path: &str,
        remote_addr: Option<&str>,
        method: Option<&str>,
    ) -> Result<()> {
        let id = Ulid::new().to_string();
        let now = now_ms();
        let action = format!("auth:{}", outcome.as_str());
        let metadata = serde_json::json!({
            "remote_addr": remote_addr,
            "method": method,
        })
        .to_string();
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO audit_log
                   (id, ts, actor_id, action, project_id, environment_id, resource_path, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6)",
                params![id, now, actor_id, action, resource_path, metadata],
            )?;
            Ok(())
        })
    }

    /// Record a mutation event inside the caller's transaction.
    /// Caller MUST hold an open Connection (typically via `with_tx`).
    /// Errors propagate — if this fails, the caller's transaction rolls
    /// back (unauditable mutation = refused mutation).
    pub(crate) fn record_event(
        &self,
        c: &rusqlite::Connection,
        actor_id: Option<&str>,
        action: &str,
        project_id: Option<&str>,
        environment_id: Option<&str>,
        resource_path: &str,
        metadata: serde_json::Value,
    ) -> Result<()> {
        c.execute(
            "INSERT INTO audit_log
               (id, ts, actor_id, action, project_id, environment_id, resource_path, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                Ulid::new().to_string(),
                now_ms(),
                actor_id,
                action,
                project_id,
                environment_id,
                resource_path,
                metadata.to_string(),
            ],
        )?;
        Ok(())
    }

    /// Write a non-mutating scheduler reminder audit row.
    ///
    /// Runs in its own transaction (fire-and-forget — does not modify key
    /// material).  Actor is always `"scheduler"`.
    pub fn audit_reminder(
        &self,
        action: &str,
        age_days: u64,
        policy_days: u32,
    ) -> crate::Result<()> {
        let metadata = serde_json::json!({"age_days": age_days, "policy_days": policy_days});
        self.with_tx(|c| {
            self.record_event(
                c,
                Some("scheduler"),
                action,
                None,
                None,
                "admin/rotation-reminder",
                metadata,
            )
        })
    }

    /// List audit events with optional filters. `limit` and `offset` are
    /// caller-clamped; this method trusts them.
    pub fn list_audit_events(
        &self,
        project_id: Option<&str>,
        actor_id: Option<&str>,
        action: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> crate::Result<Vec<AuditEvent>> {
        // Build a dynamic WHERE clause. All user-supplied string values go
        // through `?` placeholders to prevent injection.
        let mut conditions: Vec<String> = Vec::new();
        let mut bind: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(v) = project_id {
            conditions.push(format!("project_id = ?{}", bind.len() + 1));
            bind.push(rusqlite::types::Value::Text(v.to_string()));
        }
        if let Some(v) = actor_id {
            conditions.push(format!("actor_id = ?{}", bind.len() + 1));
            bind.push(rusqlite::types::Value::Text(v.to_string()));
        }
        if let Some(v) = action {
            conditions.push(format!("action = ?{}", bind.len() + 1));
            bind.push(rusqlite::types::Value::Text(v.to_string()));
        }
        if let Some(v) = since {
            conditions.push(format!("ts >= ?{}", bind.len() + 1));
            bind.push(rusqlite::types::Value::Integer(v));
        }
        if let Some(v) = until {
            conditions.push(format!("ts < ?{}", bind.len() + 1));
            bind.push(rusqlite::types::Value::Integer(v));
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let sql = format!(
            "SELECT id, ts, actor_id, action, project_id, environment_id, \
             resource_path, metadata_json \
               FROM audit_log \
             {where_clause} \
             ORDER BY ts DESC, id DESC \
             LIMIT {limit} OFFSET {offset}"
        );

        self.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
                    Ok(AuditEvent {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        actor_id: r.get(2)?,
                        action: r.get(3)?,
                        project_id: r.get(4)?,
                        environment_id: r.get(5)?,
                        resource_path: r.get(6)?,
                        metadata_json: r.get(7)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
}
