use super::{Storage, now_ms};
use crate::Result;
use crate::domain::AuthOutcome;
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
}
