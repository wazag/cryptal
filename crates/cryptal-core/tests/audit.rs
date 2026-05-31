use cryptal_core::{AuthOutcome, Storage, crypto::Key32};
use rusqlite::Connection;
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

fn count_audit_rows(db_path: &std::path::Path) -> i64 {
    let c = Connection::open(db_path).unwrap();
    c.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn record_auth_event_writes_row_with_expected_shape() {
    let (dir, s) = new_store();
    let db = dir.path().join("cryptal.db");

    assert_eq!(count_audit_rows(&db), 0);

    s.record_auth_event(
        None,
        AuthOutcome::Missing,
        "/v1/secrets",
        Some("127.0.0.1:54321"),
        Some("GET"),
    )
    .unwrap();

    assert_eq!(count_audit_rows(&db), 1);

    let c = Connection::open(&db).unwrap();
    let (action, actor_id, resource_path, meta): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = c
        .query_row(
            "SELECT action, actor_id, resource_path, metadata_json FROM audit_log LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();

    assert_eq!(action, "auth:missing");
    assert_eq!(actor_id, None);
    assert_eq!(resource_path.as_deref(), Some("/v1/secrets"));
    let meta_json: serde_json::Value = serde_json::from_str(&meta.unwrap()).unwrap();
    assert_eq!(meta_json["remote_addr"], "127.0.0.1:54321");
    assert_eq!(meta_json["method"], "GET");
}

#[test]
fn record_auth_event_with_identity_sets_actor_id() {
    let (dir, s) = new_store();
    s.record_auth_event(
        Some("ident_abc"),
        AuthOutcome::Forbidden,
        "/v1/secrets",
        None,
        None,
    )
    .unwrap();

    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let (action, actor_id): (String, Option<String>) = c
        .query_row("SELECT action, actor_id FROM audit_log LIMIT 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(action, "auth:forbidden");
    assert_eq!(actor_id.as_deref(), Some("ident_abc"));
}

#[allow(dead_code)]
fn latest_audit_row(
    db: &std::path::Path,
) -> (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
) {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT action, actor_id, project_id, environment_id, resource_path, metadata_json
               FROM audit_log
              ORDER BY ts DESC, id DESC LIMIT 1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .unwrap()
}
