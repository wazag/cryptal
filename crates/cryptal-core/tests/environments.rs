use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

// Alias used by the audit tests below.
fn new_store() -> (tempfile::TempDir, Storage) {
    store()
}

#[test]
fn project_create_seeds_three_envs_with_root_folders() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let envs = s.list_environments("myapp").unwrap();
    let slugs: Vec<&str> = envs.iter().map(|e| e.slug.as_str()).collect();
    assert_eq!(slugs, vec!["dev", "staging", "prod"]);
    for env in &envs {
        assert!(env.position >= 0);
        assert!(env.created_at > 0);
    }
}

#[test]
fn create_custom_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let qa = s
        .create_environment("myapp", "qa", "QA", None, None)
        .unwrap();
    assert_eq!(qa.position, 3);
    let envs = s.list_environments("myapp").unwrap();
    assert_eq!(envs.len(), 4);
}

#[test]
fn duplicate_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    assert!(matches!(
        s.create_environment("myapp", "dev", "Dev2", None, None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    assert!(matches!(
        s.create_environment("myapp", "Bad Slug", "x", None, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn update_and_delete_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App", None).unwrap();
    let renamed = s
        .update_environment("myapp", "staging", Some("Stage 2"), None, None)
        .unwrap();
    assert_eq!(renamed.name, "Stage 2");
    s.delete_environment("myapp", "staging", None).unwrap();
    assert!(matches!(
        s.get_environment("myapp", "staging"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_project_not_found() {
    let (_d, s) = store();
    assert!(matches!(
        s.list_environments("nope"),
        Err(CoreError::NotFound(_))
    ));
}

use rusqlite::Connection;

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
              ORDER BY rowid DESC LIMIT 1",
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

#[test]
fn create_environment_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.create_environment("myapp", "qa", "QA", None, Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "environment:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert!(row.2.is_some(), "project_id populated");
    assert!(row.3.is_some(), "env_id populated");
    assert_eq!(row.4.as_deref(), Some("projects/myapp/environments/qa"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["slug"], "qa");
    assert_eq!(m["name"], "QA");
}

#[test]
fn update_environment_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.update_environment(
        "myapp",
        "dev",
        Some("Development!"),
        None,
        Some("ident_xyz"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "environment:update");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["changed"], serde_json::json!(["name"]));
}

#[test]
fn delete_environment_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.delete_environment("myapp", "dev", Some("ident_zzz"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "environment:delete");
    assert_eq!(row.1.as_deref(), Some("ident_zzz"));
    assert!(row.2.is_some());
    assert!(row.3.is_some());
    assert_eq!(row.4.as_deref(), Some("projects/myapp/environments/dev"));
}
