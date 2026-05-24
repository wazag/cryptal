use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn create_get_list_update_delete() {
    let (_d, s) = new_store();
    let p = s.create_project("myapp", "My App", None).unwrap();
    assert_eq!(p.slug, "myapp");
    assert_eq!(s.get_project("myapp").unwrap().name, "My App");
    assert_eq!(s.list_projects().unwrap().len(), 1);
    let p2 = s.update_project_name("myapp", "Renamed", None).unwrap();
    assert_eq!(p2.name, "Renamed");
    assert!(p2.updated_at >= p.updated_at);
    s.delete_project("myapp", None).unwrap();
    assert!(matches!(
        s.get_project("myapp"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_slug_rejected() {
    let (_d, s) = new_store();
    s.create_project("a", "A", None).unwrap();
    assert!(matches!(
        s.create_project("a", "A2", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_slug_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_project("", "x", None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_project("Bad Slug", "x", None),
        Err(CoreError::Invalid(_))
    ));
}

use rusqlite::Connection;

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
fn create_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert!(row.2.is_some(), "project_id should be populated");
    assert_eq!(row.3, None, "env_id should be NULL");
    assert_eq!(row.4.as_deref(), Some("projects/myapp"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["name"], "My App");
}

#[test]
fn update_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.update_project_name("myapp", "Renamed", Some("ident_xyz"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:update");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["changed"], serde_json::json!(["name"]));
}

#[test]
fn delete_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.delete_project("myapp", Some("ident_zzz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:delete");
    assert_eq!(row.1.as_deref(), Some("ident_zzz"));
    assert_eq!(row.4.as_deref(), Some("projects/myapp"));
}
