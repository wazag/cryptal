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
    let i = s
        .create_identity("ci-prod", "service-account", None)
        .unwrap();
    assert_eq!(i.name, "ci-prod");
    assert_eq!(i.kind, "service-account");

    let g = s.get_identity(&i.id).unwrap();
    assert_eq!(g, i);

    assert_eq!(s.list_identities().unwrap().len(), 1);

    let updated = s
        .update_identity(&i.id, Some("ci-prod-v2"), None, None)
        .unwrap();
    assert_eq!(updated.name, "ci-prod-v2");

    let rekinded = s.update_identity(&i.id, None, Some("user"), None).unwrap();
    assert_eq!(rekinded.kind, "user");

    s.delete_identity(&i.id, None).unwrap();
    assert!(matches!(s.get_identity(&i.id), Err(CoreError::NotFound(_))));
}

#[test]
fn create_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let err = s
        .create_identity("x", "nonexistent-kind", None)
        .unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn update_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let i = s.create_identity("x", "user", None).unwrap();
    assert!(matches!(
        s.update_identity(&i.id, None, Some("nope"), None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn delete_kind_in_use_rejected() {
    let (_d, s) = new_store();
    s.create_identity_kind("bot", None, None).unwrap();
    s.create_identity("the-bot", "bot", None).unwrap();
    let err = s.delete_identity_kind("bot", None).unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn name_validation() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity("", "user", None),
        Err(CoreError::Invalid(_))
    ));
    let too_long = "x".repeat(129);
    assert!(matches!(
        s.create_identity(&too_long, "user", None),
        Err(CoreError::Invalid(_))
    ));
}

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
    use rusqlite::Connection;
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
fn create_identity_records_audit_event() {
    let (dir, s) = new_store();
    let ident = s
        .create_identity("ci-prod", "service-account", Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "identity:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert_eq!(row.2, None);
    assert_eq!(row.3, None);
    assert_eq!(
        row.4.as_deref(),
        Some(format!("identities/{}", ident.id).as_str())
    );
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["name"], "ci-prod");
    assert_eq!(m["kind"], "service-account");
}

#[test]
fn update_identity_records_audit_event() {
    let (dir, s) = new_store();
    let ident = s
        .create_identity("ci-prod", "service-account", None)
        .unwrap();
    s.update_identity(&ident.id, Some("ci-prod-renamed"), None, Some("ident_xyz"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "identity:update");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["changed"], serde_json::json!(["name"]));
}

#[test]
fn delete_identity_records_audit_event() {
    let (dir, s) = new_store();
    let ident = s
        .create_identity("ci-prod", "service-account", None)
        .unwrap();
    s.delete_identity(&ident.id, Some("ident_zzz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "identity:delete");
    assert_eq!(row.1.as_deref(), Some("ident_zzz"));
    assert_eq!(
        row.4.as_deref(),
        Some(format!("identities/{}", ident.id).as_str())
    );
}
