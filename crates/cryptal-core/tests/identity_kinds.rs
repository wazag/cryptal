use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn list_returns_seeded_kinds() {
    let (_d, s) = new_store();
    let kinds = s.list_identity_kinds().unwrap();
    let slugs: Vec<&str> = kinds.iter().map(|k| k.slug.as_str()).collect();
    assert!(slugs.contains(&"user"), "got: {slugs:?}");
    assert!(slugs.contains(&"service-account"), "got: {slugs:?}");
}

#[test]
fn create_and_delete_kind() {
    let (_d, s) = new_store();
    let k = s.create_identity_kind("bot", Some("CI bot"), None).unwrap();
    assert_eq!(k.slug, "bot");
    assert_eq!(k.description.as_deref(), Some("CI bot"));
    s.delete_identity_kind("bot", None).unwrap();
    assert!(
        !s.list_identity_kinds()
            .unwrap()
            .iter()
            .any(|k| k.slug == "bot")
    );
}

#[test]
fn create_kind_with_bad_slug_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity_kind("", None, None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_identity_kind("Bad Slug", None, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn create_duplicate_kind_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity_kind("user", None, None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn delete_unknown_kind_returns_not_found() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.delete_identity_kind("nonexistent", None),
        Err(CoreError::NotFound(_))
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
fn create_identity_kind_records_audit_event() {
    let (dir, s) = new_store();
    s.create_identity_kind("bot", Some("Robot accounts"), Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "identity_kind:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert_eq!(row.2, None, "project_id should be NULL");
    assert_eq!(row.3, None, "env_id should be NULL");
    assert_eq!(row.4.as_deref(), Some("identity-kinds/bot"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["description"], "Robot accounts");
}

#[test]
fn delete_identity_kind_records_audit_event() {
    let (dir, s) = new_store();
    s.create_identity_kind("bot", None, None).unwrap();
    s.delete_identity_kind("bot", Some("ident_xyz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "identity_kind:delete");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    assert_eq!(row.2, None);
    assert_eq!(row.3, None);
    assert_eq!(row.4.as_deref(), Some("identity-kinds/bot"));
}
