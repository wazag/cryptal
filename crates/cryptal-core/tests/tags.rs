use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    (dir, s)
}

#[test]
fn tag_crud_round_trip() {
    let (_d, s) = store();
    let t = s.create_tag("myapp", "db", Some("#3aa"), None).unwrap();
    assert_eq!(t.slug, "db");
    assert_eq!(t.color.as_deref(), Some("#3aa"));

    let got = s.get_tag("myapp", "db").unwrap();
    assert_eq!(got.id, t.id);

    let list = s.list_tags("myapp").unwrap();
    assert_eq!(list.len(), 1);

    let renamed = s
        .update_tag("myapp", "db", Some("database"), Some("#ffffff"), None)
        .unwrap();
    assert_eq!(renamed.slug, "database");
    assert_eq!(renamed.color.as_deref(), Some("#ffffff"));

    s.delete_tag("myapp", "database", None).unwrap();
    assert!(matches!(
        s.get_tag("myapp", "database"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_slug_rejected_with_already_exists() {
    let (_d, s) = store();
    s.create_tag("myapp", "db", None, None).unwrap();
    assert!(matches!(
        s.create_tag("myapp", "db", None, None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_slug_rejected_with_invalid() {
    let (_d, s) = store();
    assert!(matches!(
        s.create_tag("myapp", "Bad Slug!", None, None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_tag("myapp", "", None, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn valid_colors_accepted() {
    let (_d, s) = store();
    s.create_tag("myapp", "t1", Some("#fff"), None).unwrap();
    s.create_tag("myapp", "t2", Some("#fff0"), None).unwrap();
    s.create_tag("myapp", "t3", Some("#ffffff"), None).unwrap();
    s.create_tag("myapp", "t4", Some("#ffffff00"), None)
        .unwrap();
    s.create_tag("myapp", "t5", None, None).unwrap();
}

#[test]
fn invalid_colors_rejected() {
    let (_d, s) = store();
    for bad in ["red", "#xyz", "#ff", "rgb(1,2,3)", "fff", "#ffff00ff00"] {
        assert!(
            matches!(
                s.create_tag("myapp", "t", Some(bad), None),
                Err(CoreError::Invalid(_))
            ),
            "expected Invalid for color {bad:?}"
        );
    }
}

#[test]
fn missing_project_not_found() {
    let (_d, s) = store();
    assert!(matches!(s.list_tags("nope"), Err(CoreError::NotFound(_))));
}

use cryptal_core::FolderPath;

fn store_with_secret() -> (tempfile::TempDir, Storage) {
    let (dir, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db", None)
        .unwrap();
    s.put_secret(
        "myapp",
        "dev",
        &FolderPath::parse("/db").unwrap(),
        "host",
        "v1",
        None,
        None,
    )
    .unwrap();
    (dir, s)
}

fn pp(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn attach_idempotent() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();
    // Second attach is still Ok (idempotent), no AlreadyExists.
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();
}

#[test]
fn detach_idempotent_when_absent() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None, None).unwrap();
    // Detach before attach — still Ok.
    s.detach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();
}

#[test]
fn attach_missing_tag_404() {
    let (_d, s) = store_with_secret();
    assert!(matches!(
        s.attach_tag("myapp", "dev", &pp("/db"), "host", "nope", None),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn attach_missing_secret_404() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None, None).unwrap();
    assert!(matches!(
        s.attach_tag("myapp", "dev", &pp("/db"), "missing", "db", None),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn delete_tag_cascades_secret_tag() {
    use rusqlite::Connection;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db", None)
        .unwrap();
    s.put_secret("myapp", "dev", &pp("/db"), "host", "v1", None, None)
        .unwrap();
    let t = s.create_tag("myapp", "db", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();

    s.delete_tag("myapp", "db", None).unwrap();

    // Verify the secret_tag join row also vanished via FK cascade.
    let conn = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM secret_tag WHERE tag_id = ?1",
            rusqlite::params![t.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn get_secret_with_tags_returns_them() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", Some("#3aa"), None).unwrap();
    s.create_tag("myapp", "prod", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "prod", None)
        .unwrap();

    let got = s
        .get_secret("myapp", "dev", &pp("/db"), "host", true, false)
        .unwrap();
    let slugs: Vec<&str> = got.tags.iter().map(|t| t.slug.as_str()).collect();
    assert!(slugs.contains(&"db"));
    assert!(slugs.contains(&"prod"));
    let db_tag = got.tags.iter().find(|t| t.slug == "db").unwrap();
    assert_eq!(db_tag.color.as_deref(), Some("#3aa"));

    let plain = s
        .get_secret("myapp", "dev", &pp("/db"), "host", false, false)
        .unwrap();
    assert!(plain.tags.is_empty());
}

#[test]
fn list_secrets_filter_tags_and_match() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None, None).unwrap();
    s.create_tag("myapp", "prod", None, None).unwrap();

    // /db/host has only "db"; excluded when filter is ["db","prod"].
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();

    // Second secret carries BOTH "db" and "prod".
    s.put_secret("myapp", "dev", &pp("/db"), "user", "alice", None, None)
        .unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "user", "db", None)
        .unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "user", "prod", None)
        .unwrap();

    let filter = vec!["db".to_string(), "prod".to_string()];
    let filtered = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &filter, false)
        .unwrap();
    let names: Vec<&str> = filtered.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, vec!["user"]);

    let single = vec!["db".to_string()];
    let both = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &single, false)
        .unwrap();
    assert_eq!(both.len(), 2);

    let all = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &[], false)
        .unwrap();
    assert_eq!(all.len(), 2);
}

#[test]
fn list_secrets_include_tags_populates_them() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db", None)
        .unwrap();

    let with_tags = s
        .list_secrets("myapp", "dev", &pp("/db"), false, true, &[], false)
        .unwrap();
    assert_eq!(with_tags.len(), 1);
    assert_eq!(with_tags[0].tags.len(), 1);
    assert_eq!(with_tags[0].tags[0].slug, "db");

    let without = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &[], false)
        .unwrap();
    assert_eq!(without.len(), 1);
    assert!(without[0].tags.is_empty());
}

#[test]
fn attach_tag_persists_actor_id_and_timestamp() {
    use rusqlite::Connection;
    let (dir, s) = store_with_secret();
    s.create_tag("myapp", "prod", None, None).unwrap();
    s.attach_tag(
        "myapp",
        "dev",
        &pp("/db"),
        "host",
        "prod",
        Some("ident_abc"),
    )
    .unwrap();
    let row: (Option<String>, Option<i64>) = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id, attached_at FROM secret_tag LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0.as_deref(), Some("ident_abc"));
    assert!(row.1.unwrap() > 0);
}

#[test]
fn attach_tag_with_none_actor_still_sets_timestamp() {
    use rusqlite::Connection;
    let (dir, s) = store_with_secret();
    s.create_tag("myapp", "prod", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "prod", None)
        .unwrap();
    let row: (Option<String>, Option<i64>) = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id, attached_at FROM secret_tag LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(row.0.is_none());
    assert!(row.1.unwrap() > 0);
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
fn create_tag_records_audit_event() {
    let (dir, s) = store();
    s.create_tag("myapp", "critical", Some("#ff0000"), Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "tag:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert!(row.2.is_some());
    assert_eq!(row.3, None, "env_id should be NULL for tag CRUD");
    assert_eq!(row.4.as_deref(), Some("projects/myapp/tags/critical"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["slug"], "critical");
    assert_eq!(m["color"], "#ff0000");
}

#[test]
fn update_tag_records_audit_event() {
    let (dir, s) = store();
    s.create_tag("myapp", "critical", None, None).unwrap();
    s.update_tag(
        "myapp",
        "critical",
        None,
        Some("#00ff00"),
        Some("ident_xyz"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "tag:update");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["changed"], serde_json::json!(["color"]));
}

#[test]
fn delete_tag_records_audit_event() {
    let (dir, s) = store();
    s.create_tag("myapp", "critical", None, None).unwrap();
    s.delete_tag("myapp", "critical", Some("ident_del"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "tag:delete");
    assert_eq!(row.1.as_deref(), Some("ident_del"));
    assert_eq!(row.4.as_deref(), Some("projects/myapp/tags/critical"));
}

#[test]
fn attach_tag_records_audit_event() {
    let (dir, s) = store_with_secret();
    s.create_tag("myapp", "critical", None, None).unwrap();
    s.attach_tag(
        "myapp",
        "dev",
        &pp("/db"),
        "host",
        "critical",
        Some("ident_at"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "tag:attach");
    assert_eq!(row.1.as_deref(), Some("ident_at"));
    assert!(row.2.is_some());
    assert!(row.3.is_some());
    assert_eq!(
        row.4.as_deref(),
        Some("projects/myapp/environments/dev/secrets/db/host")
    );
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["tag"], "critical");
}

#[test]
fn detach_tag_records_audit_event() {
    let (dir, s) = store_with_secret();
    s.create_tag("myapp", "critical", None, None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "critical", None)
        .unwrap();
    s.detach_tag(
        "myapp",
        "dev",
        &pp("/db"),
        "host",
        "critical",
        Some("ident_det"),
    )
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "tag:detach");
    assert_eq!(row.1.as_deref(), Some("ident_det"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["tag"], "critical");
}
