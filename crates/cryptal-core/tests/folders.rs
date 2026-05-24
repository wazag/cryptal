use cryptal_core::{CoreError, FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App", None).unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn create_under_root_then_list() {
    let (_d, s) = store();
    let f = s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    assert_eq!(f.path, "/db");
    let kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert_eq!(kids.len(), 1);
    assert_eq!(kids[0].path, "/db");
}

#[test]
fn nested_create_and_list_immediate_only() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres")
        .unwrap();
    s.create_folder("myapp", "dev", &p("/db/postgres"), "prod")
        .unwrap();
    let root_kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert_eq!(root_kids.len(), 1);
    assert_eq!(root_kids[0].name, "db");
    let pg_kids = s.list_folders("myapp", "dev", &p("/db/postgres")).unwrap();
    assert_eq!(pg_kids.len(), 1);
    assert_eq!(pg_kids[0].name, "prod");
}

#[test]
fn rename_folder_updates_descendant_paths() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres")
        .unwrap();
    s.create_folder("myapp", "dev", &p("/db/postgres"), "prod")
        .unwrap();
    s.update_folder("myapp", "dev", &p("/db"), Some("dbs"), None)
        .unwrap();
    let leaf = s
        .get_folder_by_path("myapp", "dev", &p("/dbs/postgres/prod"))
        .unwrap();
    assert_eq!(leaf.path, "/dbs/postgres/prod");
}

#[test]
fn move_folder_subtree() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "src").unwrap();
    s.create_folder("myapp", "dev", &p("/src"), "team-a")
        .unwrap();
    s.create_folder("myapp", "dev", &p("/src/team-a"), "secrets")
        .unwrap();
    s.create_folder("myapp", "dev", &p("/"), "dest").unwrap();
    s.update_folder("myapp", "dev", &p("/src/team-a"), None, Some(&p("/dest")))
        .unwrap();
    assert!(
        s.get_folder_by_path("myapp", "dev", &p("/dest/team-a/secrets"))
            .is_ok()
    );
    assert!(matches!(
        s.get_folder_by_path("myapp", "dev", &p("/src/team-a")),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn delete_folder_cascades() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres")
        .unwrap();
    s.delete_folder("myapp", "dev", &p("/db")).unwrap();
    assert!(matches!(
        s.get_folder_by_path("myapp", "dev", &p("/db/postgres")),
        Err(CoreError::NotFound(_))
    ));
    let kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert!(kids.is_empty());
}

#[test]
fn root_cannot_be_deleted_or_renamed() {
    let (_d, s) = store();
    assert!(matches!(
        s.delete_folder("myapp", "dev", &p("/")),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.update_folder("myapp", "dev", &p("/"), Some("nope"), None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn duplicate_sibling_rejected() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    assert!(matches!(
        s.create_folder("myapp", "dev", &p("/"), "db"),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_path_rejected() {
    let (_d, s) = store();
    assert!(matches!(
        s.create_folder("myapp", "dev", &p("/"), "Bad Name"),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn rename_does_not_affect_underscore_wildcard_siblings() {
    // Regression: SQL LIKE treats `_` as a single-char wildcard.
    // /db_test and /dbatest are independent siblings; renaming /db_test
    // must NOT touch /dbatest or its descendants.
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db_test").unwrap();
    s.create_folder("myapp", "dev", &p("/db_test"), "leaf")
        .unwrap();
    s.create_folder("myapp", "dev", &p("/"), "dbatest").unwrap();
    s.create_folder("myapp", "dev", &p("/dbatest"), "leaf")
        .unwrap();

    s.update_folder("myapp", "dev", &p("/db_test"), Some("renamed"), None)
        .unwrap();

    // /dbatest must still exist at its original path.
    let dba = s
        .get_folder_by_path("myapp", "dev", &p("/dbatest"))
        .unwrap();
    assert_eq!(dba.path, "/dbatest");
    let dba_leaf = s
        .get_folder_by_path("myapp", "dev", &p("/dbatest/leaf"))
        .unwrap();
    assert_eq!(dba_leaf.path, "/dbatest/leaf");
    // /db_test descendants moved to /renamed.
    let renamed_leaf = s
        .get_folder_by_path("myapp", "dev", &p("/renamed/leaf"))
        .unwrap();
    assert_eq!(renamed_leaf.path, "/renamed/leaf");
}

#[test]
fn cannot_move_folder_into_own_subtree() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "a").unwrap();
    s.create_folder("myapp", "dev", &p("/a"), "b").unwrap();
    // Move /a into /a — same path
    assert!(matches!(
        s.update_folder("myapp", "dev", &p("/a"), None, Some(&p("/a"))),
        Err(CoreError::Invalid(_))
    ));
    // Move /a into /a/b — descendant
    assert!(matches!(
        s.update_folder("myapp", "dev", &p("/a"), None, Some(&p("/a/b"))),
        Err(CoreError::Invalid(_))
    ));
    // Sanity: moving /a into /b (separate sibling) is fine.
    s.create_folder("myapp", "dev", &p("/"), "c").unwrap();
    s.update_folder("myapp", "dev", &p("/a"), None, Some(&p("/c")))
        .unwrap();
    assert!(s.get_folder_by_path("myapp", "dev", &p("/c/a/b")).is_ok());
}

#[test]
fn create_folder_returns_real_parent_id() {
    let (_d, s) = store();
    let db = s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    // Root parent_id is some ULID, not None.
    assert!(db.parent_id.is_some(), "create_folder dropped parent_id");
    let pg = s
        .create_folder("myapp", "dev", &p("/db"), "postgres")
        .unwrap();
    assert_eq!(pg.parent_id.as_deref(), Some(db.id.as_str()));
}
