use cryptal_core::{CoreError, FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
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
