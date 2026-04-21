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
    let p = s.create_project("myapp", "My App").unwrap();
    assert_eq!(p.slug, "myapp");
    assert_eq!(s.get_project("myapp").unwrap().name, "My App");
    assert_eq!(s.list_projects().unwrap().len(), 1);
    let p2 = s.update_project_name("myapp", "Renamed").unwrap();
    assert_eq!(p2.name, "Renamed");
    assert!(p2.updated_at >= p.updated_at);
    s.delete_project("myapp").unwrap();
    assert!(matches!(
        s.get_project("myapp"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_slug_rejected() {
    let (_d, s) = new_store();
    s.create_project("a", "A").unwrap();
    assert!(matches!(
        s.create_project("a", "A2"),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_slug_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_project("", "x"),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_project("Bad Slug", "x"),
        Err(CoreError::Invalid(_))
    ));
}
