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
    let k = s.create_identity_kind("bot", Some("CI bot")).unwrap();
    assert_eq!(k.slug, "bot");
    assert_eq!(k.description.as_deref(), Some("CI bot"));
    s.delete_identity_kind("bot").unwrap();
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
        s.create_identity_kind("", None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_identity_kind("Bad Slug", None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn create_duplicate_kind_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity_kind("user", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn delete_unknown_kind_returns_not_found() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.delete_identity_kind("nonexistent"),
        Err(CoreError::NotFound(_))
    ));
}
