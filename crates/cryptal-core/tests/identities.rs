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
    let i = s.create_identity("ci-prod", "service-account").unwrap();
    assert_eq!(i.name, "ci-prod");
    assert_eq!(i.kind, "service-account");

    let g = s.get_identity(&i.id).unwrap();
    assert_eq!(g, i);

    assert_eq!(s.list_identities().unwrap().len(), 1);

    let updated = s
        .update_identity(&i.id, Some("ci-prod-v2"), None)
        .unwrap();
    assert_eq!(updated.name, "ci-prod-v2");

    let rekinded = s.update_identity(&i.id, None, Some("user")).unwrap();
    assert_eq!(rekinded.kind, "user");

    s.delete_identity(&i.id).unwrap();
    assert!(matches!(s.get_identity(&i.id), Err(CoreError::NotFound(_))));
}

#[test]
fn create_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let err = s.create_identity("x", "nonexistent-kind").unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn update_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let i = s.create_identity("x", "user").unwrap();
    assert!(matches!(
        s.update_identity(&i.id, None, Some("nope")),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn delete_kind_in_use_rejected() {
    let (_d, s) = new_store();
    s.create_identity_kind("bot", None).unwrap();
    s.create_identity("the-bot", "bot").unwrap();
    let err = s.delete_identity_kind("bot").unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn name_validation() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity("", "user"),
        Err(CoreError::Invalid(_))
    ));
    let too_long = "x".repeat(129);
    assert!(matches!(
        s.create_identity(&too_long, "user"),
        Err(CoreError::Invalid(_))
    ));
}
