use cryptal_core::{Capability, CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

fn caps(strs: &[&str]) -> Vec<Capability> {
    strs.iter().map(|s| Capability::parse(s).unwrap()).collect()
}

#[test]
fn mint_returns_plaintext_with_expected_shape() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    assert!(mint.token.starts_with("cryp_"), "{}", mint.token);
    assert_eq!(mint.token.len(), 48);
    assert_eq!(mint.meta.identity_id, i.id);
    assert_eq!(mint.meta.scope, vec!["project:*:read".to_string()]);
    assert!(mint.meta.expires_at.is_none());
    assert!(mint.meta.last_used_at.is_none());
}

#[test]
fn verify_token_finds_owner_and_updates_last_used_at() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();

    let owner = s.verify_token(&mint.token).unwrap();
    assert_eq!(owner.id, i.id);

    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].last_used_at.is_some());
}

#[test]
fn verify_unknown_token_returns_not_found() {
    let (_d, s) = new_store();
    let err = s.verify_token("cryp_unknown").unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_malformed_token_returns_not_found() {
    let (_d, s) = new_store();
    let err = s.verify_token("not-a-token").unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_expired_token_returns_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), Some(0))
        .unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_then_verify_returns_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.revoke_token(&mint.meta.id).unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_twice_second_is_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.revoke_token(&mint.meta.id).unwrap();
    assert!(matches!(
        s.revoke_token(&mint.meta.id),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn list_tokens_returns_meta_only() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    s.mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.mint_token(&i.id, &caps(&["project:*:write"]), None)
        .unwrap();
    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert_eq!(tokens.len(), 2);
    // AccessTokenMeta has no plaintext field by type.
    let _: &str = tokens[0].id.as_str();
    let _: &Vec<String> = &tokens[0].scope;
}

#[test]
fn delete_identity_cascades_tokens() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    s.mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.delete_identity(&i.id, None).unwrap();
    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert!(tokens.is_empty());
}

#[test]
fn mint_with_empty_scope_rejected() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    assert!(matches!(
        s.mint_token(&i.id, &[], None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn mint_for_unknown_identity_returns_not_found() {
    let (_d, s) = new_store();
    let err = s
        .mint_token("01HNOPE", &caps(&["project:*:read"]), None)
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_token_with_scopes_returns_both() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["secrets:*:read"]), None)
        .unwrap();
    let (ident, scopes) = s.verify_token_with_scopes(&mint.token).unwrap();
    assert_eq!(ident.id, i.id);
    assert_eq!(scopes, vec!["secrets:*:read".to_string()]);
}
