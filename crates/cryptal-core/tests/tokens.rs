use cryptal_core::{Capability, CoreError, Storage, crypto::Key32};
use rusqlite::Connection;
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
        .mint_token(&i.id, &caps(&["project:*:read"]), None, None)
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
        .mint_token(&i.id, &caps(&["project:*:read"]), None, None)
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
        .mint_token(&i.id, &caps(&["project:*:read"]), Some(0), None)
        .unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_then_verify_returns_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None, None)
        .unwrap();
    s.revoke_token(&mint.meta.id, None).unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_twice_second_is_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None, None)
        .unwrap();
    s.revoke_token(&mint.meta.id, None).unwrap();
    assert!(matches!(
        s.revoke_token(&mint.meta.id, None),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn list_tokens_returns_meta_only() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    s.mint_token(&i.id, &caps(&["project:*:read"]), None, None)
        .unwrap();
    s.mint_token(&i.id, &caps(&["project:*:write"]), None, None)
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
    s.mint_token(&i.id, &caps(&["project:*:read"]), None, None)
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
        s.mint_token(&i.id, &[], None, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn mint_for_unknown_identity_returns_not_found() {
    let (_d, s) = new_store();
    let err = s
        .mint_token("01HNOPE", &caps(&["project:*:read"]), None, None)
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_token_with_scopes_returns_both() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["secrets:*:read"]), None, None)
        .unwrap();
    let (ident, scopes) = s.verify_token_with_scopes(&mint.token).unwrap();
    assert_eq!(ident.id, i.id);
    assert_eq!(scopes, vec!["secrets:*:read".to_string()]);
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
fn mint_token_records_audit_event() {
    let (dir, s) = new_store();
    let ident = s.create_identity("ci", "service-account", None).unwrap();
    let scope = vec![Capability::parse("secrets:*:read").unwrap()];
    let mint = s
        .mint_token(&ident.id, &scope, None, Some("ident_abc"))
        .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "token:mint");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert_eq!(row.2, None);
    assert_eq!(row.3, None);
    assert_eq!(
        row.4.as_deref(),
        Some(format!("tokens/{}", mint.meta.id).as_str())
    );
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["scope"], serde_json::json!(["secrets:*:read"]));
    assert!(m["expires_at"].is_null());
}

#[test]
fn mint_token_audit_does_not_leak_plaintext() {
    let (dir, s) = new_store();
    let ident = s.create_identity("ci", "service-account", None).unwrap();
    let scope = vec![Capability::parse("secrets:*:read").unwrap()];
    let mint = s.mint_token(&ident.id, &scope, None, None).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    // metadata_json must not contain the plaintext OR the "cryp_" prefix
    assert!(
        !row.5.contains(&mint.token),
        "audit metadata leaked plaintext"
    );
    assert!(
        !row.5.contains("cryp_"),
        "audit metadata contains cryp_ marker"
    );
}

#[test]
fn revoke_token_records_audit_event() {
    let (dir, s) = new_store();
    let ident = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(
            &ident.id,
            &[Capability::parse("secrets:*:read").unwrap()],
            None,
            None,
        )
        .unwrap();
    s.revoke_token(&mint.meta.id, Some("ident_xyz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "token:revoke");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    assert_eq!(
        row.4.as_deref(),
        Some(format!("tokens/{}", mint.meta.id).as_str())
    );
}

// ── SHA-256 prefilter tests ───────────────────────────────────────────────────

/// Mint a token and verify it — should succeed via the fast (SHA-256 index) path.
#[test]
fn sha256_prefilter_fast_path_verify() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["secrets:*:read"]), None, None)
        .unwrap();
    // Fast path: the row has token_sha256 populated at mint time.
    let (ident, scopes) = s.verify_token_with_scopes(&mint.token).unwrap();
    assert_eq!(ident.id, i.id);
    assert_eq!(scopes, vec!["secrets:*:read".to_string()]);
}

/// An unknown/wrong token must return not_found even with the prefilter in place.
#[test]
fn sha256_prefilter_wrong_token_not_found() {
    let (_d, s) = new_store();
    let err = s
        .verify_token_with_scopes("cryp_thisdoesnotexist1234567890AA")
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

/// An expired token must still return :expired via the fast path.
#[test]
fn sha256_prefilter_expired_token_via_fast_path() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account", None).unwrap();
    // expires_at = 0  ⟹ already expired
    let mint = s
        .mint_token(&i.id, &caps(&["secrets:*:read"]), Some(0), None)
        .unwrap();
    let err = s.verify_token_with_scopes(&mint.token).unwrap_err();
    assert!(
        matches!(&err, CoreError::NotFound(msg) if msg.contains("expired")),
        "got: {err:?}"
    );
}

/// Simulate a legacy token row (token_sha256 IS NULL) and confirm it still
/// authenticates via the fallback scan.  After verification the column must be
/// backfilled so a second verify also works.
#[test]
fn sha256_prefilter_legacy_fallback_and_backfill() {
    let (dir, s) = new_store();
    let db_path = dir.path().join("cryptal.db");

    let i = s.create_identity("ci", "service-account", None).unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["secrets:*:read"]), None, None)
        .unwrap();

    // Wipe token_sha256 to simulate a pre-migration row.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE access_token SET token_sha256 = NULL WHERE id = ?1",
            rusqlite::params![mint.meta.id],
        )
        .unwrap();
    }

    // Fallback scan must still authenticate.
    let (ident, scopes) = s.verify_token_with_scopes(&mint.token).unwrap();
    assert_eq!(ident.id, i.id);
    assert_eq!(scopes, vec!["secrets:*:read".to_string()]);

    // After the fallback verify, token_sha256 must have been backfilled.
    {
        let conn = Connection::open(&db_path).unwrap();
        let sha_opt: Option<Vec<u8>> = conn
            .query_row(
                "SELECT token_sha256 FROM access_token WHERE id = ?1",
                rusqlite::params![mint.meta.id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            sha_opt.is_some(),
            "token_sha256 must be backfilled after fallback verify"
        );
        assert_eq!(
            sha_opt.unwrap(),
            cryptal_core::crypto::token_sha256(&mint.token),
            "backfilled digest must match crypto::token_sha256"
        );
    }

    // A second verify should now hit the fast path (sha256 is populated).
    let (ident2, _) = s.verify_token_with_scopes(&mint.token).unwrap();
    assert_eq!(ident2.id, i.id);
}

/// crypto::token_sha256 must be deterministic and exactly 32 bytes.
#[test]
fn crypto_token_sha256_deterministic_and_correct_length() {
    let tok = "cryp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let a = cryptal_core::crypto::token_sha256(tok);
    let b = cryptal_core::crypto::token_sha256(tok);
    assert_eq!(a.len(), 32, "SHA-256 must be 32 bytes");
    assert_eq!(a, b, "SHA-256 must be deterministic");
}
