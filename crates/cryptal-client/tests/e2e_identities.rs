use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use std::{process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_for_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon socket never appeared at {}", path.display());
}

fn assert_status(err: cryptal_client::ClientError, expected: u16) {
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, expected),
        other => panic!("expected ApiError {expected}, got {other:?}"),
    }
}

#[tokio::test]
async fn identity_kinds_identities_and_tokens_roundtrip() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("cryptal.sock");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();

    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    wait_for_socket(&sock).await;

    let client = Client::unix(&sock);

    // Kinds: list seeded, add bot.
    let kinds = client.list_identity_kinds().await.unwrap();
    let slugs: Vec<&str> = kinds
        .identity_kinds
        .iter()
        .map(|k| k.slug.as_str())
        .collect();
    assert!(slugs.contains(&"user"));
    assert!(slugs.contains(&"service-account"));

    let bot = client
        .create_identity_kind("bot", Some("CI bot"))
        .await
        .unwrap();
    assert_eq!(bot.slug, "bot");

    // Bad slug → 400.
    let err = client
        .create_identity_kind("Bad Slug", None)
        .await
        .unwrap_err();
    assert_status(err, 400);

    // Identities CRUD.
    let ident = client
        .create_identity("ci-prod", "service-account")
        .await
        .unwrap();
    assert_eq!(ident.name, "ci-prod");

    let got = client.get_identity(&ident.id).await.unwrap();
    assert_eq!(got.id, ident.id);

    let list = client.list_identities().await.unwrap();
    assert_eq!(list.identities.len(), 1);

    let renamed = client
        .update_identity(&ident.id, Some("ci-prod-v2"), None)
        .await
        .unwrap();
    assert_eq!(renamed.name, "ci-prod-v2");

    // Unknown kind → 400.
    let err = client
        .create_identity("x", "nonexistent-kind")
        .await
        .unwrap_err();
    assert_status(err, 400);

    // Unknown id → 404.
    let err = client.get_identity("01HNOPE").await.unwrap_err();
    assert_status(err, 404);

    // Mint returns plaintext + meta.
    let mint = client
        .mint_token(&ident.id, &["project:*:read".into()], None)
        .await
        .unwrap();
    assert!(mint.token.starts_with("cryp_"), "{}", mint.token);
    assert_eq!(mint.token.len(), 48);

    // List returns meta only.
    let tokens = client.list_tokens(&ident.id).await.unwrap();
    assert_eq!(tokens.tokens.len(), 1);
    assert_eq!(tokens.tokens[0].scope, vec!["project:*:read".to_string()]);

    // Bad capability → 400.
    let err = client
        .mint_token(&ident.id, &["nope".into()], None)
        .await
        .unwrap_err();
    assert_status(err, 400);

    // Revoke; second revoke → 404.
    client.revoke_token(&mint.meta.id).await.unwrap();
    let err = client.revoke_token(&mint.meta.id).await.unwrap_err();
    assert_status(err, 404);

    // Cleanup.
    client.delete_identity(&ident.id).await.unwrap();
    client.delete_identity_kind("bot").await.unwrap();

    child.kill().ok();
    child.wait().ok();
}
