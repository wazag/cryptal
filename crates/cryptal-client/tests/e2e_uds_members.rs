//! UDS (trusted path) members API roundtrip.
//!
//! Tests: create project + identity, assign viewer, list shows it, remove, list empty.

use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use std::{process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket never appeared at {}", path.display());
}

#[tokio::test]
async fn members_project_scoped_roundtrip() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("c.sock");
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
    wait_socket(&sock).await;

    let client = Client::unix(&sock);

    // Create project and identity.
    client.create_project("myapp", "My App").await.unwrap();
    let identity = client
        .create_identity("ci-runner", "service-account")
        .await
        .unwrap();

    // Assign viewer on myapp.
    let dto = client
        .assign_member(Some("myapp"), &identity.id, "viewer")
        .await
        .unwrap();
    assert_eq!(dto.role, "viewer");
    assert_eq!(dto.identity_id, identity.id);
    assert_eq!(dto.project.as_deref(), Some("myapp"));

    // List shows it.
    let resp = client.list_members(Some("myapp")).await.unwrap();
    assert_eq!(resp.members.len(), 1);
    assert_eq!(resp.members[0].role, "viewer");

    // Remove.
    client
        .remove_member(Some("myapp"), &identity.id, None)
        .await
        .unwrap();

    // List now empty.
    let resp = client.list_members(Some("myapp")).await.unwrap();
    assert!(resp.members.is_empty());

    child.kill().ok();
    child.wait().ok();
}

#[tokio::test]
async fn members_instance_scoped_roundtrip() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("c.sock");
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
    wait_socket(&sock).await;

    let client = Client::unix(&sock);
    let identity = client
        .create_identity("ops-user", "service-account")
        .await
        .unwrap();

    // Assign owner at instance scope.
    let dto = client
        .assign_member(None, &identity.id, "owner")
        .await
        .unwrap();
    assert_eq!(dto.role, "owner");
    assert!(dto.project.is_none());

    // List instance members.
    let resp = client.list_members(None).await.unwrap();
    assert!(resp.members.iter().any(|m| m.identity_id == identity.id));

    // Remove specific role.
    client
        .remove_member(None, &identity.id, Some("owner"))
        .await
        .unwrap();

    let resp = client.list_members(None).await.unwrap();
    assert!(!resp.members.iter().any(|m| m.identity_id == identity.id));

    child.kill().ok();
    child.wait().ok();
}

#[tokio::test]
async fn assign_bad_role_returns_400() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("c.sock");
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
    wait_socket(&sock).await;

    let client = Client::unix(&sock);
    client.create_project("app", "App").await.unwrap();
    let identity = client
        .create_identity("user", "service-account")
        .await
        .unwrap();

    let err = client
        .assign_member(Some("app"), &identity.id, "superuser")
        .await
        .unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => {
            assert_eq!(status, 400, "bad role must return 400")
        }
        other => panic!("expected 400 Api error, got: {other:?}"),
    }

    child.kill().ok();
    child.wait().ok();
}
