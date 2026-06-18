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

#[tokio::test]
async fn prune_versions_over_uds() {
    let dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock = sock_dir.path().join("c.sock");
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

    client.create_project("myapp", "My App").await.unwrap();
    client
        .create_folder("myapp", "dev", "/", "db")
        .await
        .unwrap();

    // Push 5 versions.
    for i in 1..=5u32 {
        client
            .put_secret("myapp", "dev", "/db", "host", &format!("v{i}"), None)
            .await
            .unwrap();
    }

    // Prune keeping last 2.
    let resp = client
        .prune_versions("myapp", "dev", "/db", "host", 2, None)
        .await
        .unwrap();
    assert_eq!(resp.deleted, 3, "expected v1+v2+v3 pruned");

    // Verify only 2 versions remain and current still reads correctly.
    let versions = client
        .list_versions_for_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    assert_eq!(versions.versions.len(), 2);
    assert_eq!(versions.versions[0].version, 5);
    assert_eq!(versions.versions[1].version, 4);

    let current = client
        .get_secret("myapp", "dev", "/db", "host", false, false)
        .await
        .unwrap();
    assert_eq!(current.value, "v5");

    child.kill().ok();
    child.wait().ok();
}
