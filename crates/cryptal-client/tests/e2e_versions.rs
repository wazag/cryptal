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
async fn full_version_lifecycle() {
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

    client
        .put_secret("myapp", "dev", "/db", "host", "v1", Some("initial"))
        .await
        .unwrap();
    client
        .put_secret("myapp", "dev", "/db", "host", "v2", None)
        .await
        .unwrap();
    client
        .put_secret("myapp", "dev", "/db", "host", "v3", Some("typo fix"))
        .await
        .unwrap();

    let versions = client
        .list_versions_for_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    assert_eq!(versions.versions.len(), 3);
    assert_eq!(versions.versions[0].version, 3);
    assert_eq!(versions.versions[0].comment.as_deref(), Some("typo fix"));
    assert_eq!(versions.versions[2].version, 1);

    let v1 = client
        .get_secret_version("myapp", "dev", "/db", "host", 1)
        .await
        .unwrap();
    assert_eq!(v1.value, "v1");
    assert_eq!(v1.comment.as_deref(), Some("initial"));

    let restored = client
        .restore_secret_version("myapp", "dev", "/db", "host", 1, Some("revert"))
        .await
        .unwrap();
    assert_eq!(restored.current_version, 4);
    assert_eq!(restored.value, "v1");

    let listed = client
        .list_versions_for_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    assert_eq!(listed.versions.len(), 4);
    assert_eq!(listed.versions[0].comment.as_deref(), Some("revert"));

    child.kill().ok();
    child.wait().ok();
}
