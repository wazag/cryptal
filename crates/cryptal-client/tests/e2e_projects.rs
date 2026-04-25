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
async fn create_list_roundtrip() {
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
    let p = client.create_project("myapp", "My App").await.unwrap();
    assert_eq!(p.slug, "myapp");

    let list = client.list_projects().await.unwrap();
    assert_eq!(list.projects.len(), 1);

    client.delete_project("myapp").await.unwrap();

    child.kill().ok();
    child.wait().ok();
}
