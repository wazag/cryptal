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
async fn full_secret_lifecycle() {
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

    let envs = client.list_environments("myapp").await.unwrap();
    assert_eq!(envs.environments.len(), 3);

    let folder = client
        .create_folder("myapp", "dev", "/", "db")
        .await
        .unwrap();
    assert_eq!(folder.path, "/db");

    let put = client
        .put_secret("myapp", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();
    assert_eq!(put.value, "localhost");
    assert_eq!(put.current_version, 1);

    let put2 = client
        .put_secret("myapp", "dev", "/db", "host", "127.0.0.1", None)
        .await
        .unwrap();
    assert_eq!(put2.value, "127.0.0.1");
    assert_eq!(put2.current_version, 2);

    let got = client
        .get_secret("myapp", "dev", "/db", "host", false, false)
        .await
        .unwrap();
    assert_eq!(got.value, "127.0.0.1");

    let listed = client
        .list_secrets("myapp", "dev", "/", true, false, &[], false)
        .await
        .unwrap();
    assert_eq!(listed.secrets.len(), 1);
    assert_eq!(listed.secrets[0].path, "/db");

    client
        .delete_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    let after = client
        .list_secrets("myapp", "dev", "/", true, false, &[], false)
        .await
        .unwrap();
    assert!(after.secrets.is_empty());

    child.kill().ok();
    child.wait().ok();
}
