use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use rusqlite::Connection;
use std::{process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

#[tokio::test]
async fn uds_put_secret_records_null_actor_id() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = dir.path().join("c.sock");
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    wait_socket(&sock).await;

    let uds = Client::unix(&sock);
    uds.create_project("myapp", "My App").await.unwrap();
    uds.create_folder("myapp", "dev", "/", "db").await.unwrap();
    uds.put_secret("myapp", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();

    let c = Connection::open(data_dir.join("cryptal.db")).unwrap();
    let actor: Option<String> = c
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY version DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(actor.is_none(), "expected NULL, got {actor:?}");

    child.kill().ok();
    let _ = child.wait();
}
