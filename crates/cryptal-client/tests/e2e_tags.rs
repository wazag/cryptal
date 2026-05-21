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
async fn full_tag_lifecycle() {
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

    // Setup
    client.create_project("myapp", "My App").await.unwrap();
    client
        .create_folder("myapp", "dev", "/", "db")
        .await
        .unwrap();
    client
        .put_secret("myapp", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();

    // Tag CRUD
    let t = client
        .create_tag("myapp", "db", Some("#3aa"))
        .await
        .unwrap();
    assert_eq!(t.slug, "db");
    assert_eq!(t.color.as_deref(), Some("#3aa"));

    let listed = client.list_tags("myapp").await.unwrap();
    assert_eq!(listed.tags.len(), 1);

    // Attach
    client
        .attach_tag("myapp", "dev", "/db", "host", "db")
        .await
        .unwrap();

    // get_secret with include_tags=true returns the tag
    let with_tags = client
        .get_secret("myapp", "dev", "/db", "host", true, false)
        .await
        .unwrap();
    assert_eq!(with_tags.tags.len(), 1);
    assert_eq!(with_tags.tags[0].slug, "db");

    // get_secret with include_tags=false returns empty
    let plain = client
        .get_secret("myapp", "dev", "/db", "host", false, false)
        .await
        .unwrap();
    assert!(plain.tags.is_empty());

    // list_secrets filter by tag finds it
    let filtered = client
        .list_secrets("myapp", "dev", "/", true, false, &["db".to_string()], false)
        .await
        .unwrap();
    assert_eq!(filtered.secrets.len(), 1);

    // Detach + verify
    client
        .detach_tag("myapp", "dev", "/db", "host", "db")
        .await
        .unwrap();
    let after = client
        .get_secret("myapp", "dev", "/db", "host", true, false)
        .await
        .unwrap();
    assert!(after.tags.is_empty());

    // Delete tag
    client.delete_tag("myapp", "db").await.unwrap();

    child.kill().ok();
    child.wait().ok();
}
