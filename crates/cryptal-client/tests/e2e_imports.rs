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
async fn full_import_lifecycle() {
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

    // Setup: shared secret in staging:/shared; empty dev:/api
    client.create_project("myapp", "My App").await.unwrap();
    client
        .create_folder("myapp", "staging", "/", "shared")
        .await
        .unwrap();
    client
        .put_secret("myapp", "staging", "/shared", "db_url", "staging-db", None)
        .await
        .unwrap();
    client
        .create_folder("myapp", "dev", "/", "api")
        .await
        .unwrap();

    // Create import
    let imp = client
        .create_folder_import("myapp", "dev", "/api", "staging", "/shared", false, None)
        .await
        .unwrap();
    assert_eq!(imp.source_env_slug, "staging");
    assert_eq!(imp.source_path, "/shared");
    assert!(!imp.source_recursive);

    // List imports
    let imports = client
        .list_folder_imports("myapp", "dev", "/api")
        .await
        .unwrap();
    assert_eq!(imports.imports.len(), 1);

    // List secrets at /api WITHOUT include_imports: empty
    let plain = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], false)
        .await
        .unwrap();
    assert!(plain.secrets.is_empty());

    // List secrets at /api WITH include_imports=true: db_url with imported_from
    let resolved = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], true)
        .await
        .unwrap();
    assert_eq!(resolved.secrets.len(), 1);
    let s = &resolved.secrets[0];
    assert_eq!(s.name, "db_url");
    assert_eq!(s.value, "staging-db");
    let origin = s.imported_from.as_ref().unwrap();
    assert_eq!(origin.env, "staging");
    assert_eq!(origin.path, "/shared");

    // Delete import + verify
    client
        .delete_folder_import("myapp", "dev", &imp.id)
        .await
        .unwrap();
    let after = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], true)
        .await
        .unwrap();
    assert!(after.secrets.is_empty());

    child.kill().ok();
    child.wait().ok();
}
