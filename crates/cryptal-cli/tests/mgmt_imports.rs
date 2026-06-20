//! Integration tests: `cryptal imports` (list / create / delete).

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers (mirrors mgmt_folders.rs pattern)
// ---------------------------------------------------------------------------

async fn wait_for_socket(path: &Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon socket never appeared at {}", path.display());
}

struct DaemonHandle {
    child: std::process::Child,
    pub socket: std::path::PathBuf,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn spawn_daemon() -> DaemonHandle {
    let data_dir = Box::leak(Box::new(tempdir().unwrap()));
    let sock_dir = Box::leak(Box::new(tempfile::tempdir_in("/tmp").unwrap()));
    let sock = sock_dir.path().join("c.sock");
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir.path())
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    DaemonHandle {
        child,
        socket: sock,
    }
}

/// Build a `cryptal` command with project + env context flags.
fn cmd(socket: &Path, project: &str, env: &str) -> Command {
    let cfg_dir = Box::leak(Box::new(tempdir().unwrap()));
    let cfg_path = cfg_dir.path().join("cli.toml");
    let mut c = Command::cargo_bin("cryptal").unwrap();
    c.env("CRYPTAL_SOCKET", socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .env_remove("CRYPTAL_PATH")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .arg("--project")
        .arg(project)
        .arg("--env")
        .arg(env);
    c
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// create in dev importing from staging → list shows row with source_env_slug="staging" → delete by ID → list is empty.
#[tokio::test]
async fn imports_create_list_delete() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("iproj1", "Import Project 1")
        .await
        .unwrap();
    // Ensure both environments exist by creating a secret in each (environments are auto-created).
    client
        .put_secret("iproj1", "dev", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    client
        .put_secret("iproj1", "staging", "/", "DUMMY", "x", None)
        .await
        .unwrap();

    // create import: dev @ / imports from staging /
    cmd(&h.socket, "iproj1", "dev")
        .args([
            "imports",
            "create",
            "--source-env",
            "staging",
            "--source-path",
            "/",
        ])
        .assert()
        .success();

    // list shows the import
    let out = cmd(&h.socket, "iproj1", "dev")
        .args(["imports", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "imports list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("staging"),
        "source_env_slug not in imports list:\n{stdout}"
    );

    // extract the import ID from the list via client
    let resp = client
        .list_folder_imports("iproj1", "dev", "/")
        .await
        .unwrap();
    assert!(!resp.imports.is_empty(), "expected at least one import");
    let import_id = resp.imports[0].id.clone();

    // delete by ID
    cmd(&h.socket, "iproj1", "dev")
        .args(["imports", "delete", &import_id, "--yes"])
        .assert()
        .success();

    // list is now empty
    let out = cmd(&h.socket, "iproj1", "dev")
        .args(["imports", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("staging"),
        "import still in list after delete:\n{stdout}"
    );
}

/// create with --recursive → list shows recursive=true.
#[tokio::test]
async fn imports_create_recursive() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("iproj2", "Import Project 2")
        .await
        .unwrap();
    client
        .put_secret("iproj2", "dev", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    client
        .put_secret("iproj2", "staging", "/", "DUMMY", "x", None)
        .await
        .unwrap();

    cmd(&h.socket, "iproj2", "dev")
        .args([
            "imports",
            "create",
            "--source-env",
            "staging",
            "--source-path",
            "/",
            "--recursive",
        ])
        .assert()
        .success();

    let resp = client
        .list_folder_imports("iproj2", "dev", "/")
        .await
        .unwrap();
    assert!(!resp.imports.is_empty(), "expected at least one import");
    assert!(
        resp.imports[0].source_recursive,
        "expected recursive=true on the import"
    );
}

/// --json list parses as JSON array with expected fields.
#[tokio::test]
async fn imports_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("iproj3", "Import Project 3")
        .await
        .unwrap();
    client
        .put_secret("iproj3", "dev", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    client
        .put_secret("iproj3", "staging", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    client
        .create_folder_import("iproj3", "dev", "/", "staging", "/", false, None)
        .await
        .unwrap();

    let out = cmd(&h.socket, "iproj3", "dev")
        .args(["--json", "imports", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json imports list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json imports list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "imports JSON list was empty");
    let first = &arr[0];
    assert!(first.get("id").is_some(), "missing 'id' field");
    assert!(
        first.get("source_env_slug").is_some(),
        "missing 'source_env_slug' field"
    );
    assert!(
        first.get("source_path").is_some(),
        "missing 'source_path' field"
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn imports_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("iproj4", "Import Project 4")
        .await
        .unwrap();
    client
        .put_secret("iproj4", "dev", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    client
        .put_secret("iproj4", "staging", "/", "DUMMY", "x", None)
        .await
        .unwrap();
    let imp = client
        .create_folder_import("iproj4", "dev", "/", "staging", "/", false, None)
        .await
        .unwrap();

    let out = cmd(&h.socket, "iproj4", "dev")
        .args(["imports", "delete", &imp.id])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 without --yes on non-tty, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}
