//! Integration tests: `cryptal folders` (list / create / update / delete).

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers (mirrors secrets.rs pattern)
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

/// create → list shows path → delete.
#[tokio::test]
async fn folders_create_list_delete() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("fproj1", "Folder Project 1")
        .await
        .unwrap();

    // create folder under root
    cmd(&h.socket, "fproj1", "dev")
        .args(["folders", "create", "--parent", "/", "--name", "secrets"])
        .assert()
        .success();

    // list at root shows the new folder
    let out = cmd(&h.socket, "fproj1", "dev")
        .args(["folders", "list", "--path", "/"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "folders list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("secrets"),
        "folder name not in list:\n{stdout}"
    );

    // delete the folder
    cmd(&h.socket, "fproj1", "dev")
        .args(["folders", "delete", "/secrets", "--yes"])
        .assert()
        .success();

    // list no longer shows it
    let out = cmd(&h.socket, "fproj1", "dev")
        .args(["folders", "list", "--path", "/"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("secrets"),
        "folder still in list after delete:\n{stdout}"
    );
}

/// create a nested folder under a parent path.
#[tokio::test]
async fn folders_nested_create() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("fproj2", "Folder Project 2")
        .await
        .unwrap();

    // create parent
    cmd(&h.socket, "fproj2", "dev")
        .args(["folders", "create", "--parent", "/", "--name", "app"])
        .assert()
        .success();

    // create child
    cmd(&h.socket, "fproj2", "dev")
        .args(["folders", "create", "--parent", "/app", "--name", "db"])
        .assert()
        .success();

    // list under /app shows db
    let out = cmd(&h.socket, "fproj2", "dev")
        .args(["folders", "list", "--path", "/app"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list /app failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("db"), "/app/db not in list:\n{stdout}");
}

/// --json list parses as JSON array.
#[tokio::test]
async fn folders_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("fproj3", "Folder Project 3")
        .await
        .unwrap();

    // create a folder so the list isn't empty
    client
        .create_folder("fproj3", "dev", "/", "jsondir")
        .await
        .unwrap();

    let out = cmd(&h.socket, "fproj3", "dev")
        .args(["--json", "folders", "list", "--path", "/"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json folders list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "folders JSON list was empty");
    let first = &arr[0];
    assert!(first.get("path").is_some(), "missing 'path' field");
    assert!(first.get("name").is_some(), "missing 'name' field");
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn folders_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("fproj4", "Folder Project 4")
        .await
        .unwrap();
    client
        .create_folder("fproj4", "dev", "/", "todel")
        .await
        .unwrap();

    let out = cmd(&h.socket, "fproj4", "dev")
        .args(["folders", "delete", "/todel"])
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
