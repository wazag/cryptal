//! Integration tests: `cryptal projects` (list / create / get / update / delete).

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

/// Build a `cryptal` command without project/env context flags.
fn cmd_global(socket: &Path) -> Command {
    let cfg_dir = Box::leak(Box::new(tempdir().unwrap()));
    let cfg_path = cfg_dir.path().join("cli.toml");
    let mut c = Command::cargo_bin("cryptal").unwrap();
    c.env("CRYPTAL_SOCKET", socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .env_remove("CRYPTAL_PATH")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN");
    c
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// create → get → list (slug appears) → update → list (new name appears) → delete.
#[tokio::test]
async fn projects_crud() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // create
    cmd_global(&h.socket)
        .args(["projects", "create", "my-proj", "--name", "My Project"])
        .assert()
        .success();

    // get shows slug
    let out = cmd_global(&h.socket)
        .args(["projects", "get", "my-proj"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("my-proj"),
        "slug not in get output:\n{stdout}"
    );
    assert!(
        stdout.contains("My Project"),
        "name not in get output:\n{stdout}"
    );

    // list shows slug
    let out = cmd_global(&h.socket)
        .args(["projects", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("my-proj"),
        "slug not in list output:\n{stdout}"
    );

    // update name
    cmd_global(&h.socket)
        .args(["projects", "update", "my-proj", "--name", "Renamed"])
        .assert()
        .success();

    // get reflects new name
    let out = cmd_global(&h.socket)
        .args(["projects", "get", "my-proj"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Renamed"),
        "updated name not reflected:\n{stdout}"
    );

    // delete
    cmd_global(&h.socket)
        .args(["projects", "delete", "my-proj", "--yes"])
        .assert()
        .success();
}

/// get on a missing slug exits 4.
#[tokio::test]
async fn projects_get_missing_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let out = cmd_global(&h.socket)
        .args(["projects", "get", "no-such-project"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 for missing project, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn projects_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // Create a project first so the route is reached.
    cmd_global(&h.socket)
        .args(["projects", "create", "del-proj", "--name", "Del"])
        .assert()
        .success();

    let out = cmd_global(&h.socket)
        .args(["projects", "delete", "del-proj"])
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

/// --json list parses as JSON array with slug field.
#[tokio::test]
async fn projects_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // Need a project in the list.
    let client = Client::unix(&h.socket);
    client
        .create_project("json-proj", "JSON Proj")
        .await
        .unwrap();

    let out = cmd_global(&h.socket)
        .args(["--json", "projects", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json projects list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "projects JSON list was empty");
    let first = &arr[0];
    assert!(first.get("slug").is_some(), "missing 'slug' field");
    assert!(first.get("name").is_some(), "missing 'name' field");
    assert!(
        first.get("created_at").is_some(),
        "missing 'created_at' field"
    );
}

/// --json get parses as JSON object.
#[tokio::test]
async fn projects_json_get() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("jget-proj", "JGet Proj")
        .await
        .unwrap();

    let out = cmd_global(&h.socket)
        .args(["--json", "projects", "get", "jget-proj"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let obj: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json projects get");
    assert_eq!(
        obj.get("slug").and_then(|v| v.as_str()),
        Some("jget-proj"),
        "slug mismatch"
    );
    assert_eq!(
        obj.get("name").and_then(|v| v.as_str()),
        Some("JGet Proj"),
        "name mismatch"
    );
}
