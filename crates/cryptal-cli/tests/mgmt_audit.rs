//! Integration tests: `cryptal audit list`.

use assert_cmd::cargo::CommandCargoExt;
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

/// Build a `cryptal` command (global, no project/env flags).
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

/// Build a `cryptal` command with project flag only.
fn cmd_project(socket: &Path, project: &str) -> Command {
    let mut c = cmd_global(socket);
    c.arg("--project").arg(project);
    c
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// After creating a secret, `audit list` returns at least 1 event.
#[tokio::test]
async fn audit_returns_events_after_mutation() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("aproj1", "Audit Project 1")
        .await
        .unwrap();
    client
        .put_secret("aproj1", "dev", "/", "AUDIT_SECRET", "value", None)
        .await
        .unwrap();

    let out = cmd_global(&h.socket)
        .args(["audit", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "audit list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Should have at least one event (secret put)
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.trim().is_empty(),
        "audit list was empty after mutation"
    );
}

/// `audit list --json` parses as JSON array with expected fields.
#[tokio::test]
async fn audit_json_parses() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("aproj2", "Audit Project 2")
        .await
        .unwrap();
    client
        .put_secret("aproj2", "dev", "/", "JSON_SECRET", "value", None)
        .await
        .unwrap();

    let out = cmd_global(&h.socket)
        .args(["--json", "audit", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "audit list --json failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json audit list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "audit JSON list was empty after mutation");

    // Check fields exist on at least the first event
    let first = &arr[0];
    assert!(first.get("id").is_some(), "missing 'id' field");
    assert!(first.get("ts").is_some(), "missing 'ts' field");
    assert!(first.get("action").is_some(), "missing 'action' field");
}

/// `audit list --action secret:put` returns events; `--action tag:create` returns empty (or fewer) with limit.
#[tokio::test]
async fn audit_action_filter() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("aproj3", "Audit Project 3")
        .await
        .unwrap();
    client
        .put_secret("aproj3", "dev", "/", "FILTER_SECRET", "value", None)
        .await
        .unwrap();

    // --action secret:put should return >= 1 event
    let out = cmd_global(&h.socket)
        .args([
            "--json",
            "audit",
            "list",
            "--action",
            "secret:put",
            "--limit",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "audit list --action secret:put failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = arr.as_array().unwrap();
    assert!(!arr.is_empty(), "expected >=1 secret:put event, got 0");

    // --action tag:create should return 0 events (no tags were created)
    let out = cmd_global(&h.socket)
        .args([
            "--json",
            "audit",
            "list",
            "--action",
            "tag:create",
            "--limit",
            "5",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "audit list --action tag:create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = arr.as_array().unwrap();
    assert!(
        arr.is_empty(),
        "expected 0 tag:create events, got {}",
        arr.len()
    );
}

/// `audit list --project <proj>` filters by project.
#[tokio::test]
async fn audit_project_filter() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("aproj4a", "Audit Project 4A")
        .await
        .unwrap();
    client
        .create_project("aproj4b", "Audit Project 4B")
        .await
        .unwrap();
    client
        .put_secret("aproj4a", "dev", "/", "SECRET_A", "value", None)
        .await
        .unwrap();

    // filtered by aproj4a
    let out = cmd_project(&h.socket, "aproj4a")
        .args(["--json", "audit", "list", "--limit", "10"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "audit list with project filter failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let proj4a_events = arr.as_array().unwrap().len();

    // global (all projects)
    let out = cmd_global(&h.socket)
        .args(["--json", "audit", "list", "--limit", "10"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let global_events = arr.as_array().unwrap().len();

    // global should have >= project-specific events
    assert!(
        global_events >= proj4a_events,
        "global audit ({global_events}) should be >= project-scoped ({proj4a_events})"
    );
}
