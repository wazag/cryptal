//! Integration tests: `cryptal members` (assign / list / remove).

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers (mirrors mgmt_identities.rs pattern)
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

/// assign → list (shows identity + role) → remove → list (gone).
#[tokio::test]
async fn members_assign_list_remove() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);

    // Create a project and an identity via Rust client.
    client.create_project("myapp", "My App").await.unwrap();
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("test-svc", "svc").await.unwrap();

    // assign role viewer
    cmd_global(&h.socket)
        .args([
            "members",
            "assign",
            "--identity",
            &identity.id,
            "--role",
            "viewer",
            "--project",
            "myapp",
            "--quiet",
        ])
        .assert()
        .success();

    // list shows identity_id and role
    let out = cmd_global(&h.socket)
        .args(["members", "list", "--project", "myapp"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&identity.id),
        "identity_id not in list output:\n{stdout}"
    );
    assert!(
        stdout.contains("viewer"),
        "'viewer' role not in list output:\n{stdout}"
    );

    // remove the assignment
    cmd_global(&h.socket)
        .args([
            "members",
            "remove",
            "--identity",
            &identity.id,
            "--project",
            "myapp",
            "--yes",
            "--quiet",
        ])
        .assert()
        .success();

    // list no longer contains the identity
    let out = cmd_global(&h.socket)
        .args(["members", "list", "--project", "myapp"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains(&identity.id),
        "removed identity_id still appears in list:\n{stdout}"
    );
}

/// --json list returns a parseable array with correct role and identity_id.
#[tokio::test]
async fn members_list_json_output() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);

    // Create project + identity + assign via Rust client.
    client.create_project("json-app", "JSON App").await.unwrap();
    client.create_identity_kind("bot", None).await.unwrap();
    let identity = client.create_identity("json-bot", "bot").await.unwrap();
    client
        .assign_member(Some("json-app"), &identity.id, "member")
        .await
        .unwrap();

    // --json members list
    let out = cmd_global(&h.socket)
        .args(["--json", "members", "list", "--project", "json-app"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: Vec<serde_json::Value> =
        serde_json::from_slice(&out.stdout).expect("valid JSON array from --json members list");

    assert_eq!(arr.len(), 1, "expected exactly 1 member, got {}", arr.len());
    assert_eq!(
        arr[0]["role"].as_str(),
        Some("member"),
        "role mismatch: {:?}",
        arr[0]["role"]
    );
    assert_eq!(
        arr[0]["identity_id"].as_str(),
        Some(identity.id.as_str()),
        "identity_id mismatch: {:?}",
        arr[0]["identity_id"]
    );
}
