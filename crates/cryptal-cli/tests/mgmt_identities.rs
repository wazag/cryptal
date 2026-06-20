//! Integration tests: `cryptal identities` and `cryptal identity-kinds`.

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers (mirrors mgmt_projects.rs pattern)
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
// identity-kinds tests
// ---------------------------------------------------------------------------

/// create → list (shows slug) → delete.
/// Note: the daemon seeds `user` and `service-account` kinds by default, so
/// we use a unique slug that cannot collide with those.
#[tokio::test]
async fn identity_kinds_crud() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    const SLUG: &str = "ci-custom-kind";

    // create
    cmd_global(&h.socket)
        .args([
            "identity-kinds",
            "create",
            SLUG,
            "--description",
            "A custom test kind",
        ])
        .assert()
        .success();

    // list shows the new slug
    let out = cmd_global(&h.socket)
        .args(["identity-kinds", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(SLUG), "slug not in list output:\n{stdout}");

    // delete
    cmd_global(&h.socket)
        .args(["identity-kinds", "delete", SLUG, "--yes"])
        .assert()
        .success();

    // list no longer contains the deleted slug
    let out = cmd_global(&h.socket)
        .args(["identity-kinds", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains(SLUG),
        "deleted slug still appears:\n{stdout}"
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn identity_kinds_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // create a kind to target
    let client = Client::unix(&h.socket);
    client.create_identity_kind("human", None).await.unwrap();

    let out = cmd_global(&h.socket)
        .args(["identity-kinds", "delete", "human"])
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
async fn identity_kinds_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_identity_kind("bot", Some("An automated bot"))
        .await
        .unwrap();

    let out = cmd_global(&h.socket)
        .args(["--json", "identity-kinds", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json identity-kinds list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "identity-kinds JSON list was empty");
    let first = &arr[0];
    assert!(first.get("slug").is_some(), "missing 'slug' field");
}

// ---------------------------------------------------------------------------
// identities tests
// ---------------------------------------------------------------------------

/// create (with a kind) → get → list → update → delete roundtrip.
#[tokio::test]
async fn identities_crud() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // Need a kind first.
    let client = Client::unix(&h.socket);
    client
        .create_identity_kind("svc", Some("Service"))
        .await
        .unwrap();

    // create
    cmd_global(&h.socket)
        .args([
            "identities",
            "create",
            "--name",
            "my-service",
            "--kind",
            "svc",
        ])
        .assert()
        .success();

    // list shows name and kind
    let out = cmd_global(&h.socket)
        .args(["identities", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("my-service"),
        "name not in list output:\n{stdout}"
    );
    assert!(stdout.contains("svc"), "kind not in list output:\n{stdout}");

    // Obtain the ID from list JSON to use in subsequent calls.
    let out = cmd_global(&h.socket)
        .args(["--json", "identities", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let id = arr[0]["id"].as_str().unwrap().to_string();

    // get shows id and name
    let out = cmd_global(&h.socket)
        .args(["identities", "get", &id])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&id), "id not in get output:\n{stdout}");
    assert!(
        stdout.contains("my-service"),
        "name not in get output:\n{stdout}"
    );

    // --json get parses correctly
    let out = cmd_global(&h.socket)
        .args(["--json", "identities", "get", &id])
        .output()
        .unwrap();
    assert!(out.status.success());
    let obj: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(
        obj["id"].as_str(),
        Some(id.as_str()),
        "id mismatch in json get"
    );
    assert_eq!(
        obj["name"].as_str(),
        Some("my-service"),
        "name mismatch in json get"
    );

    // update name
    let client2 = Client::unix(&h.socket);
    client2.create_identity_kind("svc2", None).await.unwrap();
    cmd_global(&h.socket)
        .args([
            "identities",
            "update",
            &id,
            "--name",
            "renamed-service",
            "--kind",
            "svc2",
        ])
        .assert()
        .success();

    // get reflects updated values
    let out = cmd_global(&h.socket)
        .args(["identities", "get", &id])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("renamed-service"),
        "updated name not reflected:\n{stdout}"
    );
    assert!(
        stdout.contains("svc2"),
        "updated kind not reflected:\n{stdout}"
    );

    // delete
    cmd_global(&h.socket)
        .args(["identities", "delete", &id, "--yes"])
        .assert()
        .success();

    // get after delete exits 4
    let out = cmd_global(&h.socket)
        .args(["identities", "get", &id])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 after delete, got {:?}",
        out.status.code()
    );
}

/// get on a missing ID exits 4.
#[tokio::test]
async fn identities_get_missing_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let out = cmd_global(&h.socket)
        .args(["identities", "get", "00000000-0000-0000-0000-000000000000"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 for missing identity, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn identities_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("del-me", "svc").await.unwrap();

    let out = cmd_global(&h.socket)
        .args(["identities", "delete", &identity.id])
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
