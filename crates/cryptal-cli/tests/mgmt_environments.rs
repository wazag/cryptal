//! Integration tests: `cryptal environments` (list / create / get / update / delete).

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

/// Build a `cryptal` command with --project set but no --env.
fn cmd_proj(socket: &Path, project: &str) -> Command {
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
        .arg(project);
    c
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// list shows the default environments seeded by create_project (dev, staging, prod).
#[tokio::test]
async fn environments_list_shows_defaults() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj1", "Env Project 1")
        .await
        .unwrap();

    let out = cmd_proj(&h.socket, "envproj1")
        .args(["environments", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Daemon seeds dev, staging, prod automatically.
    assert!(stdout.contains("dev"), "dev not in list:\n{stdout}");
    assert!(stdout.contains("staging"), "staging not in list:\n{stdout}");
    assert!(stdout.contains("prod"), "prod not in list:\n{stdout}");
}

/// create → get → list shows slug → update → delete.
#[tokio::test]
async fn environments_crud() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj2", "Env Project 2")
        .await
        .unwrap();

    // create a new env
    cmd_proj(&h.socket, "envproj2")
        .args(["environments", "create", "qa", "--name", "QA"])
        .assert()
        .success();

    // get shows slug and name
    let out = cmd_proj(&h.socket, "envproj2")
        .args(["environments", "get", "qa"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("qa"), "slug not in get:\n{stdout}");
    assert!(stdout.contains("QA"), "name not in get:\n{stdout}");

    // list shows qa
    let out = cmd_proj(&h.socket, "envproj2")
        .args(["environments", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("qa"), "qa not in list:\n{stdout}");

    // update name
    cmd_proj(&h.socket, "envproj2")
        .args(["environments", "update", "qa", "--name", "QA Renamed"])
        .assert()
        .success();

    // get reflects new name
    let out = cmd_proj(&h.socket, "envproj2")
        .args(["environments", "get", "qa"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("QA Renamed"),
        "updated name not reflected:\n{stdout}"
    );

    // delete
    cmd_proj(&h.socket, "envproj2")
        .args(["environments", "delete", "qa", "--yes"])
        .assert()
        .success();
}

/// get on a missing env slug exits 4.
#[tokio::test]
async fn environments_get_missing_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj3", "Env Project 3")
        .await
        .unwrap();

    let out = cmd_proj(&h.socket, "envproj3")
        .args(["environments", "get", "no-such-env"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 for missing env, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn environments_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj4", "Env Project 4")
        .await
        .unwrap();
    client
        .create_environment("envproj4", "todel", "To Delete", None)
        .await
        .unwrap();

    let out = cmd_proj(&h.socket, "envproj4")
        .args(["environments", "delete", "todel"])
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

/// --json list parses as JSON array.
#[tokio::test]
async fn environments_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj5", "Env Project 5")
        .await
        .unwrap();

    let out = cmd_proj(&h.socket, "envproj5")
        .args(["--json", "environments", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json environments list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "environments list was empty");
    let first = &arr[0];
    assert!(first.get("slug").is_some(), "missing 'slug' field");
    assert!(first.get("name").is_some(), "missing 'name' field");
    assert!(first.get("position").is_some(), "missing 'position' field");
}

/// create with --position and update with --position round-trips.
#[tokio::test]
async fn environments_position_flag() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj7", "Env Project 7")
        .await
        .unwrap();

    // create with explicit position
    cmd_proj(&h.socket, "envproj7")
        .args([
            "environments",
            "create",
            "alpha",
            "--name",
            "Alpha",
            "--position",
            "100",
        ])
        .assert()
        .success();

    // --json list shows position value
    let out = cmd_proj(&h.socket, "envproj7")
        .args(["--json", "environments", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = arr.as_array().unwrap();
    let alpha = arr
        .iter()
        .find(|e| e["slug"] == "alpha")
        .expect("alpha not found");
    assert_eq!(alpha["position"], 100, "position mismatch after create");

    // update position
    cmd_proj(&h.socket, "envproj7")
        .args(["environments", "update", "alpha", "--position", "200"])
        .assert()
        .success();

    // verify updated position
    let out = cmd_proj(&h.socket, "envproj7")
        .args(["--json", "environments", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let arr = arr.as_array().unwrap();
    let alpha = arr
        .iter()
        .find(|e| e["slug"] == "alpha")
        .expect("alpha not found after update");
    assert_eq!(alpha["position"], 200, "position mismatch after update");
}

/// `env` alias works the same as `environments`.
#[tokio::test]
async fn environments_alias_works() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("envproj6", "Env Project 6")
        .await
        .unwrap();

    let out = cmd_proj(&h.socket, "envproj6")
        .args(["env", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "`env list` alias failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
