//! Integration tests: `cryptal secrets` (get / set / list / delete).
//!
//! Each test boots a fresh daemon over a Unix domain socket in a temp dir,
//! then uses `assert_cmd` to exercise the `cryptal` binary.

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Test helpers (mirrored from auth_status.rs)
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

/// Create a project via the UDS client.
///
/// `create_project` automatically provisions `dev`, `staging`, and `prod`
/// environments, so callers should use one of those slugs.
async fn setup_project_env(socket: &Path, project: &str, _env: &str) {
    let client = Client::unix(socket);
    client.create_project(project, project).await.unwrap();
}

/// Build a `cryptal` command pre-loaded with context flags and no bleeding env.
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

/// Run a `cryptal` command with the given stdin bytes; return (status, stdout, stderr).
fn run_with_stdin(mut c: Command, input: &[u8]) -> std::process::Output {
    c.stdin(Stdio::piped());
    let mut child = c.spawn().expect("spawn failed");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input)
        .expect("write stdin");
    child.wait_with_output().expect("wait_with_output failed")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// set then get returns the exact value.
#[tokio::test]
async fn set_then_get_returns_exact_value() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj", "dev").await;

    // set
    cmd(&h.socket, "proj", "dev")
        .args(["secrets", "set", "MY_KEY", "hello-world"])
        .assert()
        .success();

    // get — stdout must be exactly "hello-world\n"
    let out = cmd(&h.socket, "proj", "dev")
        .args(["secrets", "get", "MY_KEY"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hello-world\n",
        "get stdout did not match"
    );
}

/// --stdin set then get matches.
#[tokio::test]
async fn set_stdin_then_get_matches() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj2", "dev").await;

    // set via stdin (no trailing newline — value must be stored verbatim)
    let set_out = run_with_stdin(
        {
            let mut c = cmd(&h.socket, "proj2", "dev");
            c.args(["secrets", "set", "STDIN_KEY", "--stdin"]);
            c
        },
        b"secretval",
    );
    assert!(
        set_out.status.success(),
        "stdin set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    // get
    let out = cmd(&h.socket, "proj2", "dev")
        .args(["secrets", "get", "STDIN_KEY"])
        .output()
        .unwrap();

    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "secretval\n",
        "stdin set value did not round-trip"
    );
}

/// --stdin strips exactly one trailing newline (simulating `echo value | ...`).
#[tokio::test]
async fn set_stdin_strips_one_trailing_newline() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj3", "dev").await;

    // "echo value" adds a newline — the CLI must strip it.
    let set_out = run_with_stdin(
        {
            let mut c = cmd(&h.socket, "proj3", "dev");
            c.args(["secrets", "set", "ECHO_KEY", "--stdin"]);
            c
        },
        b"myvalue\n",
    );
    assert!(
        set_out.status.success(),
        "stdin set failed: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );

    let out = cmd(&h.socket, "proj3", "dev")
        .args(["secrets", "get", "ECHO_KEY"])
        .output()
        .unwrap();

    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "myvalue\n",
        "trailing newline not stripped (or value corrupted)"
    );
}

/// list shows the name; without --reveal value does not appear; with --reveal it does.
#[tokio::test]
async fn list_hides_value_unless_reveal() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj4", "dev").await;

    let secret_value = "super-secret-12345";

    cmd(&h.socket, "proj4", "dev")
        .args(["secrets", "set", "LIST_KEY", secret_value])
        .assert()
        .success();

    // Without --reveal: name appears, value does NOT.
    let out = cmd(&h.socket, "proj4", "dev")
        .args(["secrets", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("LIST_KEY"),
        "secret name not in list output:\n{stdout}"
    );
    assert!(
        !stdout.contains(secret_value),
        "value leaked into list output without --reveal:\n{stdout}"
    );

    // With --reveal: value appears.
    let out = cmd(&h.socket, "proj4", "dev")
        .args(["secrets", "list", "--reveal"])
        .output()
        .unwrap();

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(secret_value),
        "value missing from list --reveal output:\n{stdout}"
    );
}

/// get on a missing name exits 4.
#[tokio::test]
async fn get_missing_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj5", "dev").await;

    let out = cmd(&h.socket, "proj5", "dev")
        .args(["secrets", "get", "DOES_NOT_EXIST"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 for missing secret, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// delete --yes then get exits 4.
#[tokio::test]
async fn delete_then_get_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj6", "dev").await;

    // set
    cmd(&h.socket, "proj6", "dev")
        .args(["secrets", "set", "DEL_KEY", "del-value"])
        .assert()
        .success();

    // delete
    cmd(&h.socket, "proj6", "dev")
        .args(["secrets", "delete", "DEL_KEY", "--yes"])
        .assert()
        .success();

    // get must now exit 4
    let out = cmd(&h.socket, "proj6", "dev")
        .args(["secrets", "get", "DEL_KEY"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 after delete, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// --json list parses as JSON with expected fields; value absent without --reveal.
#[tokio::test]
async fn json_list_parses_and_hides_value() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj7", "dev").await;

    cmd(&h.socket, "proj7", "dev")
        .args(["secrets", "set", "JSON_KEY", "json-val"])
        .assert()
        .success();

    let out = cmd(&h.socket, "proj7", "dev")
        .args(["--json", "secrets", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "JSON list array was empty");

    let first = &arr[0];
    assert!(first.get("name").is_some(), "missing 'name' field");
    assert!(
        first.get("current_version").is_some(),
        "missing 'current_version' field"
    );
    assert!(
        first.get("updated_at").is_some(),
        "missing 'updated_at' field"
    );

    // Value must NOT appear (no --reveal).
    assert!(
        first.get("value").is_none(),
        "value present in JSON without --reveal"
    );
}

/// --json get parses as JSON with value field present.
#[tokio::test]
async fn json_get_parses_with_value() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj8", "dev").await;

    cmd(&h.socket, "proj8", "dev")
        .args(["secrets", "set", "JGET_KEY", "jget-val"])
        .assert()
        .success();

    let out = cmd(&h.socket, "proj8", "dev")
        .args(["--json", "secrets", "get", "JGET_KEY"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let obj: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json get");

    assert_eq!(
        obj.get("name").and_then(|v| v.as_str()),
        Some("JGET_KEY"),
        "name field mismatch"
    );
    assert_eq!(
        obj.get("value").and_then(|v| v.as_str()),
        Some("jget-val"),
        "value field mismatch"
    );
    assert!(
        obj.get("current_version").is_some(),
        "missing current_version"
    );
}

/// delete without --yes on a non-tty exits 2 (usage error).
#[tokio::test]
async fn delete_without_yes_on_non_tty_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj9", "dev").await;

    cmd(&h.socket, "proj9", "dev")
        .args(["secrets", "set", "TTY_KEY", "tty-val"])
        .assert()
        .success();

    // No --yes, stdin is not a tty in test harness — should exit 2.
    let out = cmd(&h.socket, "proj9", "dev")
        .args(["secrets", "delete", "TTY_KEY"])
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

/// set with both positional value and --stdin exits 2 (usage error).
#[tokio::test]
async fn set_both_value_and_stdin_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj10", "dev").await;

    let out = run_with_stdin(
        {
            let mut c = cmd(&h.socket, "proj10", "dev");
            c.args(["secrets", "set", "DUAL_KEY", "explicit-value", "--stdin"]);
            c
        },
        b"stdin-value",
    );

    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 when both value and --stdin provided, got {:?}",
        out.status.code()
    );
}

/// set with neither positional value nor --stdin exits 2.
#[tokio::test]
async fn set_neither_value_nor_stdin_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;
    setup_project_env(&h.socket, "proj11", "dev").await;

    let out = cmd(&h.socket, "proj11", "dev")
        .args(["secrets", "set", "EMPTY_KEY"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 when no value provided, got {:?}",
        out.status.code()
    );
}
