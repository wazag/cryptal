//! CLI integration tests for `cryptal dynamic-secrets`.
//!
//! Tests cover:
//! - `provider set` followed by `provider list --json` (DSN must NOT appear)
//! - `leases list --json` on an empty project (returns empty array)
//!
//! Issuing real credentials requires a live Postgres DB, so `creds` is NOT
//! tested here.  The happy-path credential-issuance logic is covered at the
//! unit level in `cryptal-daemon` (`dynamic::tests::issue_lease_success`).

use assert_cmd::cargo::CommandCargoExt;
use cryptal_core::crypto::Key32;
use cryptal_proto::{LeaseListResponse, ProviderListResponse};
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_socket(path: &Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

struct DaemonHandle {
    child: std::process::Child,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn spawn_daemon(data_dir: &Path, uds_socket: &Path) -> DaemonHandle {
    let root_key = Key32::random();
    let rk_b64 = root_key.to_base64();
    let child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(uds_socket)
        .spawn()
        .unwrap();
    DaemonHandle { child }
}

/// Helper: run a cryptal CLI command with the given socket and env.
fn cli(sock: &Path) -> Command {
    let mut c = Command::cargo_bin("cryptal").unwrap();
    c.env("CRYPTAL_SOCKET", sock.to_str().unwrap());
    c
}

#[tokio::test]
async fn provider_set_then_list_json_no_dsn() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = tmp.path().join("cryptal.sock");
    let _d = spawn_daemon(&data_dir, &sock);
    wait_socket(&sock).await;

    // Create a project first.
    let out = cli(&sock)
        .args(["projects", "create", "myproj", "--name", "My Project"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "projects create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Set a provider.
    let out = cli(&sock)
        .env("CRYPTAL_PROJECT", "myproj")
        .args([
            "dynamic-secrets",
            "provider",
            "set",
            "primary",
            "--kind",
            "postgres",
            "--dsn",
            "postgres://admin:supersecret@localhost/db",
            "--ttl",
            "3600",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "provider set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // stderr should confirm, but must NOT contain the DSN
    assert!(
        !stderr.contains("supersecret"),
        "DSN leaked to stderr: {stderr}"
    );

    // List providers as JSON.
    let out = cli(&sock)
        .env("CRYPTAL_PROJECT", "myproj")
        .args(["dynamic-secrets", "provider", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "provider list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);

    // Must not contain the DSN anywhere.
    assert!(
        !stdout.contains("supersecret"),
        "DSN leaked to JSON output: {stdout}"
    );
    assert!(
        !stdout.contains("dsn"),
        "DSN field exposed in JSON output: {stdout}"
    );

    // Must be parseable as ProviderListResponse.
    let resp: ProviderListResponse =
        serde_json::from_str(&stdout).expect("stdout must be valid ProviderListResponse JSON");
    assert_eq!(resp.providers.len(), 1, "expected exactly 1 provider");
    let p = &resp.providers[0];
    assert_eq!(p.name, "primary");
    assert_eq!(p.kind, "postgres");
    assert_eq!(p.default_ttl_secs, 3600);
}

#[tokio::test]
async fn leases_list_json_empty_project() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = tmp.path().join("cryptal.sock");
    let _d = spawn_daemon(&data_dir, &sock);
    wait_socket(&sock).await;

    // Create a project.
    let out = cli(&sock)
        .args(["projects", "create", "emptyproj", "--name", "Empty"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // List leases (should be empty).
    let out = cli(&sock)
        .env("CRYPTAL_PROJECT", "emptyproj")
        .args(["dynamic-secrets", "leases", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "leases list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let resp: LeaseListResponse =
        serde_json::from_str(&stdout).expect("stdout must be valid LeaseListResponse JSON");
    assert!(
        resp.leases.is_empty(),
        "expected no leases in a fresh project"
    );

    // Confirm no password field in output.
    assert!(
        !stdout.contains("password"),
        "password field must not appear in leases list: {stdout}"
    );
}
