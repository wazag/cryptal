//! CLI integration tests for `cryptal admin` rotation commands.
//!
//! Both tests spawn a real daemon with CRYPTAL_ROOT_KEY (env-backed), so
//! rotate-root-key returns persisted=false and the new key on stdout.

use assert_cmd::cargo::CommandCargoExt;
use cryptal_core::crypto::Key32;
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

#[tokio::test]
async fn cli_rotate_kms_key_yes_flag_succeeds() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = tmp.path().join("cryptal.sock");
    let _d = spawn_daemon(&data_dir, &sock);
    wait_socket(&sock).await;

    let output = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", sock.to_str().unwrap())
        .args(["admin", "rotate-kms-key", "--yes"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "exit code non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("re-wrapped"),
        "expected 're-wrapped' in stderr: {stderr}"
    );
}

#[tokio::test]
async fn cli_rotate_root_key_yes_flag_env_backed_prints_key_to_stdout() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = tmp.path().join("cryptal.sock");
    let _d = spawn_daemon(&data_dir, &sock);
    wait_socket(&sock).await;

    let output = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", sock.to_str().unwrap())
        .args(["admin", "rotate-root-key", "--yes"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "exit code non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // New key must appear on stdout (one line).
    let stdout = String::from_utf8_lossy(&output.stdout);
    let key_line = stdout.trim();
    assert!(
        !key_line.is_empty(),
        "expected new root key on stdout: {stdout:?}"
    );
    // Must be a valid Key32 base64.
    Key32::from_base64(key_line).expect("stdout must be a valid Key32 base64");

    // Warning must appear on stderr (key itself must not appear there).
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("SAVE THIS KEY"),
        "expected 'SAVE THIS KEY' warning in stderr: {stderr}"
    );
    assert!(
        !stderr.contains(key_line),
        "key must not appear in stderr: {stderr}"
    );
}

#[tokio::test]
async fn cli_rotation_status_json_returns_valid_response() {
    let tmp = tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = tmp.path().join("cryptal.sock");
    let _d = spawn_daemon(&data_dir, &sock);
    wait_socket(&sock).await;

    let output = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", sock.to_str().unwrap())
        .args(["admin", "rotation-status", "--json"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "exit code non-zero: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let resp: cryptal_proto::RotationStatusResponse =
        serde_json::from_str(&stdout).expect("stdout must be valid RotationStatusResponse JSON");
    // Both keys present with default values (no policy, no rotations).
    assert_eq!(resp.kms.rotation_count, 0);
    assert_eq!(resp.root.rotation_count, 0);
    assert!(resp.kms.policy_days.is_none());
    assert!(resp.root.policy_days.is_none());
}
