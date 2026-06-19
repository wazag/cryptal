//! Integration tests: `cryptal init`.

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use std::{path::Path, process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_for_socket(path: &Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon socket never appeared at {}", path.display());
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn init_writes_dot_cryptal() {
    let project_dir = tempdir().unwrap();

    Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args(["init", "--project", "myapp", "--env", "dev"])
        .assert()
        .success();

    let dot = project_dir.path().join(".cryptal");
    assert!(dot.exists(), ".cryptal not created");

    let contents = std::fs::read_to_string(&dot).unwrap();
    assert!(
        contents.contains("project = \"myapp\""),
        ".cryptal missing project: {contents}"
    );
    assert!(
        contents.contains("env = \"dev\""),
        ".cryptal missing env: {contents}"
    );
}

#[test]
fn init_custom_path() {
    let project_dir = tempdir().unwrap();

    Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args([
            "init",
            "--project",
            "proj",
            "--env",
            "prod",
            "--path",
            "/secrets",
        ])
        .assert()
        .success();

    let dot = project_dir.path().join(".cryptal");
    let contents = std::fs::read_to_string(&dot).unwrap();
    assert!(
        contents.contains("path = \"/secrets\""),
        ".cryptal missing path: {contents}"
    );
}

#[test]
fn init_refuses_overwrite_without_force() {
    let project_dir = tempdir().unwrap();

    // First init succeeds.
    Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args(["init", "--project", "first", "--env", "dev"])
        .assert()
        .success();

    // Second init without --force should fail with exit code 2.
    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args(["init", "--project", "second", "--env", "staging"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 on overwrite without --force, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );

    // Contents must still be the original.
    let dot = project_dir.path().join(".cryptal");
    let contents = std::fs::read_to_string(&dot).unwrap();
    assert!(
        contents.contains("first"),
        "file was overwritten unexpectedly: {contents}"
    );
}

#[test]
fn init_force_overwrites() {
    let project_dir = tempdir().unwrap();

    Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args(["init", "--project", "first", "--env", "dev"])
        .assert()
        .success();

    Command::cargo_bin("cryptal")
        .unwrap()
        .current_dir(project_dir.path())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .args(["init", "--project", "second", "--env", "staging", "--force"])
        .assert()
        .success();

    let dot = project_dir.path().join(".cryptal");
    let contents = std::fs::read_to_string(&dot).unwrap();
    assert!(
        contents.contains("second"),
        "force overwrite did not take effect: {contents}"
    );
    assert!(
        !contents.contains("first"),
        "old content still present: {contents}"
    );
}

#[tokio::test]
async fn status_resolves_context_from_parent_dir() {
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");
    let project_dir = tempdir().unwrap();

    // Boot daemon (needed for status to connect and show target).
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let sock = sock_dir.path().join("c.sock");
    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir.path())
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    wait_for_socket(&sock).await;

    // Write .cryptal in project root.
    Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", sock.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .current_dir(project_dir.path())
        .args(["init", "--project", "walkapp", "--env", "staging"])
        .assert()
        .success();

    // Run status from a sub-subdirectory.
    let deep = project_dir.path().join("a").join("b").join("c");
    std::fs::create_dir_all(&deep).unwrap();

    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", sock.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .current_dir(&deep)
        .arg("status")
        .output()
        .unwrap();

    child.kill().ok();
    child.wait().ok();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "status failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("walkapp"),
        "expected project 'walkapp': {stdout}"
    );
    assert!(
        stdout.contains("staging"),
        "expected env 'staging': {stdout}"
    );
}
