//! Integration tests: `cryptal tags` (list / create / get / update / delete / attach / detach).

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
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

/// Build a `cryptal` command with project flag only (for tags list/create/etc).
fn cmd_project(socket: &Path, project: &str) -> Command {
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

/// create → list shows slug → get → update slug → list shows new slug → delete → list no longer shows it.
#[tokio::test]
async fn tags_create_list_get_update_delete() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("tproj1", "Tag Project 1")
        .await
        .unwrap();

    // create tag
    cmd_project(&h.socket, "tproj1")
        .args(["tags", "create", "my-tag"])
        .assert()
        .success();

    // list shows slug
    let out = cmd_project(&h.socket, "tproj1")
        .args(["tags", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tags list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("my-tag"), "tag slug not in list:\n{stdout}");

    // get
    let out = cmd_project(&h.socket, "tproj1")
        .args(["tags", "get", "my-tag"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tags get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("my-tag"),
        "slug not in get output:\n{stdout}"
    );

    // update slug
    cmd_project(&h.socket, "tproj1")
        .args(["tags", "update", "my-tag", "--slug", "renamed-tag"])
        .assert()
        .success();

    // list shows new slug
    let out = cmd_project(&h.socket, "tproj1")
        .args(["tags", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("renamed-tag"),
        "renamed slug not in list:\n{stdout}"
    );
    assert!(
        !stdout.contains("my-tag"),
        "old slug still in list after rename:\n{stdout}"
    );

    // delete
    cmd_project(&h.socket, "tproj1")
        .args(["tags", "delete", "renamed-tag", "--yes"])
        .assert()
        .success();

    // list no longer shows it
    let out = cmd_project(&h.socket, "tproj1")
        .args(["tags", "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("renamed-tag"),
        "tag still in list after delete:\n{stdout}"
    );
}

/// create tag, create secret, attach tag to secret (via client + CLI), detach via CLI.
#[tokio::test]
async fn tags_attach_detach() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("tproj2", "Tag Project 2")
        .await
        .unwrap();

    // create a tag
    client.create_tag("tproj2", "env-tag", None).await.unwrap();

    // create a secret in dev env at /
    client
        .put_secret("tproj2", "dev", "/", "API_KEY", "s3cr3t", None)
        .await
        .unwrap();

    // attach tag via CLI
    cmd(&h.socket, "tproj2", "dev")
        .args([
            "tags", "attach", "API_KEY", "--tag", "env-tag", "--path", "/",
        ])
        .assert()
        .success();

    // verify tag is attached by listing secrets with include_tags via client
    let resp = client
        .list_secrets("tproj2", "dev", "/", false, true, &[], false)
        .await
        .unwrap();
    let secret = resp
        .secrets
        .iter()
        .find(|s| s.name == "API_KEY")
        .expect("API_KEY secret not found");
    assert!(
        secret.tags.iter().any(|t| t.slug == "env-tag"),
        "env-tag not attached to API_KEY; tags: {:?}",
        secret.tags
    );

    // detach tag via CLI
    cmd(&h.socket, "tproj2", "dev")
        .args([
            "tags", "detach", "API_KEY", "--tag", "env-tag", "--path", "/",
        ])
        .assert()
        .success();

    // verify tag is removed
    let resp = client
        .list_secrets("tproj2", "dev", "/", false, true, &[], false)
        .await
        .unwrap();
    let secret = resp
        .secrets
        .iter()
        .find(|s| s.name == "API_KEY")
        .expect("API_KEY secret not found");
    assert!(
        !secret.tags.iter().any(|t| t.slug == "env-tag"),
        "env-tag still attached after detach; tags: {:?}",
        secret.tags
    );
}

/// get a nonexistent tag → exit code 4.
#[tokio::test]
async fn tags_not_found_exits_4() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("tproj3", "Tag Project 3")
        .await
        .unwrap();

    let out = cmd_project(&h.socket, "tproj3")
        .args(["tags", "get", "no-such-tag"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(4),
        "expected exit 4 for not-found tag, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// delete without --yes on non-tty exits 2.
#[tokio::test]
async fn tags_delete_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("tproj4", "Tag Project 4")
        .await
        .unwrap();
    client
        .create_tag("tproj4", "todel-tag", None)
        .await
        .unwrap();

    let out = cmd_project(&h.socket, "tproj4")
        .args(["tags", "delete", "todel-tag"])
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

/// --json list parses as JSON array with expected fields.
#[tokio::test]
async fn tags_json_list() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client
        .create_project("tproj5", "Tag Project 5")
        .await
        .unwrap();
    client
        .create_tag("tproj5", "json-tag", Some("#aabbcc"))
        .await
        .unwrap();

    let out = cmd_project(&h.socket, "tproj5")
        .args(["--json", "tags", "list"])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "json tags list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let arr: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON from --json tags list");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "tags JSON list was empty");
    let first = &arr[0];
    assert!(first.get("slug").is_some(), "missing 'slug' field");
    assert!(first.get("id").is_some(), "missing 'id' field");
}
