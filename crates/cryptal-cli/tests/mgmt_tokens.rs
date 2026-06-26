//! Integration tests: `cryptal tokens` (mint / list / revoke).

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
// mint → list → revoke roundtrip
// ---------------------------------------------------------------------------

/// mint → stdout is non-empty token; stderr has metadata; list shows it; revoke removes it.
#[tokio::test]
async fn tokens_mint_list_revoke() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    // Create an identity to mint for.
    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("tok-test", "svc").await.unwrap();
    let identity_id = &identity.id;

    // Mint a token — plaintext must appear on stdout, NOT on stderr.
    let out = cmd_global(&h.socket)
        .args([
            "tokens",
            "mint",
            "--identity",
            identity_id,
            "--scope",
            "*:*:*",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "mint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // The plaintext token must be on stdout and be non-empty.
    let token_plaintext = stdout.trim().to_string();
    assert!(
        !token_plaintext.is_empty(),
        "expected non-empty token on stdout"
    );

    // The token must NOT appear on stderr (security requirement).
    assert!(
        !stderr.contains(&token_plaintext),
        "plaintext token leaked to stderr!\nstderr: {stderr}"
    );

    // Metadata (token id, scope) must appear on stderr.
    assert!(
        stderr.contains("token id:"),
        "expected metadata on stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("scope:"),
        "expected scope on stderr:\n{stderr}"
    );

    // Obtain the token ID from the metadata line on stderr.
    let token_id = stderr
        .lines()
        .find(|l| l.trim_start().starts_with("token id:"))
        .expect("no 'token id:' line on stderr")
        .split(':')
        .nth(1)
        .expect("no id after colon")
        .trim()
        .to_string();

    assert!(!token_id.is_empty(), "token id parsed from stderr is empty");

    // List shows the token (by ID).
    let out = cmd_global(&h.socket)
        .args(["tokens", "list", "--identity", identity_id])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        list_stdout.contains(&token_id),
        "token id not found in list output:\n{list_stdout}"
    );

    // --json list contains the token id.
    let out = cmd_global(&h.socket)
        .args(["--json", "tokens", "list", "--identity", identity_id])
        .output()
        .unwrap();
    assert!(out.status.success());
    let arr: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    let arr = arr.as_array().expect("expected JSON array");
    assert!(!arr.is_empty(), "tokens JSON list was empty");
    let ids: Vec<&str> = arr.iter().filter_map(|t| t["id"].as_str()).collect();
    assert!(
        ids.contains(&token_id.as_str()),
        "token id {token_id} not in JSON list: {ids:?}"
    );

    // Revoke the token.
    cmd_global(&h.socket)
        .args(["tokens", "revoke", &token_id, "--yes"])
        .assert()
        .success();

    // After revocation, list should not contain the token.
    let out = cmd_global(&h.socket)
        .args(["tokens", "list", "--identity", identity_id])
        .output()
        .unwrap();
    assert!(out.status.success());
    let list_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !list_stdout.contains(&token_id),
        "revoked token still appears in list:\n{list_stdout}"
    );
}

/// mint with --quiet: plaintext still on stdout, nothing on stderr.
#[tokio::test]
async fn tokens_mint_quiet_stdout_only() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("quiet-test", "svc").await.unwrap();

    let out = cmd_global(&h.socket)
        .args([
            "--quiet",
            "tokens",
            "mint",
            "--identity",
            &identity.id,
            "--scope",
            "secrets:*:read",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "quiet mint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // Token must be on stdout.
    assert!(!stdout.trim().is_empty(), "no token on stdout with --quiet");

    // Stderr must be empty with --quiet.
    assert!(
        stderr.trim().is_empty(),
        "expected empty stderr with --quiet, got:\n{stderr}"
    );
}

/// mint with --expires-in 1h → listed token has non-null expiry ≈ now_ms + 3_600_000.
///
/// The daemon stores all epoch timestamps in **milliseconds**; the CLI must
/// therefore write `expires_at` in ms, not seconds.
#[tokio::test]
async fn tokens_mint_expires_in() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("expiry-test", "svc").await.unwrap();

    let before_ms = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    cmd_global(&h.socket)
        .args([
            "tokens",
            "mint",
            "--identity",
            &identity.id,
            "--scope",
            "*:*:*",
            "--expires-in",
            "1h",
        ])
        .assert()
        .success();

    let after_ms = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;

    // Fetch list via client to inspect expiry.
    let resp = client.list_tokens(&identity.id).await.unwrap();
    assert!(!resp.tokens.is_empty(), "no tokens after mint");
    let tok = &resp.tokens[0];
    let expires_at = tok.expires_at.expect("expected non-null expires_at");

    // expires_at must be an absolute ms epoch ≈ now_ms + 3_600_000.
    // Allow 60 s (= 60_000 ms) of slack in both directions.
    let slack_ms = 60_000i64;
    let dur_ms = 3_600_000i64;
    assert!(
        expires_at >= before_ms + dur_ms - slack_ms && expires_at <= after_ms + dur_ms + slack_ms,
        "expires_at {expires_at} not in expected ms range [{}, {}]",
        before_ms + dur_ms - slack_ms,
        after_ms + dur_ms + slack_ms,
    );
}

/// revoke without --yes on non-tty exits 2.
#[tokio::test]
async fn tokens_revoke_without_yes_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("rev-test", "svc").await.unwrap();
    let resp = client
        .mint_token(&identity.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    let token_id = resp.meta.id;

    let out = cmd_global(&h.socket)
        .args(["tokens", "revoke", &token_id])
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

/// Bad --expires-in value exits 2 (Usage error).
#[tokio::test]
async fn tokens_mint_bad_expires_in_exits_2() {
    let h = spawn_daemon();
    wait_for_socket(&h.socket).await;

    let client = Client::unix(&h.socket);
    client.create_identity_kind("svc", None).await.unwrap();
    let identity = client.create_identity("badexp", "svc").await.unwrap();

    let out = cmd_global(&h.socket)
        .args([
            "tokens",
            "mint",
            "--identity",
            &identity.id,
            "--scope",
            "*:*:*",
            "--expires-in",
            "3weeks", // invalid unit
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2 for bad --expires-in, got {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}
