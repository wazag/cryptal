//! Integration tests: `cryptal status`, `cryptal login`, `cryptal logout`.
//!
//! UDS tests boot the daemon over a Unix domain socket.
//! TCP/TLS login tests boot the daemon with `--listen-tcp` + a self-signed cert.

use assert_cmd::cargo::CommandCargoExt;
use assert_cmd::prelude::*;
use cryptal_client::Client;
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers (mirrored from cryptal-client/tests/e2e_tcp_tls.rs)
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

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_tcp_listening(port: u16) {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("TCP listener on port {port} never came up");
}

fn gen_cert(dir: &Path) -> (PathBuf, PathBuf) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    let mut params = CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "cryptal-test");
    params.distinguished_name = dn;
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, kp.serialize_pem()).unwrap();
    (cert_path, key_path)
}

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{nanos:08x}")
}

struct DaemonHandle {
    child: std::process::Child,
    uds_socket: PathBuf,
    tcp_port: Option<u16>,
    cert_path: Option<PathBuf>,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn spawn_uds_daemon(data_dir: &Path, sock_dir: &Path) -> DaemonHandle {
    let sock = sock_dir.join("c.sock");
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    let _ = rk_b64;
    DaemonHandle {
        child,
        uds_socket: sock,
        tcp_port: None,
        cert_path: None,
    }
}

fn spawn_tcp_daemon(tls_dir: &Path, data_dir: &Path, sock_dir: &Path) -> DaemonHandle {
    let sock = sock_dir.join("c.sock");
    let (cert_path, key_path) = gen_cert(tls_dir);
    let port = free_port();
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(&sock)
        .arg("--listen-tcp")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--tls-cert")
        .arg(&cert_path)
        .arg("--tls-key")
        .arg(&key_path)
        .spawn()
        .unwrap();
    DaemonHandle {
        child,
        uds_socket: sock,
        tcp_port: Some(port),
        cert_path: Some(cert_path),
    }
}

async fn mint_token(h: &DaemonHandle) -> String {
    let uds_client = Client::unix(&h.uds_socket);
    let name = format!("ci-{}", rand_suffix());
    let ident = uds_client
        .create_identity(&name, "service-account")
        .await
        .unwrap();
    // Assign owner role so RBAC enforcement on the TCP path allows projects:read
    // (used by `cryptal login` to validate the token).
    uds_client
        .assign_member(None, &ident.id, "owner")
        .await
        .unwrap();
    let mint = uds_client
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    mint.token
}

// ---------------------------------------------------------------------------
// UDS status tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn status_shows_local_uds_target() {
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");

    let h = spawn_uds_daemon(data_dir.path(), sock_dir.path());
    wait_for_socket(&h.uds_socket).await;

    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", h.uds_socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        // Unset env vars that might bleed from the test runner.
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .arg("status")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "status failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("local UDS"),
        "expected 'local UDS' in output:\n{stdout}"
    );
    // Token must never appear — and there is no token for UDS anyway.
    assert!(!stdout.contains("cryp_"), "token leaked into stdout");
}

#[tokio::test]
async fn status_json_parses() {
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");

    let h = spawn_uds_daemon(data_dir.path(), sock_dir.path());
    wait_for_socket(&h.uds_socket).await;

    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", h.uds_socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .arg("--json")
        .arg("status")
        .output()
        .unwrap();

    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert!(json.get("target").is_some(), "missing 'target' in JSON");
    assert!(
        json.get("token_present").is_some(),
        "missing 'token_present' in JSON"
    );
    assert!(json.get("project").is_some(), "missing 'project' in JSON");
    assert!(json.get("env").is_some(), "missing 'env' in JSON");
    assert!(json.get("path").is_some(), "missing 'path' in JSON");

    let target = json["target"].as_str().unwrap();
    assert!(
        target.contains("local UDS"),
        "target should contain 'local UDS': {target}"
    );

    // Token must never appear in JSON output.
    let raw = String::from_utf8_lossy(&out.stdout);
    assert!(!raw.contains("cryp_"), "token leaked into JSON output");
}

#[tokio::test]
async fn status_after_init_shows_context() {
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");
    let project_dir = tempdir().unwrap();

    let h = spawn_uds_daemon(data_dir.path(), sock_dir.path());
    wait_for_socket(&h.uds_socket).await;

    // Run `cryptal init` in project_dir.
    Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", h.uds_socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .current_dir(project_dir.path())
        .args(["init", "--project", "myapp", "--env", "dev"])
        .assert()
        .success();

    // Run `cryptal status` from a subdirectory — should walk up and find .cryptal.
    let subdir = project_dir.path().join("sub");
    std::fs::create_dir_all(&subdir).unwrap();

    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_SOCKET", h.uds_socket.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_PROJECT")
        .env_remove("CRYPTAL_ENV")
        .current_dir(&subdir)
        .arg("status")
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "status failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("myapp"),
        "expected project 'myapp' in output:\n{stdout}"
    );
    assert!(
        stdout.contains("dev"),
        "expected env 'dev' in output:\n{stdout}"
    );
}

// ---------------------------------------------------------------------------
// TCP login / logout tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_writes_cli_toml_and_logout_clears_it() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");

    let h = spawn_tcp_daemon(tls_dir.path(), data_dir.path(), sock_dir.path());
    wait_for_socket(&h.uds_socket).await;
    let port = h.tcp_port.unwrap();
    wait_tcp_listening(port).await;

    let token = mint_token(&h).await;
    let url = format!("https://127.0.0.1:{port}");
    let cert_path = h.cert_path.as_ref().unwrap();

    // login
    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_SOCKET")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .args([
            "login",
            "--url",
            &url,
            "--token",
            &token,
            "--trust-cert",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "login failed:\nstdout: {stdout}\nstderr: {stderr}"
    );

    // Token must never appear in stdout.
    assert!(
        !stdout.contains(&token),
        "token appeared in stdout: {stdout}"
    );
    assert!(
        stdout.contains("logged in"),
        "expected 'logged in' in stdout: {stdout}"
    );

    // cli.toml must exist and be mode 0600.
    assert!(cfg_path.exists(), "cli.toml not created");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "cli.toml mode should be 0600, got {mode:04o}");
    }

    // Token must not appear in the file contents either.
    let contents = std::fs::read_to_string(&cfg_path).unwrap();
    // The token IS stored in cli.toml (that's expected), but not in stdout.
    // Confirm url is there.
    assert!(
        contents.contains("127.0.0.1"),
        "expected url in cli.toml: {contents}"
    );

    // logout
    Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_SOCKET")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .arg("logout")
        .assert()
        .success()
        .stdout(predicates::str::contains("logged out"));

    // After logout the [remote] section should be gone.
    let contents = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(
        !contents.contains("[remote]"),
        "remote section still present after logout: {contents}"
    );
}

#[tokio::test]
async fn login_bad_token_exits_3() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");

    let h = spawn_tcp_daemon(tls_dir.path(), data_dir.path(), sock_dir.path());
    wait_for_socket(&h.uds_socket).await;
    let port = h.tcp_port.unwrap();
    wait_tcp_listening(port).await;

    let cert_path = h.cert_path.as_ref().unwrap();
    let url = format!("https://127.0.0.1:{port}");

    let out = Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_SOCKET")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .args([
            "login",
            "--url",
            &url,
            "--token",
            "cryp_this-is-not-valid",
            "--trust-cert",
            cert_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(3),
        "expected exit code 3 for bad token, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // cli.toml must NOT have been written (no credentials persisted on failure).
    assert!(
        !cfg_path.exists(),
        "cli.toml should not exist after failed login"
    );
}

#[tokio::test]
async fn logout_is_idempotent() {
    let cfg_dir = tempdir().unwrap();
    let cfg_path = cfg_dir.path().join("cli.toml");

    // Logout with no config written should succeed silently.
    Command::cargo_bin("cryptal")
        .unwrap()
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_SOCKET")
        .env_remove("CRYPTAL_URL")
        .env_remove("CRYPTAL_TOKEN")
        .arg("logout")
        .assert()
        .success()
        .stdout(predicates::str::contains("logged out"));
}
