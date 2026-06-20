//! Integration tests: `cryptal secrets get --resolve --imports` composes
//! personal shadow through folder imports.
//!
//! These tests boot a fresh daemon over UDS for setup, then create a TCP
//! listener + identity so that personal-secret writes are accepted.
//!
//! Note: the CLI has no `personal-secrets` subcommand, so personal overrides
//! are seeded directly via the Rust client API.

use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// Helpers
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

async fn wait_for_tcp(port: u16) {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("TCP port {port} never came up");
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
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

fn gen_cert(dir: &Path) -> (PathBuf, PathBuf) {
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

fn spawn_daemon_with_tcp(port: u16, cert_path: &Path, key_path: &Path) -> DaemonHandle {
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
        .arg("--listen-tcp")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--tls-cert")
        .arg(cert_path)
        .arg("--tls-key")
        .arg(key_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    DaemonHandle {
        child,
        socket: sock,
    }
}

fn cmd_tcp(port: u16, token: &str, cert_path: &Path, project: &str, env: &str) -> Command {
    let cfg_dir = Box::leak(Box::new(tempdir().unwrap()));
    let cfg_path = cfg_dir.path().join("cli.toml");
    let mut c = Command::cargo_bin("cryptal").unwrap();
    c.env("CRYPTAL_URL", format!("https://127.0.0.1:{port}"))
        .env("CRYPTAL_TOKEN", token)
        .env("CRYPTAL_TRUST_CERT", cert_path.to_str().unwrap())
        .env("CRYPTAL_CONFIG", cfg_path.to_str().unwrap())
        .env_remove("CRYPTAL_SOCKET")
        .arg("--project")
        .arg(project)
        .arg("--env")
        .arg(env);
    c
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resolve_imports_returns_personal_value() {
    let cert_dir = tempdir().unwrap();
    let (cert_path, key_path) = gen_cert(cert_dir.path());
    let port = free_port();
    let h = spawn_daemon_with_tcp(port, &cert_path, &key_path);
    wait_for_socket(&h.socket).await;
    wait_for_tcp(port).await;

    // Admin client (UDS).
    let admin = Client::unix(&h.socket);

    // Create project (provisions dev/staging/prod automatically).
    admin.create_project("myapp", "My App").await.unwrap();

    // staging:/shared → API_KEY = "shared-val"
    admin
        .create_folder("myapp", "staging", "/", "shared")
        .await
        .unwrap();
    admin
        .put_secret("myapp", "staging", "/shared", "API_KEY", "shared-val", None)
        .await
        .unwrap();

    // dev:/api imports from staging:/shared
    admin
        .create_folder("myapp", "dev", "/", "api")
        .await
        .unwrap();
    admin
        .create_folder_import("myapp", "dev", "/api", "staging", "/shared", false, None)
        .await
        .unwrap();

    // Create alice + assign member role + mint token.
    let ident = admin.create_identity("alice", "user").await.unwrap();
    admin
        .assign_member(Some("myapp"), &ident.id, "member")
        .await
        .unwrap();
    let mint = admin
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Alice sets a personal override via the Rust client (CLI has no personal-secrets subcommand).
    let alice = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&mint.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    alice
        .put_personal_secret("myapp", "dev", "/api", "API_KEY", "alice-personal", None)
        .await
        .unwrap();

    // --resolve --imports → personal value
    let out = cmd_tcp(port, &mint.token, &cert_path, "myapp", "dev")
        .args([
            "secrets",
            "get",
            "API_KEY",
            "--resolve",
            "--imports",
            "--path",
            "/api",
        ])
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "get --resolve --imports failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "alice-personal",
        "expected alice-personal"
    );

    // --imports only (no --resolve) → shared imported value
    let out2 = cmd_tcp(port, &mint.token, &cert_path, "myapp", "dev")
        .args(["secrets", "get", "API_KEY", "--imports", "--path", "/api"])
        .output()
        .unwrap();

    assert!(
        out2.status.success(),
        "get --imports failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out2.stdout).trim(),
        "shared-val",
        "expected shared-val without --resolve"
    );
}
