//! E2E tests for key rotation admin routes.
//!
//! Coverage:
//! - UDS (trusted): rotate-kms-key succeeds + secrets still readable.
//! - UDS (trusted): rotate-root-key (env-backed harness) returns persisted=false + new_root_key.
//! - TCP with non-owner token: 403 Forbidden.
//! - TCP with owner token: 200 OK.

use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::{Client, ClientError};
use cryptal_core::{Role, Storage, crypto::Key32};
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tempfile::tempdir;

// ── helpers ──────────────────────────────────────────────────────────────────

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_socket(path: &Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

async fn wait_tcp(port: u16) {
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

struct DaemonHandle {
    child: std::process::Child,
    tcp_port: u16,
    cert_path: PathBuf,
    uds_socket: PathBuf,
    data_dir: PathBuf,
    root_key: Key32,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// Spawn daemon with CRYPTAL_ROOT_KEY set (env-backed — cannot persist new key).
fn spawn_daemon(tls_dir: &Path, data_dir: &Path, uds_socket: &Path) -> DaemonHandle {
    let (cert_path, key_path) = gen_cert(tls_dir);
    let port = free_port();
    let root_key = Key32::random();
    let rk_b64 = root_key.to_base64();
    let child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(uds_socket)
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
        tcp_port: port,
        cert_path,
        uds_socket: uds_socket.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        root_key,
    }
}

/// Open a Storage handle on the daemon's database (same root key).
fn open_storage(h: &DaemonHandle) -> Storage {
    Storage::open(h.data_dir.join("cryptal.db"), h.root_key.clone()).expect("open daemon storage")
}

/// Build a TCP client for the daemon using the given token.
fn tcp_client(h: &DaemonHandle, token: &str) -> Client {
    Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap()
}

fn assert_403(err: ClientError) {
    match err {
        ClientError::Api { status, .. } => {
            assert_eq!(status, 403, "expected 403 Forbidden")
        }
        other => panic!("expected 403 Api error, got: {other:?}"),
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// UDS (trusted): rotate-kms-key succeeds and secrets are still readable afterwards.
#[tokio::test]
async fn uds_rotate_kms_key_succeeds_secrets_still_readable() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;

    let uds = Client::unix(&h.uds_socket);

    // Set up project / env / secret via the trusted UDS client.
    uds.create_project("rot-test", "Rotation Test")
        .await
        .unwrap();
    uds.create_folder("rot-test", "dev", "/", "svc")
        .await
        .unwrap();
    uds.put_secret("rot-test", "dev", "/svc", "MYSECRET", "hunter2", None)
        .await
        .unwrap();

    // Rotate the KMS key.
    let resp = uds.rotate_kms_key().await.unwrap();
    assert_eq!(resp.rotated_projects, 1, "expected 1 project re-wrapped");

    // Secret must still be readable after rotation.
    let secret = uds
        .get_secret("rot-test", "dev", "/svc", "MYSECRET", false, false)
        .await
        .unwrap();
    assert_eq!(secret.value, "hunter2");
}

/// UDS (trusted): rotate-root-key with env-backed daemon returns persisted=false
/// and provides the new root key so the operator can restart.
#[tokio::test]
async fn uds_rotate_root_key_env_backed_returns_new_key() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;

    let uds = Client::unix(&h.uds_socket);

    // Request root key rotation; daemon is env-backed so it cannot persist.
    let resp = uds.rotate_root_key(None).await.unwrap();
    assert!(
        !resp.persisted,
        "env-backed daemon must not persist to disk"
    );

    // The daemon must return the new key so the operator can save it.
    let new_key_b64 = resp
        .new_root_key
        .expect("env-backed daemon must return new_root_key");
    assert!(!new_key_b64.is_empty(), "new_root_key must not be empty");

    // The returned value must be a valid 32-byte base64 key.
    Key32::from_base64(&new_key_b64).expect("new_root_key must decode as valid Key32");
}

/// TCP with a non-owner (Member) token: rotate-kms-key returns 403 Forbidden.
#[tokio::test]
async fn tcp_non_owner_rotate_kms_key_is_403() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);

    // Create an identity with Member role and a secrets-scoped token.
    let ident = uds
        .create_identity("member-user", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(
            &ident.id,
            &["secrets:*:read".to_string(), "secrets:*:write".to_string()],
            None,
        )
        .await
        .unwrap();

    // Assign Member role (instance-level).
    open_storage(&h)
        .assign_role(&ident.id, None, Role::Member, None)
        .expect("assign member role");

    let client = tcp_client(&h, &mint.token);

    // rotate_kms_key must be denied — admin:*:write is required.
    let err = client.rotate_kms_key().await.unwrap_err();
    assert_403(err);
}

/// UDS: rotation-status returns 200 with default values when no rotation has occurred
/// and no policy is configured.
#[tokio::test]
async fn uds_rotation_status_default_values() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;

    let uds = Client::unix(&h.uds_socket);

    let resp = uds.rotation_status().await.unwrap();
    // No policy configured in test daemon
    assert!(resp.kms.policy_days.is_none(), "no kms policy configured");
    assert!(!resp.kms.due, "kms not due when no policy");
    assert!(!resp.kms.auto, "kms auto=false when no policy");
    assert_eq!(resp.kms.rotation_count, 0, "no rotations yet");
    assert!(resp.root.policy_days.is_none(), "no root policy configured");
    assert!(!resp.root.due, "root not due when no policy");
    assert!(!resp.root.auto, "root auto is always false");
}

/// UDS: after rotate-kms-key, status shows kms.rotation_count==1 and kms.age_days==0.
#[tokio::test]
async fn uds_rotation_status_after_kms_rotate_shows_count_1() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;

    let uds = Client::unix(&h.uds_socket);

    // Rotate the KMS key.
    uds.rotate_kms_key().await.unwrap();

    // Status must now show rotation_count=1 and age_days=0 (rotated just now).
    let resp = uds.rotation_status().await.unwrap();
    assert_eq!(resp.kms.rotation_count, 1, "one rotation recorded");
    assert_eq!(resp.kms.age_days, 0, "rotated moments ago = 0 days old");
}

/// TCP with non-owner token: rotation-status returns 403 Forbidden.
#[tokio::test]
async fn tcp_non_owner_rotation_status_is_403() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);

    // Create an identity with Member role and a secrets-scoped token.
    let ident = uds
        .create_identity("status-member", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["secrets:*:read".to_string()], None)
        .await
        .unwrap();
    open_storage(&h)
        .assign_role(&ident.id, None, Role::Member, None)
        .expect("assign member role");

    let client = tcp_client(&h, &mint.token);
    let err = client.rotation_status().await.unwrap_err();
    assert_403(err);
}

/// TCP with an Owner token scoped to `*:*:*`: rotate-kms-key returns 200 OK.
#[tokio::test]
async fn tcp_owner_rotate_kms_key_is_200() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);

    // Create an identity with Owner role and a wildcard token.
    let ident = uds
        .create_identity("owner-user", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign Owner role at the instance level.
    open_storage(&h)
        .assign_role(&ident.id, None, Role::Owner, None)
        .expect("assign owner role");

    let client = tcp_client(&h, &mint.token);

    // rotate_kms_key must succeed — no projects yet so rotated_projects == 0.
    let resp = client.rotate_kms_key().await.unwrap();
    assert_eq!(resp.rotated_projects, 0);
}
