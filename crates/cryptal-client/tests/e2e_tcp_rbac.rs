//! RBAC enforcement matrix — TCP path.
//!
//! Each test boots a real daemon with a TCP listener, sets up project/env/
//! secret state via the trusted UDS connection, assigns roles directly through
//! `cryptal_core::Storage` (the members API lands in chunk 3), mints a TCP
//! token, and asserts allow/deny for the combination under test.
//!
//! Coverage:
//! - viewer: read allowed, write denied
//! - member: write allowed
//! - cross-project isolation: member on P cannot touch Q
//! - no role: any authed request denied (secure-by-default)
//! - token down-scoping: owner role + narrow token → intersection enforced
//! - owner full access: owner + `*:*:*` → full pass

use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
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

async fn wait_socket(path: &Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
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
/// Used to assign roles without going through the API (chunk 3).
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

fn assert_403(err: cryptal_client::ClientError) {
    match err {
        cryptal_client::ClientError::Api { status, .. } => {
            assert_eq!(status, 403, "expected 403 Forbidden")
        }
        other => panic!("expected 403 Api error, got: {other:?}"),
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// viewer on project P: GET secret → 200; PUT secret → 403.
#[tokio::test]
async fn viewer_can_read_not_write_secret() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    // Set up project / env / secret via the trusted UDS client.
    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-p", "Project P").await.unwrap();
    uds.create_folder("proj-p", "dev", "/", "svc")
        .await
        .unwrap();
    uds.put_secret("proj-p", "dev", "/svc", "db-url", "postgres://host", None)
        .await
        .unwrap();

    // Create an identity and mint a wide-open token (so token doesn't narrow).
    let ident = uds
        .create_identity("viewer-x", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign viewer role on proj-p.
    open_storage(&h)
        .assign_role(&ident.id, Some("proj-p"), Role::Viewer, None)
        .expect("assign viewer");

    let client = tcp_client(&h, &mint.token);

    // GET → 200.
    let secret = client
        .get_secret("proj-p", "dev", "/svc", "db-url", false, false)
        .await
        .unwrap();
    assert_eq!(secret.value, "postgres://host");

    // PUT → 403 (viewer role lacks secrets:*:write).
    let err = client
        .put_secret("proj-p", "dev", "/svc", "db-url", "new-val", None)
        .await
        .unwrap_err();
    assert_403(err);
}

/// member on project P: PUT secret → 200.
#[tokio::test]
async fn member_can_write_secret() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-m", "Project M").await.unwrap();
    uds.create_folder("proj-m", "dev", "/", "svc")
        .await
        .unwrap();

    let ident = uds
        .create_identity("member-x", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign member role.
    open_storage(&h)
        .assign_role(&ident.id, Some("proj-m"), Role::Member, None)
        .expect("assign member");

    let client = tcp_client(&h, &mint.token);

    // PUT secret → 200.
    client
        .put_secret("proj-m", "dev", "/svc", "key", "value", None)
        .await
        .unwrap();
}

/// Cross-project isolation: member on P only; requests targeting Q → 403.
#[tokio::test]
async fn cross_project_isolation() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-a", "Project A").await.unwrap();
    uds.create_project("proj-b", "Project B").await.unwrap();
    uds.create_folder("proj-a", "dev", "/", "svc")
        .await
        .unwrap();
    uds.create_folder("proj-b", "dev", "/", "svc")
        .await
        .unwrap();
    uds.put_secret("proj-b", "dev", "/svc", "key", "secret", None)
        .await
        .unwrap();

    let ident = uds
        .create_identity("iso-user", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Member on proj-a only — proj-b is not accessible.
    open_storage(&h)
        .assign_role(&ident.id, Some("proj-a"), Role::Member, None)
        .expect("assign member on proj-a");

    let client = tcp_client(&h, &mint.token);

    // GET on proj-b → 403.
    let err = client
        .get_secret("proj-b", "dev", "/svc", "key", false, false)
        .await
        .unwrap_err();
    assert_403(err);

    // PUT on proj-b → 403.
    let err = client
        .put_secret("proj-b", "dev", "/svc", "key", "new", None)
        .await
        .unwrap_err();
    assert_403(err);
}

/// No role assigned: a fresh identity with `*:*:*` token is denied everywhere.
#[tokio::test]
async fn no_role_denied() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-nr", "Project NR").await.unwrap();

    // Identity has no role assignment at all.
    let ident = uds
        .create_identity("no-role-user", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let client = tcp_client(&h, &mint.token);

    // Any authenticated route → 403.
    let err = client.list_projects().await.unwrap_err();
    assert_403(err);
}

/// Token down-scoping: owner (instance) + token scoped to `secrets:*:read`
/// → GET secret allowed, PUT secret denied (role allows but token narrows).
#[tokio::test]
async fn token_down_scoping() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-ds", "Project DS").await.unwrap();
    uds.create_folder("proj-ds", "dev", "/", "svc")
        .await
        .unwrap();
    uds.put_secret("proj-ds", "dev", "/svc", "key", "val", None)
        .await
        .unwrap();

    let ident = uds
        .create_identity("ds-user", "service-account")
        .await
        .unwrap();
    // Token scoped to read-only on secrets.
    let mint = uds
        .mint_token(&ident.id, &["secrets:*:read".to_string()], None)
        .await
        .unwrap();

    // Assign instance owner — the role ceiling is full access.
    open_storage(&h)
        .assign_role(&ident.id, None, Role::Owner, None)
        .expect("assign owner");

    let client = tcp_client(&h, &mint.token);

    // GET → 200 (role_ok=true, token_ok=true for read).
    let secret = client
        .get_secret("proj-ds", "dev", "/svc", "key", false, false)
        .await
        .unwrap();
    assert_eq!(secret.value, "val");

    // PUT → 403 (role_ok=true but token_ok=false: token scope is secrets:*:read only).
    let err = client
        .put_secret("proj-ds", "dev", "/svc", "key", "new", None)
        .await
        .unwrap_err();
    assert_403(err);
}

/// Owner + `*:*:*` token: full access — PUT secret succeeds.
#[tokio::test]
async fn owner_full_access() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-owner", "Owner Project")
        .await
        .unwrap();
    uds.create_folder("proj-owner", "dev", "/", "svc")
        .await
        .unwrap();

    let ident = uds
        .create_identity("owner-user", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign instance owner.
    open_storage(&h)
        .assign_role(&ident.id, None, Role::Owner, None)
        .expect("assign owner");

    let client = tcp_client(&h, &mint.token);

    // PUT → 200.
    client
        .put_secret("proj-owner", "dev", "/svc", "key", "value", None)
        .await
        .unwrap();

    // GET → 200.
    let s = client
        .get_secret("proj-owner", "dev", "/svc", "key", false, false)
        .await
        .unwrap();
    assert_eq!(s.value, "value");
}
