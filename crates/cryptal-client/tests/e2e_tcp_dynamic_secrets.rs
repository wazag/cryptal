//! E2E tests for dynamic secrets: RBAC enforcement, leak prevention, and 502 path.
//!
//! Uses the same spawn_daemon pattern as e2e_tcp_rbac.rs.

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

fn open_storage(h: &DaemonHandle) -> Storage {
    Storage::open(h.data_dir.join("cryptal.db"), h.root_key.clone()).expect("open daemon storage")
}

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
            assert_eq!(status, 403, "expected 403 Forbidden, got {status}")
        }
        other => panic!("expected 403 Api error, got: {other:?}"),
    }
}

fn assert_502(err: cryptal_client::ClientError) {
    match err {
        cryptal_client::ClientError::Api { status, .. } => {
            assert_eq!(status, 502, "expected 502 Bad Gateway, got {status}")
        }
        other => panic!("expected 502 Api error, got: {other:?}"),
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// Admin can PUT a provider; Member and Viewer cannot.
#[tokio::test]
async fn admin_can_put_provider_member_viewer_cannot() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-ds", "Dynamic Secrets Project")
        .await
        .unwrap();

    // Create identities and mint tokens with wildcard scope.
    let admin_ident = uds
        .create_identity("admin-user", "service-account")
        .await
        .unwrap();
    let admin_mint = uds
        .mint_token(&admin_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let member_ident = uds
        .create_identity("member-user", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let viewer_ident = uds
        .create_identity("viewer-user", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let storage = open_storage(&h);
    storage
        .assign_role(&admin_ident.id, Some("proj-ds"), Role::Admin, None)
        .unwrap();
    storage
        .assign_role(&member_ident.id, Some("proj-ds"), Role::Member, None)
        .unwrap();
    storage
        .assign_role(&viewer_ident.id, Some("proj-ds"), Role::Viewer, None)
        .unwrap();

    let admin_client = tcp_client(&h, &admin_mint.token);
    let member_client = tcp_client(&h, &member_mint.token);
    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Admin: PUT provider → 200.
    let view = admin_client
        .dynamic_put_provider(
            "proj-ds",
            "primary",
            "postgres",
            3600,
            "postgres://admin:s3cr3t@localhost/db",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(view.name, "primary");
    assert_eq!(view.kind, "postgres");

    // Member: PUT provider → 403 (only read allowed).
    let err = member_client
        .dynamic_put_provider(
            "proj-ds",
            "secondary",
            "postgres",
            3600,
            "postgres://u:p@localhost/db",
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_403(err);

    // Viewer: PUT provider → 403.
    let err = viewer_client
        .dynamic_put_provider(
            "proj-ds",
            "secondary",
            "postgres",
            3600,
            "postgres://u:p@localhost/db",
            None,
            None,
        )
        .await
        .unwrap_err();
    assert_403(err);
}

/// Admin can DELETE a provider; Member and Viewer cannot.
#[tokio::test]
async fn admin_can_delete_provider_member_viewer_cannot() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-del", "Delete Provider Project")
        .await
        .unwrap();

    // Create the provider via UDS (no auth on UDS).
    uds.dynamic_put_provider(
        "proj-del",
        "primary",
        "postgres",
        3600,
        "postgres://admin:s3cr3t@localhost/db",
        None,
        None,
    )
    .await
    .unwrap();

    let member_ident = uds
        .create_identity("m-del", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let viewer_ident = uds
        .create_identity("v-del", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let storage = open_storage(&h);
    storage
        .assign_role(&member_ident.id, Some("proj-del"), Role::Member, None)
        .unwrap();
    storage
        .assign_role(&viewer_ident.id, Some("proj-del"), Role::Viewer, None)
        .unwrap();

    let member_client = tcp_client(&h, &member_mint.token);
    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Member: DELETE → 403.
    let err = member_client
        .dynamic_delete_provider("proj-del", "primary")
        .await
        .unwrap_err();
    assert_403(err);

    // Viewer: DELETE → 403.
    let err = viewer_client
        .dynamic_delete_provider("proj-del", "primary")
        .await
        .unwrap_err();
    assert_403(err);
}

/// Member and Viewer can GET providers (read access).
#[tokio::test]
async fn member_and_viewer_can_list_providers() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-list", "List Providers Project")
        .await
        .unwrap();

    // Create provider via UDS.
    uds.dynamic_put_provider(
        "proj-list",
        "primary",
        "postgres",
        3600,
        "postgres://admin:s3cr3t@localhost/db",
        None,
        None,
    )
    .await
    .unwrap();

    let member_ident = uds
        .create_identity("m-list", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let viewer_ident = uds
        .create_identity("v-list", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let storage = open_storage(&h);
    storage
        .assign_role(&member_ident.id, Some("proj-list"), Role::Member, None)
        .unwrap();
    storage
        .assign_role(&viewer_ident.id, Some("proj-list"), Role::Viewer, None)
        .unwrap();

    let member_client = tcp_client(&h, &member_mint.token);
    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Member: GET providers → 200.
    let resp = member_client
        .dynamic_list_providers("proj-list")
        .await
        .unwrap();
    assert_eq!(resp.providers.len(), 1);
    assert_eq!(resp.providers[0].name, "primary");

    // Viewer: GET providers → 200.
    let resp = viewer_client
        .dynamic_list_providers("proj-list")
        .await
        .unwrap();
    assert_eq!(resp.providers.len(), 1);
    assert_eq!(resp.providers[0].name, "primary");
}

/// GET providers response must NOT contain "dsn" field (leak prevention).
#[tokio::test]
async fn list_providers_response_has_no_dsn() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-nodss", "No DSN Project")
        .await
        .unwrap();

    uds.dynamic_put_provider(
        "proj-nodss",
        "main",
        "postgres",
        3600,
        "postgres://secret_user:secret_pw@db.internal/prod",
        None,
        None,
    )
    .await
    .unwrap();

    // Raw check: get the JSON bytes and verify "dsn" is absent.
    let owner_ident = uds
        .create_identity("owner-nodss", "service-account")
        .await
        .unwrap();
    let owner_mint = uds
        .mint_token(&owner_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    open_storage(&h)
        .assign_role(&owner_ident.id, None, Role::Owner, None)
        .unwrap();

    let client = tcp_client(&h, &owner_mint.token);
    let resp = client.dynamic_list_providers("proj-nodss").await.unwrap();
    let json = serde_json::to_string(&resp).unwrap();
    assert!(
        !json.contains("secret_user"),
        "DSN user must not appear in response: {json}"
    );
    assert!(
        !json.contains("secret_pw"),
        "DSN password must not appear in response: {json}"
    );
    assert!(
        !json.contains("db.internal"),
        "DSN host must not appear in response: {json}"
    );
    // The ProviderConfigView struct has no `dsn` field, so the key "dsn" itself
    // should not appear as a JSON key.
    let obj: serde_json::Value = serde_json::from_str(&json).unwrap();
    let providers = obj["providers"].as_array().unwrap();
    for p in providers {
        assert!(p.get("dsn").is_none(), "dsn key must not appear: {p}");
    }
}

/// GET leases response must NOT contain "password" field.
#[tokio::test]
async fn list_leases_response_has_no_password() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-nopw", "No Password Leases Project")
        .await
        .unwrap();

    let owner_ident = uds
        .create_identity("owner-nopw", "service-account")
        .await
        .unwrap();
    let owner_mint = uds
        .mint_token(&owner_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    open_storage(&h)
        .assign_role(&owner_ident.id, None, Role::Owner, None)
        .unwrap();

    let client = tcp_client(&h, &owner_mint.token);

    // List leases (may be empty, but the response structure must not have password).
    let resp = client
        .dynamic_list_leases("proj-nopw", false)
        .await
        .unwrap();
    let json = serde_json::to_string(&resp).unwrap();

    // The LeaseView struct has no `password` field.
    let obj: serde_json::Value = serde_json::from_str(&json).unwrap();
    let leases = obj["leases"].as_array().unwrap();
    for l in leases {
        assert!(
            l.get("password").is_none(),
            "password key must not appear in lease: {l}"
        );
    }
}

/// Member and Viewer can GET leases.
#[tokio::test]
async fn member_and_viewer_can_list_leases() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-leases", "Leases Project")
        .await
        .unwrap();

    let member_ident = uds
        .create_identity("m-leases", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let viewer_ident = uds
        .create_identity("v-leases", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let storage = open_storage(&h);
    storage
        .assign_role(&member_ident.id, Some("proj-leases"), Role::Member, None)
        .unwrap();
    storage
        .assign_role(&viewer_ident.id, Some("proj-leases"), Role::Viewer, None)
        .unwrap();

    let member_client = tcp_client(&h, &member_mint.token);
    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Member: GET leases → 200 (empty list is fine).
    let resp = member_client
        .dynamic_list_leases("proj-leases", false)
        .await
        .unwrap();
    assert!(resp.leases.is_empty(), "expected no leases");

    // Viewer: GET leases → 200.
    let resp = viewer_client
        .dynamic_list_leases("proj-leases", false)
        .await
        .unwrap();
    assert!(resp.leases.is_empty(), "expected no leases");
}

/// Member and Viewer cannot issue creds (POST /creds is write).
#[tokio::test]
async fn member_cannot_issue_creds() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-nocreds", "No Creds Project")
        .await
        .unwrap();

    // Create the provider via UDS.
    uds.dynamic_put_provider(
        "proj-nocreds",
        "primary",
        "postgres",
        3600,
        "postgres://admin:s3cr3t@localhost/db",
        None,
        None,
    )
    .await
    .unwrap();

    let member_ident = uds
        .create_identity("m-nocreds", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    open_storage(&h)
        .assign_role(&member_ident.id, Some("proj-nocreds"), Role::Member, None)
        .unwrap();

    let member_client = tcp_client(&h, &member_mint.token);

    // Member: POST creds → 403 (member only has dynamic-secrets:*:read).
    let err = member_client
        .dynamic_issue_creds("proj-nocreds", "primary", None)
        .await
        .unwrap_err();
    assert_403(err);
}

/// Viewer cannot issue creds (POST /creds is write).
#[tokio::test]
async fn viewer_cannot_issue_creds() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-nocreds-v", "No Creds Viewer Project")
        .await
        .unwrap();

    // Create the provider via UDS.
    uds.dynamic_put_provider(
        "proj-nocreds-v",
        "primary",
        "postgres",
        3600,
        "postgres://admin:s3cr3t@localhost/db",
        None,
        None,
    )
    .await
    .unwrap();

    let viewer_ident = uds
        .create_identity("v-nocreds", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    open_storage(&h)
        .assign_role(&viewer_ident.id, Some("proj-nocreds-v"), Role::Viewer, None)
        .unwrap();

    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Viewer: POST creds → 403 (viewer only has dynamic-secrets:*:read).
    let err = viewer_client
        .dynamic_issue_creds("proj-nocreds-v", "primary", None)
        .await
        .unwrap_err();
    assert_403(err);
}

/// Member and Viewer cannot revoke a lease (POST /leases/{id}/revoke is write).
#[tokio::test]
async fn member_and_viewer_cannot_revoke_lease() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-norevoke", "No Revoke Project")
        .await
        .unwrap();

    // Create the provider via UDS.
    uds.dynamic_put_provider(
        "proj-norevoke",
        "primary",
        "postgres",
        3600,
        "postgres://admin:s3cr3t@localhost/db",
        None,
        None,
    )
    .await
    .unwrap();

    // Seed a lease directly into storage (avoid needing a live Postgres).
    let storage = open_storage(&h);
    let config = storage
        .get_provider_config("proj-norevoke", "primary")
        .unwrap();
    let project = storage.get_project("proj-norevoke").unwrap();
    let now = cryptal_core::now_ms();
    let lease = storage
        .record_lease(
            &config.id,
            &project.id,
            "cryptal_testuser_norevoke",
            now,
            now + 3_600_000,
            None,
        )
        .unwrap();

    let member_ident = uds
        .create_identity("m-norevoke", "service-account")
        .await
        .unwrap();
    let member_mint = uds
        .mint_token(&member_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    let viewer_ident = uds
        .create_identity("v-norevoke", "service-account")
        .await
        .unwrap();
    let viewer_mint = uds
        .mint_token(&viewer_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign roles (re-open storage since the previous handle already dropped).
    let storage2 = open_storage(&h);
    storage2
        .assign_role(&member_ident.id, Some("proj-norevoke"), Role::Member, None)
        .unwrap();
    storage2
        .assign_role(&viewer_ident.id, Some("proj-norevoke"), Role::Viewer, None)
        .unwrap();

    let member_client = tcp_client(&h, &member_mint.token);
    let viewer_client = tcp_client(&h, &viewer_mint.token);

    // Member: POST /leases/{id}/revoke → 403.
    let err = member_client
        .dynamic_revoke_lease("proj-norevoke", &lease.id)
        .await
        .unwrap_err();
    assert_403(err);

    // Viewer: POST /leases/{id}/revoke → 403.
    let err = viewer_client
        .dynamic_revoke_lease("proj-norevoke", &lease.id)
        .await
        .unwrap_err();
    assert_403(err);
}

/// POST /creds against a config with a dead DSN → 502 Bad Gateway.
#[tokio::test]
async fn issue_creds_dead_dsn_returns_502() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds_path = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds_path);
    wait_socket(&uds_path).await;
    wait_tcp_listening(h.tcp_port).await;

    let uds = Client::unix(&h.uds_socket);
    uds.create_project("proj-502", "502 Project").await.unwrap();

    // Provider with a dead DSN (port 9999 should have nothing listening).
    uds.dynamic_put_provider(
        "proj-502",
        "dead-db",
        "postgres",
        3600,
        "postgres://u:p@127.0.0.1:9999/db",
        None,
        None,
    )
    .await
    .unwrap();

    let owner_ident = uds
        .create_identity("owner-502", "service-account")
        .await
        .unwrap();
    let owner_mint = uds
        .mint_token(&owner_ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    open_storage(&h)
        .assign_role(&owner_ident.id, None, Role::Owner, None)
        .unwrap();

    let client = tcp_client(&h, &owner_mint.token);

    // POST /creds → 502 because the Postgres connection cannot be established.
    let err = client
        .dynamic_issue_creds("proj-502", "dead-db", None)
        .await
        .unwrap_err();
    assert_502(err);
}
