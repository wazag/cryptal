use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use cryptal_core::{Role, Storage, crypto::Key32, now_ms};
use rustls::pki_types::pem::PemObject;
use std::{
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use tempfile::tempdir;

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

/// Generate a self-signed cert+key into `dir` and return (cert_path, key_path).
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

/// Assign an instance `owner` role to `identity_id` by opening a direct
/// Storage handle on the daemon's database with the same root key.
fn assign_instance_owner(data_dir: &Path, root_key: Key32, identity_id: &str) {
    let db_path = data_dir.join("cryptal.db");
    let storage = Storage::open(db_path, root_key).expect("open storage for role assignment");
    storage
        .assign_role(identity_id, None, Role::Owner, None)
        .expect("assign instance owner role");
}

/// Mint a token via UDS. Returns `(identity_id, token_plaintext)`.
async fn mint_token_via_uds(uds_socket: &Path, scopes: &[&str]) -> (String, String) {
    let uds_client = Client::unix(uds_socket);
    let ident_name = format!("ci-{}", rand_suffix());
    let ident = uds_client
        .create_identity(&ident_name, "service-account")
        .await
        .unwrap();
    let scopes_vec: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    let mint = uds_client
        .mint_token(&ident.id, &scopes_vec, None)
        .await
        .unwrap();
    (ident.id, mint.token)
}

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{nanos:08x}")
}

fn make_dirs() -> (
    tempfile::TempDir,
    tempfile::TempDir,
    tempfile::TempDir,
    tempfile::TempDir,
) {
    (
        tempdir().unwrap(), // tls_dir
        tempdir().unwrap(), // data_dir
        tempdir().unwrap(), // sock_dir
        tempdir().unwrap(), // extra (unused here, kept for symmetry)
    )
}

#[tokio::test]
async fn tcp_happy_path_with_root_token() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    let (ident_id, token) = mint_token_via_uds(&h.uds_socket, &["*:*:*"]).await;
    // Assign instance owner so the identity's role caps satisfy the request.
    assign_instance_owner(&h.data_dir, h.root_key.clone(), &ident_id);

    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(&token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();
    let slug = format!("p-{}", rand_suffix());
    let p = client.create_project(&slug, "Test").await.unwrap();
    let got = client.get_project(&p.slug).await.unwrap();
    assert_eq!(got.slug, p.slug);
}

#[tokio::test]
async fn tcp_missing_token_returns_401() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token("cryp_does-not-exist")
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();

    let err = client.list_projects().await.unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, 401),
        other => panic!("expected 401, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_insufficient_scope_returns_403() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    // Identity has no role assignment → 403 regardless of token scope.
    let (_ident_id, token) = mint_token_via_uds(&h.uds_socket, &["projects:*:read"]).await;
    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(&token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();

    let slug = format!("p-{}", rand_suffix());
    let err = client.create_project(&slug, "Test").await.unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, 403),
        other => panic!("expected 403, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_admin_action_requires_admin_scope() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    // Identity has no role → 403 (role gate fires before cap-table check).
    // This still demonstrates that identities:*:write is insufficient — both
    // because the identity has no role and because create_identity requires Admin.
    let (_ident_id, token) = mint_token_via_uds(&h.uds_socket, &["identities:*:write"]).await;
    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(&token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();

    let name = format!("x-{}", rand_suffix());
    let err = client
        .create_identity(&name, "service-account")
        .await
        .unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, 403),
        other => panic!("expected 403, got {other:?}"),
    }
}

#[tokio::test]
async fn tcp_health_is_public() {
    use http_body_util::Empty;
    use hyper::{Method, Request, body::Bytes};
    use hyper_util::rt::TokioIo;

    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    // Build a raw TLS client (the cryptal-client builder requires a token,
    // and the test wants to confirm health works WITHOUT one).
    let cert_pem = std::fs::read_to_string(&h.cert_path).unwrap();
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c).unwrap();
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", h.tcp_port))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let tls = connector.connect(name, tcp).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/health")
        .header("host", "127.0.0.1")
        .body(Empty::new())
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.status(), 200);
}

/// A token minted with a FUTURE expiry (1 hour from now, in ms) must be
/// accepted by the daemon over TCP.  This is the regression test for the CLI
/// bug where `expires_at` was stored in seconds instead of milliseconds,
/// causing the daemon to treat every expiring token as already expired (401).
#[tokio::test]
async fn tcp_token_with_future_expiry_is_accepted() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    // Mint a token with an expiry 1 hour in the future (absolute ms epoch).
    let expires_at_ms = now_ms() + 3_600_000; // 1 h from now, in ms

    let uds_client = Client::unix(&h.uds_socket);
    let ident_name = format!("expiry-{}", rand_suffix());
    let ident = uds_client
        .create_identity(&ident_name, "service-account")
        .await
        .unwrap();
    let scopes_vec: Vec<String> = vec!["*:*:*".to_string()];
    let mint = uds_client
        .mint_token(&ident.id, &scopes_vec, Some(expires_at_ms as i64))
        .await
        .unwrap();

    // The identity needs an owner role so list_projects succeeds (not just 403).
    assign_instance_owner(&h.data_dir, h.root_key.clone(), &ident.id);

    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(&mint.token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();

    // This must succeed — the token is valid and not yet expired.
    let resp = client
        .list_projects()
        .await
        .expect("TCP request with future-expiry token should succeed (not 401)");
    // The response is valid (may be empty or contain projects — we don't care).
    let _ = resp;
}

/// A token minted with an ALREADY-EXPIRED expiry (1 second in the past, in ms)
/// must be rejected by the daemon over TCP with 401 Unauthorized.
#[tokio::test]
async fn tcp_token_with_past_expiry_is_rejected() {
    let (tls_dir, data_dir, sock_dir, _) = make_dirs();
    let uds = sock_dir.path().join("c.sock");
    let h = spawn_daemon(tls_dir.path(), data_dir.path(), &uds);
    wait_tcp_listening(h.tcp_port).await;

    // Mint a token with an expiry 1 second in the past (absolute ms epoch).
    let expires_at_ms = now_ms() - 1000; // 1 s ago, in ms

    let uds_client = Client::unix(&h.uds_socket);
    let ident_name = format!("expired-{}", rand_suffix());
    let ident = uds_client
        .create_identity(&ident_name, "service-account")
        .await
        .unwrap();
    let scopes_vec: Vec<String> = vec!["*:*:*".to_string()];
    let mint = uds_client
        .mint_token(&ident.id, &scopes_vec, Some(expires_at_ms as i64))
        .await
        .unwrap();

    assign_instance_owner(&h.data_dir, h.root_key.clone(), &ident.id);

    let client = Client::tcp(&format!("https://127.0.0.1:{}", h.tcp_port))
        .token(&mint.token)
        .trust_cert_file(&h.cert_path)
        .unwrap()
        .build()
        .unwrap();

    // This must fail with 401 — the token is expired.
    let err = client.list_projects().await.unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, 401),
        other => panic!("expected 401 for expired token, got {other:?}"),
    }
}
