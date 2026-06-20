use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use cryptal_core::{Role, Storage, crypto::Key32};
use rusqlite::Connection;
use std::{net::TcpListener, path::PathBuf, process::Command, time::Duration};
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

async fn wait_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

fn gen_cert(dir: &std::path::Path) -> (PathBuf, PathBuf) {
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

#[tokio::test]
async fn tcp_full_audit_trail_captures_authenticated_actor() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let cert_dir = dir.path().join("certs");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&cert_dir).unwrap();
    let (cert_path, key_path) = gen_cert(&cert_dir);
    let sock = dir.path().join("c.sock");
    let port = free_port();
    let root_key = Key32::random();
    let rk_b64 = root_key.to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data_dir)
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
    wait_socket(&sock).await;
    wait_tcp_listening(port).await;

    // Set up identity + token via UDS (no audit actor for UDS calls).
    let uds = Client::unix(&sock);
    let ident = uds
        .create_identity("ci-audit", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign instance owner role so the identity can act over TCP.
    {
        let storage = Storage::open(data_dir.join("cryptal.db"), root_key).expect("open storage");
        storage
            .assign_role(&ident.id, None, Role::Owner, None)
            .expect("assign owner role");
    }

    // Perform mutations over TCP — every one should be captured with actor_id == ident.id.
    let tcp = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&mint.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    tcp.create_project("myapp", "My App").await.unwrap();
    tcp.create_folder("myapp", "dev", "/", "db").await.unwrap();
    tcp.put_secret("myapp", "dev", "/db", "host", "v1", None)
        .await
        .unwrap();
    tcp.put_secret("myapp", "dev", "/db", "host", "v2", None)
        .await
        .unwrap();
    tcp.create_tag("myapp", "critical", None).await.unwrap();
    tcp.attach_tag("myapp", "dev", "/db", "host", "critical")
        .await
        .unwrap();

    // Open the daemon's sqlite directly and assert.
    let c = Connection::open(data_dir.join("cryptal.db")).unwrap();

    let with_actor: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE actor_id = ?1",
            rusqlite::params![&ident.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        with_actor >= 6,
        "expected >=6 actor-attributed rows (project, folder, 2x secret, tag, attach), got {with_actor}"
    );

    // Plaintext-leak check: no row's metadata may contain "cryp_".
    let leaks: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE metadata_json LIKE '%cryp_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaks, 0, "audit metadata leaked plaintext token marker");

    child.kill().ok();
    let _ = child.wait();
}
