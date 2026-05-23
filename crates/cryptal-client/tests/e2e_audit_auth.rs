use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use rusqlite::Connection;
use std::{net::TcpListener, path::Path, process::Command, time::Duration};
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
fn gen_cert(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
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
async fn audit_row_written_on_401() {
    let tls_dir = tempdir().unwrap();
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds = sock_dir.path().join("c.sock");
    let (cert_path, key_path) = gen_cert(tls_dir.path());
    let port = free_port();
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir.path())
        .arg("--socket")
        .arg(&uds)
        .arg("--listen-tcp")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--tls-cert")
        .arg(&cert_path)
        .arg("--tls-key")
        .arg(&key_path)
        .spawn()
        .unwrap();
    wait_tcp_listening(port).await;

    let client = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token("cryp_unknown")
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    let _ = client.list_projects().await; // expect 401

    // Wait a beat so the daemon flushes the audit row.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let c = Connection::open(data_dir.path().join("cryptal.db")).unwrap();
    let count: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action LIKE 'auth:%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(count >= 1, "expected at least one auth audit row");

    let action: String = c
        .query_row(
            "SELECT action FROM audit_log WHERE action LIKE 'auth:%' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(action, "auth:invalid");

    child.kill().ok();
    child.wait().ok();
}
