use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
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
async fn wrong_fingerprint_handshake_fails() {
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
        .token("cryp_does-not-matter")
        .trust_fingerprint_sha256([0u8; 32])
        .build()
        .unwrap();

    let err = client.list_projects().await.unwrap_err();
    match err {
        cryptal_client::ClientError::Tls(_) => {}
        other => panic!("expected Tls error, got {other:?}"),
    }

    child.kill().ok();
    child.wait().ok();
}

#[tokio::test]
async fn no_tls_on_non_loopback_rejected() {
    let data_dir = tempdir().unwrap();
    let sock_dir = tempdir().unwrap();
    let uds = sock_dir.path().join("c.sock");
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();
    let out = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(data_dir.path())
        .arg("--socket")
        .arg(&uds)
        .arg("--listen-tcp")
        .arg("0.0.0.0:0")
        .arg("--no-tls")
        .output()
        .unwrap();
    assert!(!out.status.success(), "daemon should have refused to start");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("non-loopback") || stderr.contains("refused"),
        "stderr: {stderr}"
    );
}
