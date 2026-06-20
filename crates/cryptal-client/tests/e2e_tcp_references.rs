use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use cryptal_core::{Role, Storage, crypto::Key32};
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
async fn secret_reference_expands_over_tcp() {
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

    let uds = Client::unix(&sock);
    uds.create_project("ref-app", "Ref App").await.unwrap();
    uds.create_folder("ref-app", "dev", "/", "svc")
        .await
        .unwrap();
    uds.put_secret("ref-app", "dev", "/svc", "HOST", "db.internal", None)
        .await
        .unwrap();
    uds.put_secret("ref-app", "dev", "/svc", "URL", "${HOST}", None)
        .await
        .unwrap();
    // Absolute path ref at root folder
    uds.put_secret("ref-app", "dev", "/", "FULL", "${/svc/HOST}", None)
        .await
        .unwrap();

    let identity = uds.create_identity("alice", "user").await.unwrap();
    let tok = uds
        .mint_token(&identity.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    {
        let storage = Storage::open(data_dir.join("cryptal.db"), root_key).expect("open storage");
        storage
            .assign_role(&identity.id, Some("ref-app"), Role::Member, None)
            .expect("assign member role");
    }

    let tcp = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&tok.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();

    // Relative ref: ${HOST} in /svc should resolve to "db.internal"
    let r = tcp
        .get_secret_expanded("ref-app", "dev", "/svc", "URL", false)
        .await
        .unwrap();
    assert_eq!(r.value, "db.internal");

    // Absolute path ref: ${/svc/HOST} at root should resolve to "db.internal"
    let r2 = tcp
        .get_secret_expanded("ref-app", "dev", "/", "FULL", false)
        .await
        .unwrap();
    assert_eq!(r2.value, "db.internal");

    child.kill().ok();
    let _ = child.wait();
}
