/// TCP e2e test for issue #39: personal overrides through imports.
///
/// Verifies that `GET ?resolve=true&include_imports=true` returns the
/// personal-shadowed, import-resolved value for the token's identity, while a
/// different identity gets the shared value.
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

/// Full composed resolution over TCP:
///   - project myapp, environments dev and staging.
///   - dev/root imports from staging/root.
///   - staging has shared secret HOST=shared-host.
///   - alice has a personal override HOST=alice-host at staging.
///   - bob has no personal override.
///
/// alice calls GET ?resolve=true&include_imports=true → alice-host, is_personal=true.
/// bob   calls GET ?resolve=true&include_imports=true → shared-host, is_personal=false.
/// alice calls GET ?resolve=true only                  → NotFound (local only, no import).
/// alice calls GET ?include_imports=true only          → shared-host (no personal).
#[tokio::test]
async fn personal_through_imports_over_tcp() {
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

    // ── Setup via UDS (admin socket) ────────────────────────────────────────
    let uds = Client::unix(&sock);
    uds.create_project("myapp", "My App").await.unwrap();

    // Create identities.
    let a = uds.create_identity("alice", "user").await.unwrap();
    let b = uds.create_identity("bob", "user").await.unwrap();

    // Mint tokens.
    let a_tok = uds
        .mint_token(&a.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();
    let b_tok = uds
        .mint_token(&b.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Assign Member role on the project so RBAC passes over TCP.
    {
        let storage = Storage::open(data_dir.join("cryptal.db"), root_key).expect("open storage");
        storage
            .assign_role(&a.id, Some("myapp"), Role::Member, None)
            .expect("assign alice member");
        storage
            .assign_role(&b.id, Some("myapp"), Role::Member, None)
            .expect("assign bob member");
    }

    // Place a shared secret at staging/root and create the import dev←staging.
    uds.put_secret("myapp", "staging", "/", "HOST", "shared-host", None)
        .await
        .unwrap();
    uds.create_folder_import("myapp", "dev", "/", "staging", "/", false, None)
        .await
        .unwrap();

    // ── Alice: put personal override at staging (the source location) ───────
    let alice = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&a_tok.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    alice
        .put_personal_secret("myapp", "staging", "/", "HOST", "alice-host", None)
        .await
        .unwrap();

    let bob = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&b_tok.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();

    // ── resolve=true + include_imports=true → composed path ─────────────────

    // Alice sees her personal override through the import.
    let r_alice = alice
        .get_secret_resolved_through_imports("myapp", "dev", "/", "HOST")
        .await
        .unwrap();
    assert_eq!(
        r_alice.value, "alice-host",
        "alice: expected personal value through import"
    );
    assert!(r_alice.is_personal, "alice: is_personal must be true");

    // Bob sees the shared value.
    let r_bob = bob
        .get_secret_resolved_through_imports("myapp", "dev", "/", "HOST")
        .await
        .unwrap();
    assert_eq!(r_bob.value, "shared-host", "bob: expected shared value");
    assert!(!r_bob.is_personal, "bob: is_personal must be false");

    // ── resolve=true only (include_imports=false) → local only ──────────────
    // dev/root has no local HOST; expect NotFound.
    let err_local = alice
        .get_secret_resolved("myapp", "dev", "/", "HOST")
        .await
        .unwrap_err();
    match err_local {
        cryptal_client::ClientError::Api { status, .. } => {
            assert_eq!(status, 404, "resolve-only with no local secret should 404");
        }
        other => panic!("expected 404 ApiError, got {other:?}"),
    }

    // ── include_imports=true only (resolve=false) → shared value ────────────
    // Personal is not applied; alice gets the shared value.
    let r_imports_only = alice
        .get_secret("myapp", "dev", "/", "HOST", false, true)
        .await
        .unwrap();
    assert_eq!(
        r_imports_only.value, "shared-host",
        "include_imports-only must return shared value, not personal"
    );
    assert!(
        !r_imports_only.is_personal,
        "include_imports-only: is_personal must be false"
    );

    // ── Audit: no plaintext in audit log ────────────────────────────────────
    let c = rusqlite::Connection::open(data_dir.join("cryptal.db")).unwrap();
    let leaks: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE metadata_json LIKE '%alice-host%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        leaks, 0,
        "alice-host must not appear in audit log plaintext"
    );

    child.kill().ok();
    let _ = child.wait();
}
