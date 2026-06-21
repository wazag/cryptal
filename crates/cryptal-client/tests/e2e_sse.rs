//! End-to-end SSE test: boot daemon, subscribe to /v1/events via UDS,
//! perform a secret PUT, assert the SSE frame arrives.

use assert_cmd::cargo::CommandCargoExt;
use bytes::Bytes;
use cryptal_client::Client;
use http_body_util::BodyExt;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use std::{process::Command, time::Duration};
use tempfile::tempdir;
use tokio::net::UnixStream;
use tokio::time::timeout;

async fn wait_for_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon socket never appeared at {}", path.display());
}

#[tokio::test]
async fn sse_delivers_secret_put_event() {
    let dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock = sock_dir.path().join("c.sock");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();

    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();

    wait_for_socket(&sock).await;

    // Set up project and folder so the PUT can succeed.
    let client = Client::unix(&sock);
    client
        .create_project("evttest", "Event Test")
        .await
        .unwrap();
    client
        .create_folder("evttest", "dev", "/", "db")
        .await
        .unwrap();

    // Open a raw SSE connection via UDS.  We read chunks from the response
    // body and look for "secret.put" within a 2-second window.
    let stream = UnixStream::connect(&sock).await.unwrap();
    let io = TokioIo::new(stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/events")
        .header("host", "cryptal.local")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    let response = sender.send_request(req).await.unwrap();
    assert_eq!(response.status(), 200);
    let ct = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "expected text/event-stream, got {ct}"
    );

    // Trigger a mutation — this should cause an event to be emitted.
    client
        .put_secret("evttest", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();

    // Collect SSE chunks until we see "secret.put" or time out.
    let mut body = response.into_body();
    let mut buf = String::new();
    let found = timeout(Duration::from_secs(2), async {
        loop {
            match body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        buf.push_str(&String::from_utf8_lossy(&data));
                        if buf.contains("secret.put") {
                            return true;
                        }
                    }
                }
                _ => return false,
            }
        }
    })
    .await
    .unwrap_or(false);

    assert!(
        found,
        "SSE stream did not deliver secret.put event within 2s"
    );

    child.kill().ok();
    child.wait().ok();
}

#[tokio::test]
async fn subscribe_events_delivers_secret_put() {
    use futures_util::StreamExt;
    use tokio::time::timeout;

    let dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock = sock_dir.path().join("c2.sock");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();

    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();

    wait_for_socket(&sock).await;

    let client = Client::unix(&sock);
    client
        .create_project("subtest", "Subscribe Test")
        .await
        .unwrap();
    client
        .create_folder("subtest", "dev", "/", "items")
        .await
        .unwrap();

    // Subscribe using the new API
    let mut stream = client.subscribe_events().await.unwrap();

    // Trigger a mutation
    client
        .put_secret("subtest", "dev", "/items", "apikey", "secret123", None)
        .await
        .unwrap();

    // Collect events until we see secret.put or time out
    let found = timeout(Duration::from_secs(5), async {
        loop {
            match stream.next().await {
                Some(Ok(ev)) if ev.kind == "secret.put" => {
                    assert_eq!(ev.project, "subtest");
                    assert_eq!(ev.env, "dev");
                    assert_eq!(ev.name, "apikey");
                    return true;
                }
                Some(Ok(_)) => continue, // other event, keep waiting
                Some(Err(e)) => panic!("stream error: {e}"),
                None => return false,
            }
        }
    })
    .await
    .unwrap_or(false);

    assert!(
        found,
        "subscribe_events did not deliver secret.put within 5s"
    );

    child.kill().ok();
    child.wait().ok();
}
