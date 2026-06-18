//! End-to-end OpenAPI spec test: boot daemon, fetch GET /v1/openapi.json via
//! UDS, assert the spec is valid and covers expected routes and DTOs.

use assert_cmd::cargo::CommandCargoExt;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use std::{process::Command, time::Duration};
use tempfile::tempdir;
use tokio::net::UnixStream;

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
async fn openapi_spec_is_complete() {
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

    // Connect via raw UDS and issue a plain HTTP/1.1 GET.
    let stream = UnixStream::connect(&sock).await.unwrap();
    let io = TokioIo::new(stream);

    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(conn);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/openapi.json")
        .header("host", "cryptal.local")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();

    let response = sender.send_request(req).await.unwrap();
    assert_eq!(response.status(), 200, "expected 200 from /v1/openapi.json");

    let ct = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "expected application/json content-type, got {ct}"
    );

    // Collect the full body.
    let body_bytes: Bytes = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let spec: serde_json::Value = serde_json::from_slice(&body_bytes)
        .expect("response body must be valid JSON");

    // --- Top-level structure ---
    let openapi_ver = spec["openapi"]
        .as_str()
        .expect("spec must have 'openapi' version field");
    assert!(
        openapi_ver.starts_with("3."),
        "expected OpenAPI 3.x, got {openapi_ver}"
    );

    // --- Paths ---
    let paths = spec["paths"]
        .as_object()
        .expect("spec must have a 'paths' object");
    assert!(!paths.is_empty(), "paths must not be empty");

    // Representative routes that MUST be present.
    let required_paths = [
        "/v1/health",
        "/v1/projects",
        "/v1/projects/{slug}",
        "/v1/projects/{project}/environments",
        "/v1/projects/{project}/environments/{env}",
        "/v1/projects/{project}/environments/{env}/secrets",
        "/v1/projects/{project}/environments/{env}/secrets/{name}",
        "/v1/projects/{project}/environments/{env}/secrets/{name}/versions",
        "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}",
        "/v1/projects/{project}/environments/{env}/secrets/{name}/restore",
        "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune",
        "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}",
        "/v1/projects/{project}/environments/{env}/personal-secrets",
        "/v1/projects/{project}/environments/{env}/personal-secrets/{name}",
        "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore",
        "/v1/projects/{project}/environments/{env}/folders",
        "/v1/projects/{project}/environments/{env}/folders/imports",
        "/v1/projects/{project}/environments/{env}/folders/imports/{id}",
        "/v1/projects/{project}/tags",
        "/v1/projects/{project}/tags/{tag}",
        "/v1/identity-kinds",
        "/v1/identity-kinds/{slug}",
        "/v1/identities",
        "/v1/identities/{id}",
        "/v1/identities/{id}/tokens",
        "/v1/tokens/{id}",
        "/v1/audit",
        "/v1/events",
    ];
    for path in &required_paths {
        assert!(
            paths.contains_key(*path),
            "spec missing required path: {path}"
        );
    }

    // --- Schemas ---
    let schemas = spec["components"]["schemas"]
        .as_object()
        .expect("spec must have components.schemas");
    assert!(!schemas.is_empty(), "schemas must not be empty");

    // Representative DTOs that MUST be present.
    let required_schemas = [
        "ProjectDto",
        "CreateProjectRequest",
        "ListProjectsResponse",
        "EnvironmentDto",
        "FolderDto",
        "SecretWithValueDto",
        "SecretVersionMetaDto",
        "SecretVersionWithValueDto",
        "TagDto",
        "FolderImportDto",
        "ImportSourceDto",
        "IdentityDto",
        "IdentityKindDto",
        "AccessTokenMetaDto",
        "AccessTokenMintResponse",
        "AuditEventDto",
        "ListAuditEventsResponse",
        "HealthResponse",
        "ProblemDetails",
        "PruneVersionsResponse",
    ];
    for schema in &required_schemas {
        assert!(
            schemas.contains_key(*schema),
            "spec missing required schema: {schema}"
        );
    }

    // Report counts (visible via `-- --nocapture`).
    eprintln!(
        "OpenAPI spec: {} paths, {} schemas",
        paths.len(),
        schemas.len()
    );

    child.kill().ok();
    child.wait().ok();
}
