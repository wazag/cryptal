/// Security-headers CSP value — exported so tests can assert it exactly.
pub const CSP: &str = "default-src 'self'; object-src 'none'; base-uri 'self'; \
    frame-ancestors 'none'; form-action 'self'; connect-src 'self'";

/// Cache directive for a served asset.
#[cfg_attr(not(feature = "web-ui"), allow(dead_code))]
pub enum Cache {
    /// Long-lived, content-addressed asset (e.g. `/assets/app-abc123.js`).
    Immutable,
    /// Short-lived / no-cache asset (e.g. `index.html`).
    NoCache,
}

/// An asset resolved from the embedded bundle (or the SPA index fallback).
#[cfg_attr(not(feature = "web-ui"), allow(dead_code))]
pub struct Asset {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub cache: Cache,
}

/// Resolve a request path to an [`Asset`] using the supplied `get` closure.
///
/// SPA semantics:
/// - Exact asset hit → that asset.  `/assets/*` (Vite hashed) → [`Cache::Immutable`].
/// - Any other path not found → fall back to `index.html` ([`Cache::NoCache`]).
/// - If even `index.html` is absent → `None`.
///
/// Path traversal (`..` segments) is rejected; those paths return `None`.
#[cfg_attr(not(feature = "web-ui"), allow(dead_code))]
pub fn resolve<F>(path: &str, get: F) -> Option<Asset>
where
    F: Fn(&str) -> Option<(Vec<u8>, String)>,
{
    // Strip leading slash; empty string means root → index.html.
    let stripped = path.trim_start_matches('/');

    // Reject traversal attempts.
    if stripped.contains("..") {
        return None;
    }

    let name = if stripped.is_empty() {
        "index.html"
    } else {
        stripped
    };

    // Try exact hit.
    if let Some((bytes, content_type)) = get(name) {
        let cache = if name.starts_with("assets/") {
            Cache::Immutable
        } else {
            Cache::NoCache
        };
        return Some(Asset {
            bytes,
            content_type,
            cache,
        });
    }

    // Fall back to index.html for SPA client-side routing.
    if name != "index.html"
        && let Some((bytes, content_type)) = get("index.html")
    {
        return Some(Asset {
            bytes,
            content_type,
            cache: Cache::NoCache,
        });
    }

    None
}

// ---- Axum handlers ---------------------------------------------------------

/// SPA fallback handler.
///
/// With `web-ui` feature: serves embedded files from `web/dist`.
/// Without `web-ui` feature: returns a 200 HTML notice.
pub async fn spa_fallback(uri: axum::http::Uri) -> axum::response::Response {
    #[cfg(feature = "web-ui")]
    {
        use axum::http::{HeaderValue, StatusCode, header};
        use axum::response::IntoResponse;

        #[derive(rust_embed::RustEmbed)]
        #[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]
        struct Dist;

        let get = |name: &str| -> Option<(Vec<u8>, String)> {
            let file = Dist::get(name)?;
            let ct = mime_guess::from_path(name)
                .first_or_octet_stream()
                .to_string();
            Some((file.data.into_owned(), ct))
        };

        match resolve(uri.path(), get) {
            Some(asset) => {
                let cache_val = match asset.cache {
                    Cache::Immutable => "public, max-age=31536000, immutable",
                    Cache::NoCache => "no-cache",
                };
                let mut resp = (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, asset.content_type.clone())],
                    asset.bytes,
                )
                    .into_response();
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_val));
                resp
            }
            None => (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                b"<html><body>Web UI index.html not found in bundle.</body></html>".to_vec(),
            )
                .into_response(),
        }
    }

    #[cfg(not(feature = "web-ui"))]
    {
        use axum::http::{StatusCode, header};
        use axum::response::IntoResponse;
        let _ = uri;
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            concat!(
                "<!DOCTYPE html><html><head><title>cryptal</title></head><body>",
                "<p>cryptal web UI is not bundled in this build. ",
                "Build it with <code>just build-web</code> and run the daemon built with ",
                "<code>--features web-ui</code>.</p>",
                "</body></html>"
            ),
        )
            .into_response()
    }
}

/// `from_fn` middleware that appends security headers to every response.
pub async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::HeaderValue;
    use axum::http::header::HeaderName;
    use std::str::FromStr;

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    macro_rules! set_if_absent {
        ($name:expr, $val:expr) => {
            let name = HeaderName::from_str($name).expect("valid header name");
            if !headers.contains_key(&name) {
                headers.insert(name, HeaderValue::from_static($val));
            }
        };
    }

    set_if_absent!("content-security-policy", CSP);
    set_if_absent!("x-content-type-options", "nosniff");
    set_if_absent!("referrer-policy", "no-referrer");
    set_if_absent!("x-frame-options", "DENY");
    set_if_absent!("cross-origin-opener-policy", "same-origin");

    resp
}

// ---- Tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::middleware::from_fn;
    use axum::routing::get;
    use tower::util::ServiceExt as _;

    // ---- resolve() unit tests ------------------------------------------------

    fn make_get(
        files: &'static [(&'static str, &'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<(Vec<u8>, String)> {
        move |name: &str| {
            files
                .iter()
                .find(|(n, _, _)| *n == name)
                .map(|(_, ct, body)| (body.as_bytes().to_vec(), ct.to_string()))
        }
    }

    #[test]
    fn resolve_root_returns_index_html() {
        let get = make_get(&[("index.html", "text/html", "<html/>")]);
        let asset = resolve("/", get).expect("should return index.html");
        assert_eq!(asset.bytes, b"<html/>");
        assert!(matches!(asset.cache, Cache::NoCache));
    }

    #[test]
    fn resolve_hashed_asset_is_immutable() {
        let get = make_get(&[(
            "assets/app-abc123.js",
            "application/javascript",
            "console.log(1)",
        )]);
        let asset = resolve("/assets/app-abc123.js", get).expect("should return js asset");
        assert!(matches!(asset.cache, Cache::Immutable));
        assert!(asset.content_type.contains("javascript"));
    }

    #[test]
    fn resolve_unknown_path_falls_back_to_index() {
        let get = make_get(&[("index.html", "text/html", "<html/>")]);
        let asset = resolve("/projects/foo", get).expect("should fall back to index.html");
        assert_eq!(asset.bytes, b"<html/>");
        assert!(matches!(asset.cache, Cache::NoCache));
    }

    #[test]
    fn resolve_no_index_returns_none() {
        // get always returns None — simulates feature off / empty bundle.
        let asset = resolve("/nope", |_| None);
        assert!(asset.is_none());
    }

    #[test]
    fn resolve_traversal_returns_none() {
        // Even if the get closure would serve something, traversal must be rejected.
        let get = make_get(&[("../secret", "text/plain", "secret")]);
        let asset = resolve("/../secret", get);
        assert!(asset.is_none(), "traversal should return None");
    }

    // ---- security_headers middleware test ------------------------------------

    #[tokio::test]
    async fn security_headers_middleware_adds_csp_and_nosniff() {
        let app = Router::new()
            .route("/ok", get(|| async { StatusCode::OK }))
            .layer(from_fn(security_headers));

        let req = Request::builder().uri("/ok").body(Body::empty()).unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let headers = resp.headers();
        assert_eq!(
            headers.get("content-security-policy").unwrap(),
            CSP,
            "CSP header must match the const"
        );
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("cross-origin-opener-policy").unwrap(),
            "same-origin"
        );
    }

    // ---- spa_fallback non-shadowing test (feature OFF) ----------------------

    #[tokio::test]
    async fn spa_fallback_does_not_shadow_api_routes() {
        let app = Router::new()
            .route("/v1/health", get(|| async { (StatusCode::OK, "healthy") }))
            .fallback(spa_fallback);

        // API route still resolves.
        let req = Request::builder()
            .uri("/v1/health")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Unknown path gets the SPA notice (feature OFF → 200 with notice).
        let req2 = Request::builder()
            .uri("/some/spa/route")
            .body(Body::empty())
            .unwrap();
        let resp2 = app.oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let ct = resp2
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.contains("text/html"), "content-type should be text/html");
    }
}
