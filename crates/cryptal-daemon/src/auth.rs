use crate::capability::{required_cap_for, token_scope_allows};
use crate::error::ApiError;
use crate::state::AppState;
use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{Method, header},
    middleware::Next,
    response::Response,
};
use cryptal_core::{AuthOutcome, Capability};
use std::net::SocketAddr;

/// Extract the project slug from a request path.
///
/// Returns `Some(slug)` when the path begins with `/v1/projects/` and a
/// non-empty segment follows; returns `None` for all other paths (including
/// the bare `/v1/projects` list route).
///
/// Examples:
/// - `/v1/projects/myapp/environments/dev/secrets` → `Some("myapp")`
/// - `/v1/projects/myapp` → `Some("myapp")`
/// - `/v1/projects` → `None`
/// - `/v1/identities` → `None`
/// - `/v1/audit` → `None`
fn project_slug_from_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/v1/projects/")?;
    if rest.is_empty() {
        return None;
    }
    // Trim at the next `/` to isolate the slug segment.
    Some(match rest.find('/') {
        Some(idx) => &rest[..idx],
        None => rest,
    })
}

const BEARER_PREFIX: &str = "Bearer ";

pub async fn layer(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let remote = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.to_string());

    let header_val = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let plaintext = match header_val {
        None => {
            record(
                &state,
                None,
                AuthOutcome::Missing,
                &path,
                remote.as_deref(),
                &method,
            );
            return Err(ApiError::Unauthorized);
        }
        Some(s) if !s.starts_with(BEARER_PREFIX) => {
            record(
                &state,
                None,
                AuthOutcome::Malformed,
                &path,
                remote.as_deref(),
                &method,
            );
            return Err(ApiError::Unauthorized);
        }
        Some(s) => s[BEARER_PREFIX.len()..].to_string(),
    };

    let (identity, scope_strings) = match state.storage.verify_token_with_scopes(&plaintext) {
        Ok(pair) => pair,
        Err(_) => {
            record(
                &state,
                None,
                AuthOutcome::Invalid,
                &path,
                remote.as_deref(),
                &method,
            );
            return Err(ApiError::Unauthorized);
        }
    };

    let Some((domain, action)) = required_cap_for(&state.cap_table, &method, &path) else {
        req.extensions_mut().insert(identity);
        return Ok(next.run(req).await);
    };

    // Resolve the identity's effective role capabilities for the target project
    // (or instance scope when the request is not project-scoped).
    let project_slug = project_slug_from_path(&path);
    let role_caps = match state
        .storage
        .effective_capabilities(&identity.id, project_slug)
    {
        Ok(c) => c,
        Err(_) => {
            record(
                &state,
                Some(&identity.id),
                AuthOutcome::Forbidden,
                &path,
                remote.as_deref(),
                &method,
            );
            return Err(ApiError::Forbidden {
                detail: "could not resolve permissions".into(),
            });
        }
    };

    // Parse the token's explicit scope list (empty = inherit full role caps).
    let token_caps: Vec<Capability> = scope_strings
        .iter()
        .filter_map(|s| Capability::parse(s).ok())
        .collect();

    // Decision: role must allow AND token must allow (intersection).
    // An empty token scope list means the token inherits the identity's role
    // caps without further narrowing, so token_ok is trivially true.
    let role_ok = token_scope_allows(&role_caps, domain, action);
    let token_ok = token_caps.is_empty() || token_scope_allows(&token_caps, domain, action);

    if !(role_ok && token_ok) {
        record(
            &state,
            Some(&identity.id),
            AuthOutcome::Forbidden,
            &path,
            remote.as_deref(),
            &method,
        );
        return Err(ApiError::Forbidden {
            detail: format!(
                "identity lacks {}:{} on this resource",
                domain.as_str(),
                action.as_str()
            ),
        });
    }

    req.extensions_mut().insert(identity);
    Ok(next.run(req).await)
}

fn record(
    state: &AppState,
    actor_id: Option<&str>,
    outcome: AuthOutcome,
    path: &str,
    remote: Option<&str>,
    method: &Method,
) {
    let _ = state
        .storage
        .record_auth_event(actor_id, outcome, path, remote, Some(method.as_str()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_from_project_with_sub_path() {
        assert_eq!(
            project_slug_from_path("/v1/projects/myapp/environments/dev/secrets"),
            Some("myapp"),
        );
    }

    #[test]
    fn slug_from_project_resource_only() {
        assert_eq!(project_slug_from_path("/v1/projects/myapp"), Some("myapp"),);
    }

    #[test]
    fn slug_from_bare_projects_list() {
        assert_eq!(project_slug_from_path("/v1/projects"), None);
    }

    #[test]
    fn slug_from_identities_route() {
        assert_eq!(project_slug_from_path("/v1/identities"), None);
    }

    #[test]
    fn slug_from_audit_route() {
        assert_eq!(project_slug_from_path("/v1/audit"), None);
    }

    #[test]
    fn slug_from_members_instance_route() {
        assert_eq!(project_slug_from_path("/v1/members"), None);
    }
}
