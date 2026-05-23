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

    let scopes: Vec<Capability> = scope_strings
        .iter()
        .filter_map(|s| Capability::parse(s).ok())
        .collect();

    if !token_scope_allows(&scopes, domain, action) {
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
                "token scope does not permit {}:{}",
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
