// crates/cryptal-daemon/src/dynamic_secrets.rs

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post, put},
};
use cryptal_core::Identity;
use cryptal_proto::{
    IssueCredsRequest, IssuedCredsResponse, LeaseListResponse, LeaseView, ProviderConfigView,
    ProviderListResponse, PutProviderRequest,
};
use serde::Deserialize;

use crate::{
    dynamic::{extract_dsn, issue_lease, postgres::PostgresProvider, revoke_lease},
    error::ApiError,
    state::AppState,
};

const DEFAULT_CREATION_SQL: &str =
    "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';";
const DEFAULT_REVOCATION_SQL: &str = "DROP ROLE IF EXISTS \"{{username}}\";";

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{slug}/dynamic-secrets/providers/{name}",
            put(put_provider).delete(delete_provider),
        )
        .route(
            "/v1/projects/{slug}/dynamic-secrets/providers",
            get(list_providers),
        )
        .route(
            "/v1/projects/{slug}/dynamic-secrets/providers/{name}/creds",
            post(issue_creds),
        )
        .route(
            "/v1/projects/{slug}/dynamic-secrets/leases",
            get(list_leases),
        )
        .route(
            "/v1/projects/{slug}/dynamic-secrets/leases/{id}/revoke",
            post(revoke_lease_route),
        )
}

async fn put_provider(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((slug, name)): Path<(String, String)>,
    Json(req): Json<PutProviderRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());

    if !(1..=315_360_000).contains(&req.default_ttl_secs) {
        return Err(ApiError::Core(cryptal_core::CoreError::Invalid(
            "ttl_secs out of range (1..=315360000)".into(),
        )));
    }

    let creation_sql = req
        .creation_sql
        .unwrap_or_else(|| DEFAULT_CREATION_SQL.to_string());
    let revocation_sql = req
        .revocation_sql
        .unwrap_or_else(|| DEFAULT_REVOCATION_SQL.to_string());

    let dsn_json = serde_json::json!({ "dsn": req.dsn });
    let dsn_bytes = serde_json::to_vec(&dsn_json)
        .map_err(|e| ApiError::Core(cryptal_core::CoreError::Invalid(e.to_string())))?;

    let config = state.storage.put_provider_config(
        &slug,
        &name,
        &req.kind,
        req.default_ttl_secs,
        &dsn_bytes,
        &creation_sql,
        &revocation_sql,
        actor_id,
    )?;

    let view = ProviderConfigView {
        name: config.name,
        kind: config.kind,
        default_ttl_secs: config.default_ttl_secs,
        creation_sql: config.creation_sql,
        revocation_sql: config.revocation_sql,
        created_at: config.created_at,
        updated_at: config.updated_at,
    };
    Ok((StatusCode::OK, Json(view)))
}

async fn list_providers(
    State(state): State<AppState>,
    Path(slug): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let configs = state.storage.list_provider_configs(&slug)?;
    let providers = configs
        .into_iter()
        .map(|c| ProviderConfigView {
            name: c.name,
            kind: c.kind,
            default_ttl_secs: c.default_ttl_secs,
            creation_sql: c.creation_sql,
            revocation_sql: c.revocation_sql,
            created_at: c.created_at,
            updated_at: c.updated_at,
        })
        .collect();
    Ok(Json(ProviderListResponse { providers }))
}

async fn delete_provider(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((slug, name)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    state
        .storage
        .delete_provider_config(&slug, &name, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issue_creds(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((slug, name)): Path<(String, String)>,
    Json(req): Json<IssueCredsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());

    let config = state.storage.get_provider_config(&slug, &name)?;
    let ttl = req.ttl_secs.unwrap_or(config.default_ttl_secs);

    if !(1..=315_360_000).contains(&ttl) {
        return Err(ApiError::Core(cryptal_core::CoreError::Invalid(
            "ttl_secs out of range (1..=315360000)".into(),
        )));
    }

    let conn_bytes = state.storage.open_provider_connection(&config.id)?;
    let dsn = extract_dsn(&conn_bytes)
        .map_err(|e| ApiError::Core(cryptal_core::CoreError::Invalid(e.to_string())))?;

    let provider = PostgresProvider::from_config(&dsn, &config);
    let cred = issue_lease(&state.storage, &provider, &config, ttl, actor_id).await?;

    Ok((
        StatusCode::OK,
        Json(IssuedCredsResponse {
            username: cred.username,
            password: cred.password,
            expires_at: cred.expires_at,
        }),
    ))
}

#[derive(Deserialize)]
struct AllQuery {
    #[serde(default)]
    all: bool,
}

async fn list_leases(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(q): Query<AllQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let leases = state.storage.list_leases(&slug, q.all)?;
    let lease_views = leases
        .into_iter()
        .map(|l| LeaseView {
            id: l.id,
            config_id: l.config_id,
            username: l.username,
            created_at: l.created_at,
            expires_at: l.expires_at,
            revoked_at: l.revoked_at,
        })
        .collect();
    Ok(Json(LeaseListResponse {
        leases: lease_views,
    }))
}

async fn revoke_lease_route(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((slug, lease_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());

    let lease = state.storage.get_lease(&lease_id)?;

    // Verify the lease belongs to the project identified by slug.
    let project = state.storage.get_project(&slug)?;
    if lease.project_id != project.id {
        return Err(ApiError::Core(cryptal_core::CoreError::NotFound(
            "lease not found in project".to_string(),
        )));
    }

    let config = state.storage.get_provider_config_by_id(&lease.config_id)?;

    let conn_bytes = state.storage.open_provider_connection(&config.id)?;
    let dsn = extract_dsn(&conn_bytes)
        .map_err(|e| ApiError::Core(cryptal_core::CoreError::Invalid(e.to_string())))?;

    let provider = PostgresProvider::from_config(&dsn, &config);
    revoke_lease(&state.storage, &provider, &lease, actor_id).await?;

    Ok(StatusCode::NO_CONTENT)
}
