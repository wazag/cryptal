use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, put},
};
use cryptal_core::FolderPath;
use cryptal_proto::{ListSecretsResponse, PutSecretRequest, SecretWithValueDto};
use serde::Deserialize;

#[derive(Deserialize)]
struct GetQuery {
    path: String,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_root")]
    path: String,
    #[serde(default)]
    recursive: bool,
}

fn default_root() -> String {
    "/".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments/{env}/secrets",
            put(put_one).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}",
            get(get_one).delete(destroy),
        )
}

fn to_dto(s: cryptal_core::SecretWithValue) -> SecretWithValueDto {
    SecretWithValueDto {
        id: s.id,
        folder_id: s.folder_id,
        path: s.path,
        name: s.name,
        value: s.value,
        current_version: s.current_version,
        created_at: s.created_at,
        updated_at: s.updated_at,
    }
}

async fn put_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&req.path)?;
    s.storage
        .put_secret(&project, &env, &path, &req.name, &req.value, None)?;
    let full = s.storage.get_secret(&project, &env, &path, &req.name)?;
    Ok(Json(to_dto(full)))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(
        s.storage.get_secret(&project, &env, &path, &name)?,
    )))
}

async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretsResponse {
        secrets: s
            .storage
            .list_secrets(&project, &env, &path, q.recursive)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn destroy(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_secret(&project, &env, &path, &name)?;
    Ok(StatusCode::NO_CONTENT)
}
