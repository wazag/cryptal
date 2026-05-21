use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
};
use cryptal_core::FolderPath;
use cryptal_proto::{
    ListSecretVersionsResponse, ListSecretsResponse, PutSecretRequest, RestoreVersionRequest,
    SecretVersionMetaDto, SecretVersionWithValueDto, SecretWithValueDto,
};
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
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/versions",
            get(list_versions),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}",
            get(get_version),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/restore",
            post(restore_version),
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
    s.storage.put_secret(
        &project,
        &env,
        &path,
        &req.name,
        &req.value,
        req.comment.as_deref(),
    )?;
    let full = s.storage.get_secret(&project, &env, &path, &req.name, false)?;
    Ok(Json(to_dto(full)))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(
        s.storage.get_secret(&project, &env, &path, &name, false)?,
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
            .list_secrets(&project, &env, &path, q.recursive, false, &[])?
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

fn version_meta_to_dto(m: cryptal_core::SecretVersionMeta) -> SecretVersionMetaDto {
    SecretVersionMetaDto {
        id: m.id,
        version: m.version,
        created_at: m.created_at,
        comment: m.comment,
    }
}

fn version_value_to_dto(v: cryptal_core::SecretVersionWithValue) -> SecretVersionWithValueDto {
    SecretVersionWithValueDto {
        id: v.id,
        version: v.version,
        value: v.value,
        comment: v.comment,
        created_at: v.created_at,
    }
}

async fn list_versions(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<ListSecretVersionsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretVersionsResponse {
        versions: s
            .storage
            .list_versions(&project, &env, &path, &name)?
            .into_iter()
            .map(version_meta_to_dto)
            .collect(),
    }))
}

async fn get_version(
    State(s): State<AppState>,
    Path((project, env, name, version)): Path<(String, String, String, i64)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretVersionWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(version_value_to_dto(
        s.storage
            .get_version(&project, &env, &path, &name, version)?,
    )))
}

async fn restore_version(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
    )?;
    // Re-read for consistent SecretWithValueDto shape.
    let full = s.storage.get_secret(&project, &env, &path, &name, false)?;
    Ok(Json(to_dto(full)))
}
