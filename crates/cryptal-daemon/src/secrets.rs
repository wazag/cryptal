use crate::{error::ApiError, events::ServerEvent, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
};
use axum_extra::extract::Query as ExtraQuery;
use cryptal_core::{FolderPath, Identity};
use cryptal_proto::{
    ListSecretVersionsResponse, ListSecretsResponse, PruneVersionsRequest, PruneVersionsResponse,
    PutSecretRequest, RestoreVersionRequest, SecretVersionMetaDto, SecretVersionWithValueDto,
    SecretWithValueDto,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GetQuery {
    path: String,
    #[serde(default)]
    include_tags: bool,
    #[serde(default)]
    include_imports: bool,
    #[serde(default)]
    resolve: bool,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_root")]
    path: String,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    include_tags: bool,
    #[serde(default, rename = "tag")]
    tags: Vec<String>,
    #[serde(default)]
    include_imports: bool,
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
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune",
            post(prune_versions),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}",
            put(attach_tag).delete(detach_tag),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets",
            put(put_personal).get(list_personal),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets/{name}",
            get(get_personal).delete(destroy_personal),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore",
            post(restore_personal),
        )
}

fn to_dto(s: cryptal_core::SecretWithValue, is_personal: bool) -> SecretWithValueDto {
    SecretWithValueDto {
        id: s.id,
        folder_id: s.folder_id,
        path: s.path,
        name: s.name,
        value: s.value,
        current_version: s.current_version,
        created_at: s.created_at,
        updated_at: s.updated_at,
        is_personal,
        tags: s
            .tags
            .into_iter()
            .map(|t| cryptal_proto::TagDto {
                id: t.id,
                project_id: t.project_id,
                slug: t.slug,
                color: t.color,
            })
            .collect(),
        imported_from: s.imported_from.map(|src| cryptal_proto::ImportSourceDto {
            env: src.env,
            path: src.path,
        }),
    }
}

fn require_identity(identity: &Option<Extension<Identity>>) -> Result<&str, ApiError> {
    identity.as_ref().map(|e| e.0.id.as_str()).ok_or_else(|| {
        ApiError::from(cryptal_core::CoreError::Invalid(
            "personal secrets require an authenticated identity".into(),
        ))
    })
}

async fn put_one(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_secret(
        &project,
        &env,
        &path,
        &req.name,
        &req.value,
        req.comment.as_deref(),
        actor_id,
    )?;
    let full = s
        .storage
        .get_secret(&project, &env, &path, &req.name, false, false)?;
    emit(&s, "secret.put", &project, &env, &path, &req.name);
    Ok(Json(to_dto(full, false)))
}

async fn get_one(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    if q.resolve {
        let viewer = identity.as_ref().map(|e| e.0.id.as_str());
        let (sec, is_personal) = s
            .storage
            .get_secret_resolved(&project, &env, &path, &name, viewer)?;
        return Ok(Json(to_dto(sec, is_personal)));
    }
    Ok(Json(to_dto(
        s.storage.get_secret(
            &project,
            &env,
            &path,
            &name,
            q.include_tags,
            q.include_imports,
        )?,
        false,
    )))
}

async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretsResponse {
        secrets: s
            .storage
            .list_secrets(
                &project,
                &env,
                &path,
                q.recursive,
                q.include_tags,
                &q.tags,
                q.include_imports,
            )?
            .into_iter()
            .map(|x| to_dto(x, false))
            .collect(),
    }))
}

async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .delete_secret(&project, &env, &path, &name, actor_id)?;
    emit(&s, "secret.delete", &project, &env, &path, &name);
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
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
        actor_id,
    )?;
    // Re-read for consistent SecretWithValueDto shape.
    let full = s
        .storage
        .get_secret(&project, &env, &path, &name, false, false)?;
    emit(&s, "secret.restore", &project, &env, &path, &name);
    Ok(Json(to_dto(full, false)))
}

async fn prune_versions(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<PruneVersionsRequest>,
) -> Result<Json<PruneVersionsResponse>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    let deleted = s.storage.prune_versions(
        &project,
        &env,
        &path,
        &name,
        req.keep_last,
        req.older_than,
        actor_id,
    )?;
    Ok(Json(PruneVersionsResponse { deleted }))
}

async fn attach_tag(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .attach_tag(&project, &env, &path, &name, &tag, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn detach_tag(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .detach_tag(&project, &env, &path, &name, &tag, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn put_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_personal_secret(
        &project,
        &env,
        &path,
        &req.name,
        &req.value,
        req.comment.as_deref(),
        owner,
        Some(owner),
    )?;
    let full = s
        .storage
        .get_personal_secret(&project, &env, &path, &req.name, owner)?;
    emit(&s, "personal_secret.put", &project, &env, &path, &req.name);
    Ok(Json(to_dto(full, true)))
}

async fn get_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(
        s.storage
            .get_personal_secret(&project, &env, &path, &name, owner)?,
        true,
    )))
}

async fn list_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    let secrets = s
        .storage
        .list_personal_secrets(&project, &env, &path, owner)?
        .into_iter()
        .map(|x| to_dto(x, true))
        .collect();
    Ok(Json(ListSecretsResponse { secrets }))
}

async fn destroy_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .delete_personal_secret(&project, &env, &path, &name, owner, Some(owner))?;
    emit(&s, "personal_secret.delete", &project, &env, &path, &name);
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_personal_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
        owner,
        Some(owner),
    )?;
    let full = s
        .storage
        .get_personal_secret(&project, &env, &path, &name, owner)?;
    emit(&s, "personal_secret.restore", &project, &env, &path, &name);
    Ok(Json(to_dto(full, true)))
}

/// Fire-and-forget helper: builds a `ServerEvent` and publishes it.
/// Never fails — `AppState::publish` discards send errors silently.
fn emit(state: &AppState, kind: &str, project: &str, env: &str, path: &FolderPath, name: &str) {
    state.publish(ServerEvent::new(kind, project, env, path.as_str(), name));
}
