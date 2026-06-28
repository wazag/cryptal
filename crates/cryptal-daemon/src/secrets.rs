use crate::{error::ApiError, events::make_server_event, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
};
use axum_extra::extract::Query as ExtraQuery;
use cryptal_core::{FolderPath, Identity, PutPersonalSecretOptions, RestorePersonalVersionOptions};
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
    #[serde(default)]
    expand: bool,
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
    /// When true, blank the `value` field of every secret in the response.
    /// All metadata (id, name, path, versions, tags, …) is preserved.
    /// Default: false (unchanged behaviour — full value is returned).
    #[serde(default)]
    mask: bool,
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

#[utoipa::path(
    put,
    path = "/v1/projects/{project}/environments/{env}/secrets",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    request_body = PutSecretRequest,
    responses(
        (status = 200, description = "Secret upserted", body = SecretWithValueDto),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
        ("include_tags" = Option<bool>, Query, description = "Include tag data"),
        ("include_imports" = Option<bool>, Query, description = "Include import metadata"),
        ("resolve" = Option<bool>, Query, description = "Resolve personal shadow if present"),
    ),
    responses(
        (status = 200, description = "Secret with value", body = SecretWithValueDto),
    )
)]
async fn get_one(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    if q.expand {
        let viewer = identity.as_ref().map(|e| e.0.id.as_str());
        let sec = s
            .storage
            .get_secret_expanded(&project, &env, &q.path, &name, q.resolve, viewer)?;
        return Ok(Json(to_dto(sec, false)));
    }
    if q.resolve {
        let viewer = identity.as_ref().map(|e| e.0.id.as_str());
        // resolve=true + include_imports=true → personal-through-imports (composed).
        // resolve=true + include_imports=false → personal-shadows-shared, local only.
        let (sec, is_personal) = s.storage.get_secret_resolved(
            &project,
            &env,
            &path,
            &name,
            viewer,
            q.include_imports,
        )?;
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/secrets",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = Option<String>, Query, description = "Folder path (default: /)"),
        ("recursive" = Option<bool>, Query, description = "Include sub-folders"),
        ("include_tags" = Option<bool>, Query, description = "Include tag data"),
        ("tag" = Option<Vec<String>>, Query, description = "Filter by tag slugs"),
        ("include_imports" = Option<bool>, Query, description = "Include imported secrets"),
        ("mask" = Option<bool>, Query, description = "Blank secret values in the response (metadata only); use for listings where values aren't needed"),
    ),
    responses(
        (status = 200, description = "List of secrets", body = ListSecretsResponse),
    )
)]
async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    let mask = q.mask;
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
            .map(|x| {
                let mut dto = to_dto(x, false);
                if mask {
                    dto.value = String::new();
                }
                dto
            })
            .collect(),
    }))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 204, description = "Secret deleted"),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/versions",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 200, description = "Version history", body = ListSecretVersionsResponse),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("version" = i64, Path, description = "Version number"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 200, description = "Secret version with value", body = SecretVersionWithValueDto),
    )
)]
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

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/restore",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    request_body = RestoreVersionRequest,
    responses(
        (status = 200, description = "Restored secret", body = SecretWithValueDto),
    )
)]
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

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    request_body = PruneVersionsRequest,
    responses(
        (status = 200, description = "Pruned version count", body = PruneVersionsResponse),
    )
)]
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

#[utoipa::path(
    put,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("tag" = String, Path, description = "Tag slug"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 204, description = "Tag attached"),
    )
)]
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

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}",
    tag = "Secrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("tag" = String, Path, description = "Tag slug"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 204, description = "Tag detached"),
    )
)]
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

#[utoipa::path(
    put,
    path = "/v1/projects/{project}/environments/{env}/personal-secrets",
    tag = "PersonalSecrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    request_body = PutSecretRequest,
    responses(
        (status = 200, description = "Personal secret upserted", body = SecretWithValueDto),
    )
)]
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
        PutPersonalSecretOptions {
            path: &path,
            name: &req.name,
            value: &req.value,
            comment: req.comment.as_deref(),
            owner_identity_id: owner,
            actor_id: Some(owner),
        },
    )?;
    let full = s
        .storage
        .get_personal_secret(&project, &env, &path, &req.name, owner)?;
    emit(&s, "personal_secret.put", &project, &env, &path, &req.name);
    Ok(Json(to_dto(full, true)))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/personal-secrets/{name}",
    tag = "PersonalSecrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 200, description = "Personal secret with value", body = SecretWithValueDto),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/personal-secrets",
    tag = "PersonalSecrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = Option<String>, Query, description = "Folder path (default: /)"),
    ),
    responses(
        (status = 200, description = "List of personal secrets", body = ListSecretsResponse),
    )
)]
async fn list_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    let mask = q.mask;
    let secrets = s
        .storage
        .list_personal_secrets(&project, &env, &path, owner)?
        .into_iter()
        .map(|x| {
            let mut dto = to_dto(x, true);
            if mask {
                dto.value = String::new();
            }
            dto
        })
        .collect();
    Ok(Json(ListSecretsResponse { secrets }))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}/personal-secrets/{name}",
    tag = "PersonalSecrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 204, description = "Personal secret deleted"),
    )
)]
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

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore",
    tag = "PersonalSecrets",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("name" = String, Path, description = "Secret name"),
        ("path" = String, Query, description = "Folder path"),
    ),
    request_body = RestoreVersionRequest,
    responses(
        (status = 200, description = "Restored personal secret", body = SecretWithValueDto),
    )
)]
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
        RestorePersonalVersionOptions {
            path: &path,
            name: &name,
            version: req.version,
            comment: req.comment.as_deref(),
            owner_identity_id: owner,
            actor_id: Some(owner),
        },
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
    state.publish(make_server_event(kind, project, env, path.as_str(), name));
}

// ── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppState, RootKeySource, RotationPolicy};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use cryptal_core::crypto::Key32;
    use cryptal_proto::ListSecretsResponse;
    use std::time::Duration;
    use tempfile::tempdir;
    use tower::util::ServiceExt as _;

    /// Build a minimal AppState over a temp SQLite database.
    /// The returned `TempDir` must be kept alive for the test's duration.
    fn make_state() -> (AppState, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("cryptal.db");
        let rk = Key32::random();
        let policy = RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        };
        let state = AppState::new(db_path, rk, RootKeySource::Env, policy).unwrap();
        (state, dir)
    }

    /// Seed one project + dev environment + one secret, return the `AppState`.
    fn seed_secret(state: &AppState, value: &str) {
        state
            .storage
            .create_project("myapp", "My App", None)
            .unwrap();
        // The default three environments are created automatically; "dev" is one of them.
        let path = cryptal_core::FolderPath::parse("/").unwrap();
        state
            .storage
            .put_secret("myapp", "dev", &path, "api-key", value, None, None)
            .unwrap();
    }

    #[tokio::test]
    async fn list_without_mask_returns_real_value() {
        let (state, _dir) = make_state();
        seed_secret(&state, "super-secret-value");

        let app = router().with_state(state);

        let req = Request::builder()
            .uri("/v1/projects/myapp/environments/dev/secrets?path=/")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: ListSecretsResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.secrets.len(), 1);
        assert_eq!(body.secrets[0].name, "api-key");
        assert_eq!(
            body.secrets[0].value, "super-secret-value",
            "without mask=true the real value must be returned"
        );
    }

    #[tokio::test]
    async fn list_with_mask_blanks_value_keeps_metadata() {
        let (state, _dir) = make_state();
        seed_secret(&state, "super-secret-value");

        let app = router().with_state(state);

        let req = Request::builder()
            .uri("/v1/projects/myapp/environments/dev/secrets?path=/&mask=true")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: ListSecretsResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.secrets.len(), 1);
        let secret = &body.secrets[0];
        assert_eq!(
            secret.value, "",
            "with mask=true the value field must be blank"
        );
        // Metadata must be present and correct.
        assert_eq!(secret.name, "api-key", "name must be preserved under mask");
        assert_eq!(secret.path, "/", "path must be preserved under mask");
        assert_eq!(
            secret.current_version, 1,
            "current_version must be preserved under mask"
        );
        assert!(
            !secret.id.is_empty(),
            "id must be non-empty even when masked"
        );
    }

    /// Seed a project + a personal secret owned by a freshly-created identity.
    /// Returns the owner identity id so the test can inject it as the
    /// authenticated `Identity` extension.
    fn seed_personal_secret(state: &AppState, value: &str) -> String {
        state
            .storage
            .create_project("myapp", "My App", None)
            .unwrap();
        state
            .storage
            .create_identity_kind("human", None, None)
            .unwrap();
        let owner = state
            .storage
            .create_identity("alice", "human", None)
            .unwrap();
        let path = cryptal_core::FolderPath::parse("/").unwrap();
        state
            .storage
            .put_personal_secret(
                "myapp",
                "dev",
                PutPersonalSecretOptions {
                    path: &path,
                    name: "api-key",
                    value,
                    comment: None,
                    owner_identity_id: &owner.id,
                    actor_id: None,
                },
            )
            .unwrap();
        owner.id
    }

    /// Build a request carrying an injected `Identity` extension, simulating
    /// what the auth middleware does on an authenticated TCP request.
    fn authed_router(state: AppState, owner_id: String) -> axum::Router {
        use axum::Extension;
        let identity = Identity {
            id: owner_id,
            name: "alice".to_string(),
            kind: "human".to_string(),
            created_at: 0,
        };
        router().with_state(state).layer(Extension(identity))
    }

    #[tokio::test]
    async fn list_personal_without_mask_returns_real_value() {
        let (state, _dir) = make_state();
        let owner_id = seed_personal_secret(&state, "personal-plaintext");

        let app = authed_router(state, owner_id);

        let req = Request::builder()
            .uri("/v1/projects/myapp/environments/dev/personal-secrets?path=/")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: ListSecretsResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.secrets.len(), 1);
        assert_eq!(body.secrets[0].name, "api-key");
        assert_eq!(
            body.secrets[0].value, "personal-plaintext",
            "without mask=true the personal list must return the real value"
        );
        assert!(
            body.secrets[0].is_personal,
            "personal list must mark secrets as personal"
        );
    }

    #[tokio::test]
    async fn list_personal_with_mask_blanks_value_keeps_metadata() {
        let (state, _dir) = make_state();
        let owner_id = seed_personal_secret(&state, "personal-plaintext");

        let app = authed_router(state, owner_id);

        let req = Request::builder()
            .uri("/v1/projects/myapp/environments/dev/personal-secrets?path=/&mask=true")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: ListSecretsResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.secrets.len(), 1);
        let secret = &body.secrets[0];
        assert_eq!(
            secret.value, "",
            "with mask=true the personal value field must be blank"
        );
        // Metadata must be present and correct.
        assert_eq!(secret.name, "api-key", "name must be preserved under mask");
        assert_eq!(secret.path, "/", "path must be preserved under mask");
        assert_eq!(
            secret.current_version, 1,
            "current_version must be preserved under mask"
        );
        assert!(
            !secret.id.is_empty(),
            "id must be non-empty even when masked"
        );
        assert!(
            secret.is_personal,
            "is_personal metadata must be preserved under mask"
        );
    }

    #[tokio::test]
    async fn get_personal_still_returns_value() {
        let (state, _dir) = make_state();
        let owner_id = seed_personal_secret(&state, "personal-plaintext");

        let app = authed_router(state, owner_id);

        let req = Request::builder()
            .uri("/v1/projects/myapp/environments/dev/personal-secrets/api-key?path=/")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let secret: cryptal_proto::SecretWithValueDto = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            secret.value, "personal-plaintext",
            "the single personal-secret GET must still return the value"
        );
    }
}
