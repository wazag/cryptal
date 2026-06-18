use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::post,
};
use cryptal_core::{FolderPath, Identity};
use cryptal_proto::{CreateFolderRequest, FolderDto, ListFoldersResponse, UpdateFolderRequest};
use serde::Deserialize;

#[derive(Deserialize)]
struct PathQuery {
    #[serde(default = "default_root_path")]
    path: String,
}

fn default_root_path() -> String {
    "/".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/v1/projects/{project}/environments/{env}/folders",
        post(create).get(list).patch(update).delete(destroy),
    )
}

fn to_dto(f: cryptal_core::Folder) -> FolderDto {
    FolderDto {
        id: f.id,
        environment_id: f.environment_id,
        parent_id: f.parent_id,
        name: f.name,
        path: f.path,
        created_at: f.created_at,
        updated_at: f.updated_at,
    }
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments/{env}/folders",
    tag = "Folders",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    request_body = CreateFolderRequest,
    responses(
        (status = 200, description = "Folder created", body = FolderDto),
    )
)]
async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<CreateFolderRequest>,
) -> Result<Json<FolderDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let parent = FolderPath::parse(&req.parent_path)?;
    Ok(Json(to_dto(s.storage.create_folder(
        &project, &env, &parent, &req.name, actor_id,
    )?)))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/folders",
    tag = "Folders",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = Option<String>, Query, description = "Folder path (default: /)"),
    ),
    responses(
        (status = 200, description = "List of folders", body = ListFoldersResponse),
    )
)]
async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListFoldersResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListFoldersResponse {
        folders: s
            .storage
            .list_folders(&project, &env, &path)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project}/environments/{env}/folders",
    tag = "Folders",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    request_body = UpdateFolderRequest,
    responses(
        (status = 200, description = "Updated folder", body = FolderDto),
    )
)]
async fn update(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<UpdateFolderRequest>,
) -> Result<Json<FolderDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&req.path)?;
    let new_parent = match req.new_parent_path.as_deref() {
        Some(p) => Some(FolderPath::parse(p)?),
        None => None,
    };
    Ok(Json(to_dto(s.storage.update_folder(
        &project,
        &env,
        &path,
        req.new_name.as_deref(),
        new_parent.as_ref(),
        actor_id,
    )?)))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}/folders",
    tag = "Folders",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = String, Query, description = "Folder path to delete"),
    ),
    responses(
        (status = 204, description = "Folder deleted"),
    )
)]
async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_folder(&project, &env, &path, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
