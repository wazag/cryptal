use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::post,
};
use cryptal_core::{CreateFolderImportOptions, FolderPath, Identity, UpdateFolderImportOptions};
use cryptal_proto::{
    CreateFolderImportRequest, FolderImportDto, ListFolderImportsResponse,
    UpdateFolderImportRequest,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments/{env}/folders/imports",
            post(create).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/folders/imports/{id}",
            axum::routing::patch(update).delete(destroy),
        )
}

fn to_dto(imp: cryptal_core::FolderImport) -> FolderImportDto {
    FolderImportDto {
        id: imp.id,
        folder_id: imp.folder_id,
        source_env_id: imp.source_env_id,
        source_env_slug: imp.source_env_slug,
        source_path: imp.source_path,
        source_recursive: imp.source_recursive,
        position: imp.position,
    }
}

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments/{env}/folders/imports",
    tag = "Imports",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = String, Query, description = "Folder path to attach the import to"),
    ),
    request_body = CreateFolderImportRequest,
    responses(
        (status = 200, description = "Import created", body = FolderImportDto),
    )
)]
async fn create(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<CreateFolderImportRequest>,
) -> Result<Json<FolderImportDto>, ApiError> {
    let parent = FolderPath::parse(&q.path)?;
    let source = FolderPath::parse(&req.source_path)?;
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.create_folder_import(
        &project,
        &env,
        CreateFolderImportOptions {
            parent_path: &parent,
            source_env: &req.source_env,
            source_path: &source,
            recursive: req.source_recursive,
            position: req.position,
            actor_id,
        },
    )?)))
}

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}/folders/imports",
    tag = "Imports",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("path" = String, Query, description = "Folder path"),
    ),
    responses(
        (status = 200, description = "List of imports", body = ListFolderImportsResponse),
    )
)]
async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListFolderImportsResponse>, ApiError> {
    let parent = FolderPath::parse(&q.path)?;
    Ok(Json(ListFolderImportsResponse {
        imports: s
            .storage
            .list_folder_imports(&project, &env, &parent)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project}/environments/{env}/folders/imports/{id}",
    tag = "Imports",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("id" = String, Path, description = "Import ID"),
    ),
    request_body = UpdateFolderImportRequest,
    responses(
        (status = 200, description = "Updated import", body = FolderImportDto),
    )
)]
async fn update(
    State(s): State<AppState>,
    Path((project, env, id)): Path<(String, String, String)>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<UpdateFolderImportRequest>,
) -> Result<Json<FolderImportDto>, ApiError> {
    let new_source_path = match req.new_source_path.as_deref() {
        Some(p) => Some(FolderPath::parse(p)?),
        None => None,
    };
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.update_folder_import(
        &project,
        &env,
        &id,
        UpdateFolderImportOptions {
            new_source_env: req.new_source_env.as_deref(),
            new_source_path: new_source_path.as_ref(),
            new_recursive: req.new_recursive,
            new_position: req.new_position,
            actor_id,
        },
    )?)))
}

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}/folders/imports/{id}",
    tag = "Imports",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
        ("id" = String, Path, description = "Import ID"),
    ),
    responses(
        (status = 204, description = "Import deleted"),
    )
)]
async fn destroy(
    State(s): State<AppState>,
    Path((project, env, id)): Path<(String, String, String)>,
    identity: Option<Extension<Identity>>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage
        .delete_folder_import(&project, &env, &id, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
