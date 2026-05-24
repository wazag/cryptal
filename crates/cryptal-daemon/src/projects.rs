use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_core::Identity;
use cryptal_proto::{CreateProjectRequest, ListProjectsResponse, ProjectDto, UpdateProjectRequest};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/projects", post(create).get(list))
        .route(
            "/v1/projects/{slug}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(p: cryptal_core::Project) -> ProjectDto {
    ProjectDto {
        id: p.id,
        slug: p.slug,
        name: p.name,
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<CreateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let p = s.storage.create_project(&req.slug, &req.name, actor_id)?;
    Ok(Json(to_dto(p)))
}

async fn list(State(s): State<AppState>) -> Result<Json<ListProjectsResponse>, ApiError> {
    let projects = s.storage.list_projects()?.into_iter().map(to_dto).collect();
    Ok(Json(ListProjectsResponse { projects }))
}

async fn get_one(
    State(s): State<AppState>,
    Path(slug): Path<String>,
) -> Result<Json<ProjectDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_project(&slug)?)))
}

async fn update(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(slug): Path<String>,
    Json(req): Json<UpdateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let p = match req.name {
        Some(name) => s.storage.update_project_name(&slug, &name, actor_id)?,
        None => s.storage.get_project(&slug)?,
    };
    Ok(Json(to_dto(p)))
}

async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_project(&slug, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
