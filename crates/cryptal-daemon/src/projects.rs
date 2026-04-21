use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use cryptal_proto::{
    CreateProjectRequest, ListProjectsResponse, ProjectDto, UpdateProjectRequest,
};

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
    Json(req): Json<CreateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let p = s.storage.create_project(&req.slug, &req.name)?;
    Ok(Json(to_dto(p)))
}

async fn list(State(s): State<AppState>) -> Result<Json<ListProjectsResponse>, ApiError> {
    let projects = s
        .storage
        .list_projects()?
        .into_iter()
        .map(to_dto)
        .collect();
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
    Path(slug): Path<String>,
    Json(req): Json<UpdateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let p = match req.name {
        Some(name) => s.storage.update_project_name(&slug, &name)?,
        None => s.storage.get_project(&slug)?,
    };
    Ok(Json(to_dto(p)))
}

async fn destroy(
    State(s): State<AppState>,
    Path(slug): Path<String>,
) -> Result<(), ApiError> {
    s.storage.delete_project(&slug)?;
    Ok(())
}
