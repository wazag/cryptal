use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_core::Identity;
use cryptal_proto::{
    CreateEnvironmentRequest, EnvironmentDto, ListEnvironmentsResponse, UpdateEnvironmentRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments",
            post(create).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(e: cryptal_core::Environment) -> EnvironmentDto {
    EnvironmentDto {
        id: e.id,
        project_id: e.project_id,
        slug: e.slug,
        name: e.name,
        position: e.position,
        created_at: e.created_at,
        updated_at: e.updated_at,
    }
}

async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(project): Path<String>,
    Json(req): Json<CreateEnvironmentRequest>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.create_environment(
        &project,
        &req.slug,
        &req.name,
        req.position,
        actor_id,
    )?)))
}

async fn list(
    State(s): State<AppState>,
    Path(project): Path<String>,
) -> Result<Json<ListEnvironmentsResponse>, ApiError> {
    Ok(Json(ListEnvironmentsResponse {
        environments: s
            .storage
            .list_environments(&project)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_environment(&project, &env)?)))
}

async fn update(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<UpdateEnvironmentRequest>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.update_environment(
        &project,
        &env,
        req.name.as_deref(),
        req.position,
        actor_id,
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_environment(&project, &env, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
