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

#[utoipa::path(
    post,
    path = "/v1/projects/{project}/environments",
    tag = "Environments",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    request_body = CreateEnvironmentRequest,
    responses(
        (status = 200, description = "Environment created", body = EnvironmentDto),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments",
    tag = "Environments",
    params(
        ("project" = String, Path, description = "Project slug"),
    ),
    responses(
        (status = 200, description = "List of environments", body = ListEnvironmentsResponse),
    )
)]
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

#[utoipa::path(
    get,
    path = "/v1/projects/{project}/environments/{env}",
    tag = "Environments",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    responses(
        (status = 200, description = "Environment details", body = EnvironmentDto),
    )
)]
async fn get_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_environment(&project, &env)?)))
}

#[utoipa::path(
    patch,
    path = "/v1/projects/{project}/environments/{env}",
    tag = "Environments",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    request_body = UpdateEnvironmentRequest,
    responses(
        (status = 200, description = "Updated environment", body = EnvironmentDto),
    )
)]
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

#[utoipa::path(
    delete,
    path = "/v1/projects/{project}/environments/{env}",
    tag = "Environments",
    params(
        ("project" = String, Path, description = "Project slug"),
        ("env" = String, Path, description = "Environment slug"),
    ),
    responses(
        (status = 204, description = "Environment deleted"),
    )
)]
async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_environment(&project, &env, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
