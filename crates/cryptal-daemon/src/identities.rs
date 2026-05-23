use crate::capability::{Domain, RouteCapabilityTable, RouterCapExt};
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{Method, StatusCode},
    routing::{get, post},
};
use cryptal_core::Action;
use cryptal_proto::{
    CreateIdentityRequest, IdentityDto, ListIdentitiesResponse, UpdateIdentityRequest,
};

pub fn router(cap: &RouteCapabilityTable) -> Router<AppState> {
    Router::new()
        .route("/v1/identities", post(create).get(list))
        .require_cap(
            cap,
            Method::POST,
            "/v1/identities",
            Domain::Identities,
            Action::Admin,
        )
        .route(
            "/v1/identities/{id}",
            get(get_one).patch(update).delete(destroy),
        )
        .require_cap(
            cap,
            Method::PATCH,
            "/v1/identities/{id}",
            Domain::Identities,
            Action::Admin,
        )
        .require_cap(
            cap,
            Method::DELETE,
            "/v1/identities/{id}",
            Domain::Identities,
            Action::Admin,
        )
}

fn to_dto(i: cryptal_core::Identity) -> IdentityDto {
    IdentityDto {
        id: i.id,
        name: i.name,
        kind: i.kind,
        created_at: i.created_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Json(req): Json<CreateIdentityRequest>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(
        s.storage.create_identity(&req.name, &req.kind)?,
    )))
}

async fn list(State(s): State<AppState>) -> Result<Json<ListIdentitiesResponse>, ApiError> {
    Ok(Json(ListIdentitiesResponse {
        identities: s
            .storage
            .list_identities()?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn get_one(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_identity(&id)?)))
}

async fn update(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpdateIdentityRequest>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(s.storage.update_identity(
        &id,
        req.name.as_deref(),
        req.kind.as_deref(),
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_identity(&id)?;
    Ok(StatusCode::NO_CONTENT)
}
