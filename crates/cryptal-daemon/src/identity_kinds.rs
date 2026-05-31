use crate::capability::{Domain, RouteCapabilityTable, RouterCapExt};
use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{Method, StatusCode},
    routing::{delete, post},
};
use cryptal_core::{Action, Identity};
use cryptal_proto::{CreateIdentityKindRequest, IdentityKindDto, ListIdentityKindsResponse};

pub fn router(cap: &RouteCapabilityTable) -> Router<AppState> {
    Router::new()
        .route("/v1/identity-kinds", post(create).get(list))
        .require_cap(
            cap,
            Method::POST,
            "/v1/identity-kinds",
            Domain::IdentityKinds,
            Action::Admin,
        )
        .route("/v1/identity-kinds/{slug}", delete(destroy))
        .require_cap(
            cap,
            Method::DELETE,
            "/v1/identity-kinds/{slug}",
            Domain::IdentityKinds,
            Action::Admin,
        )
}

fn to_dto(k: cryptal_core::IdentityKind) -> IdentityKindDto {
    IdentityKindDto {
        slug: k.slug,
        description: k.description,
        created_at: k.created_at,
    }
}

async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<CreateIdentityKindRequest>,
) -> Result<Json<IdentityKindDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    Ok(Json(to_dto(s.storage.create_identity_kind(
        &req.slug,
        req.description.as_deref(),
        actor_id,
    )?)))
}

async fn list(State(s): State<AppState>) -> Result<Json<ListIdentityKindsResponse>, ApiError> {
    Ok(Json(ListIdentityKindsResponse {
        identity_kinds: s
            .storage
            .list_identity_kinds()?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_identity_kind(&slug, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
