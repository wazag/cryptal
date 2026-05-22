use crate::{error::ApiError, state::AppState};
#[allow(unused_imports)]
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_proto::{
    CreateIdentityKindRequest, IdentityKindDto, ListIdentityKindsResponse,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/identity-kinds", post(create).get(list))
        .route("/v1/identity-kinds/{slug}", axum::routing::delete(destroy))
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
    Json(req): Json<CreateIdentityKindRequest>,
) -> Result<Json<IdentityKindDto>, ApiError> {
    Ok(Json(to_dto(
        s.storage
            .create_identity_kind(&req.slug, req.description.as_deref())?,
    )))
}

async fn list(
    State(s): State<AppState>,
) -> Result<Json<ListIdentityKindsResponse>, ApiError> {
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
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_identity_kind(&slug)?;
    Ok(StatusCode::NO_CONTENT)
}
