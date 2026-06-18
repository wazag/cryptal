use crate::capability::{Domain, RouteCapabilityTable, RouterCapExt};
use crate::{error::ApiError, state::AppState};
use axum::{
    Extension, Json, Router,
    extract::{Path, State},
    http::{Method, StatusCode},
    routing::{delete, post},
};
use cryptal_core::{Action, Capability, Identity};
use cryptal_proto::{
    AccessTokenMetaDto, AccessTokenMintResponse, ListAccessTokensResponse, MintTokenRequest,
};

pub fn router(cap: &RouteCapabilityTable) -> Router<AppState> {
    Router::new()
        .route("/v1/identities/{id}/tokens", post(mint).get(list))
        .require_cap(
            cap,
            Method::POST,
            "/v1/identities/{id}/tokens",
            Domain::Tokens,
            Action::Admin,
        )
        .route("/v1/tokens/{id}", delete(revoke))
        .require_cap(
            cap,
            Method::DELETE,
            "/v1/tokens/{id}",
            Domain::Tokens,
            Action::Admin,
        )
}

fn meta_to_dto(m: cryptal_core::AccessTokenMeta) -> AccessTokenMetaDto {
    AccessTokenMetaDto {
        id: m.id,
        identity_id: m.identity_id,
        scope: m.scope,
        expires_at: m.expires_at,
        created_at: m.created_at,
        last_used_at: m.last_used_at,
    }
}

#[utoipa::path(
    post,
    path = "/v1/identities/{id}/tokens",
    tag = "Tokens",
    params(
        ("id" = String, Path, description = "Identity ID"),
    ),
    request_body = MintTokenRequest,
    responses(
        (status = 200, description = "Minted token (plaintext shown once)", body = AccessTokenMintResponse),
    ),
    security(("bearer_token" = []))
)]
async fn mint(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(identity_id): Path<String>,
    Json(req): Json<MintTokenRequest>,
) -> Result<Json<AccessTokenMintResponse>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let caps: Vec<Capability> = req
        .scope
        .iter()
        .map(|c| Capability::parse(c))
        .collect::<Result<_, _>>()?;
    let m = s
        .storage
        .mint_token(&identity_id, &caps, req.expires_at, actor_id)?;
    Ok(Json(AccessTokenMintResponse {
        token: m.token,
        meta: meta_to_dto(m.meta),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/identities/{id}/tokens",
    tag = "Tokens",
    params(
        ("id" = String, Path, description = "Identity ID"),
    ),
    responses(
        (status = 200, description = "List of tokens for identity", body = ListAccessTokensResponse),
    )
)]
async fn list(
    State(s): State<AppState>,
    Path(identity_id): Path<String>,
) -> Result<Json<ListAccessTokensResponse>, ApiError> {
    // 404 if identity unknown
    s.storage.get_identity(&identity_id)?;
    Ok(Json(ListAccessTokensResponse {
        tokens: s
            .storage
            .list_tokens_for_identity(&identity_id)?
            .into_iter()
            .map(meta_to_dto)
            .collect(),
    }))
}

#[utoipa::path(
    delete,
    path = "/v1/tokens/{id}",
    tag = "Tokens",
    params(
        ("id" = String, Path, description = "Token ID"),
    ),
    responses(
        (status = 204, description = "Token revoked"),
    ),
    security(("bearer_token" = []))
)]
async fn revoke(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(token_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.revoke_token(&token_id, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
