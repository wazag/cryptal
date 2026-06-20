//! Admin-only routes: key rotation.
//!
//! Both routes require `admin:*:write` which only the `owner` role (`*:*:*`)
//! satisfies. Access from UDS is always allowed (trusted local connection —
//! no auth middleware on UDS path).
//!
//! `POST /v1/admin/rotate-kms-key`  — re-wraps all project DEKs under a new KMS key.
//! `POST /v1/admin/rotate-root-key` — rotates the root key and optionally persists it.

use crate::{error::ApiError, state::AppState, state::RootKeySource};
use axum::{Extension, Json, Router, extract::State, http::StatusCode, routing::post};
use cryptal_core::Identity;
use cryptal_core::crypto::Key32;
use cryptal_proto::{RotateKmsResponse, RotateRootKeyRequest, RotateRootKeyResponse};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/rotate-kms-key", post(rotate_kms_key))
        .route("/v1/admin/rotate-root-key", post(rotate_root_key))
}

async fn rotate_kms_key(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
) -> Result<(StatusCode, Json<RotateKmsResponse>), ApiError> {
    let actor = identity.as_ref().map(|e| e.0.id.as_str());
    let rotated_projects = state.storage.rotate_kms_key(actor)?;
    Ok((
        StatusCode::OK,
        Json(RotateKmsResponse { rotated_projects }),
    ))
}

async fn rotate_root_key(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
    Json(body): Json<RotateRootKeyRequest>,
) -> Result<(StatusCode, Json<RotateRootKeyResponse>), ApiError> {
    let new_rk = match body.new_root_key {
        Some(ref b64) => Key32::from_base64(b64)
            .map_err(|e| ApiError::Core(cryptal_core::CoreError::Invalid(e.to_string())))?,
        None => Key32::random(),
    };

    let actor = identity.as_ref().map(|e| e.0.id.as_str());
    state.storage.rotate_root_key(new_rk.clone(), actor)?;

    let response = match &state.root_key_source {
        RootKeySource::File(path) => {
            let b64 = new_rk.to_base64();
            std::fs::write(path, &b64)
                .map_err(|e| ApiError::Core(cryptal_core::CoreError::Io(e)))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    path,
                    std::fs::Permissions::from_mode(0o600),
                )
                .map_err(|e| ApiError::Core(cryptal_core::CoreError::Io(e)))?;
            }
            RotateRootKeyResponse {
                persisted: true,
                new_root_key: None,
            }
        }
        RootKeySource::Env => {
            let actor_id = actor.unwrap_or("<uds>");
            tracing::warn!(
                actor_id = %actor_id,
                "root key rotated but cannot be persisted \
                 (loaded from CRYPTAL_ROOT_KEY env); \
                 operator must update CRYPTAL_ROOT_KEY and restart the daemon"
            );
            RotateRootKeyResponse {
                persisted: false,
                new_root_key: Some(new_rk.to_base64()),
            }
        }
    };

    Ok((StatusCode::OK, Json(response)))
}
