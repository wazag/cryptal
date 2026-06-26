//! Admin-only routes: key rotation.
//!
//! All routes require an `admin:*` capability which only the `owner` role
//! (`*:*:*`) satisfies (the POSTs need `admin:*:write`, the GET `admin:*:read`).
//! Access from UDS is always allowed (trusted local connection — no auth
//! middleware on UDS path).
//!
//! `POST /v1/admin/rotate-kms-key`   — re-wraps all project DEKs under a new KMS key.
//! `POST /v1/admin/rotate-root-key`  — rotates the root key and optionally persists it.
//! `GET  /v1/admin/rotation-status`  — reports per-key rotation age, policy, and due state.

use crate::{error::ApiError, state::AppState, state::RootKeySource};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use cryptal_core::crypto::Key32;
use cryptal_core::{Identity, RotationRecord, now_ms};
use cryptal_proto::{
    KeyRotationStatus, ProblemDetails, RotateKmsResponse, RotateRootKeyRequest,
    RotateRootKeyResponse, RotationStatusResponse,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/admin/rotate-kms-key", post(rotate_kms_key))
        .route("/v1/admin/rotate-root-key", post(rotate_root_key))
        .route("/v1/admin/rotation-status", get(rotation_status))
}

#[utoipa::path(
    post,
    path = "/v1/admin/rotate-kms-key",
    tag = "Admin",
    description = "Owner-only. Re-wraps all project DEKs under a freshly generated KMS key.",
    responses(
        (status = 200, description = "KMS key rotated", body = RotateKmsResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Forbidden — requires owner role", body = ProblemDetails),
    ),
    security(("bearer_token" = []))
)]
pub async fn rotate_kms_key(
    State(state): State<AppState>,
    identity: Option<Extension<Identity>>,
) -> Result<(StatusCode, Json<RotateKmsResponse>), ApiError> {
    let actor = identity.as_ref().map(|e| e.0.id.as_str());
    let rotated_projects = state.storage.rotate_kms_key(actor)?;
    Ok((StatusCode::OK, Json(RotateKmsResponse { rotated_projects })))
}

#[utoipa::path(
    post,
    path = "/v1/admin/rotate-root-key",
    tag = "Admin",
    description = "Rotate the daemon's root key. When env-backed (`CRYPTAL_ROOT_KEY`), \
                   the new root key is returned once in `new_root_key` and \
                   **must be saved** — the daemon cannot persist it automatically. \
                   When file-backed, the key is written to disk and `new_root_key` is null.",
    request_body = RotateRootKeyRequest,
    responses(
        (status = 200, description = "Root key rotated", body = RotateRootKeyResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Forbidden — requires owner role", body = ProblemDetails),
    ),
    security(("bearer_token" = []))
)]
pub async fn rotate_root_key(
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
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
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

#[utoipa::path(
    get,
    path = "/v1/admin/rotation-status",
    tag = "Admin",
    description = "Return per-key rotation age, configured policy, and whether rotation is due.",
    responses(
        (status = 200, description = "Rotation status for KMS and root keys", body = RotationStatusResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Forbidden — requires owner role", body = ProblemDetails),
    ),
    security(("bearer_token" = []))
)]
pub async fn rotation_status(
    State(state): State<AppState>,
    _identity: Option<Extension<Identity>>,
) -> Result<(StatusCode, Json<RotationStatusResponse>), ApiError> {
    let now = now_ms();
    let kms_rec = state.storage.rotation_record("kms")?;
    let root_rec = state.storage.rotation_record("root")?;

    let build_status = |rec: RotationRecord, policy_days: Option<u32>, auto: bool| {
        let age_days = ((now - rec.last_rotated_at).max(0) / 86_400_000) as u64;
        let due = policy_days.is_some_and(|d| age_days >= d as u64);
        KeyRotationStatus {
            last_rotated_at: rec.last_rotated_at,
            age_days,
            policy_days,
            auto,
            due,
            rotation_count: rec.rotation_count,
        }
    };

    let kms_policy = state.rotation_policy.kms_rotate_days;
    let root_policy = state.rotation_policy.root_remind_days;

    Ok((
        StatusCode::OK,
        Json(RotationStatusResponse {
            kms: build_status(kms_rec, kms_policy, kms_policy.is_some()),
            root: build_status(root_rec, root_policy, false),
        }),
    ))
}
