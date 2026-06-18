use crate::state::AppState;
use axum::{Json, extract::State};
use cryptal_proto::HealthResponse;

#[utoipa::path(
    get,
    path = "/v1/health",
    tag = "Health",
    responses(
        (status = 200, description = "Daemon is healthy", body = HealthResponse),
    )
)]
pub async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_ms: state.started_at.elapsed().as_millis() as u64,
    })
}
