use axum::{extract::State, Json};
use cryptal_proto::HealthResponse;
use crate::state::AppState;

pub async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_ms: state.started_at.elapsed().as_millis() as u64,
    })
}
