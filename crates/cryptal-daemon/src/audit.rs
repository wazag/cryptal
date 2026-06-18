use crate::{error::ApiError, state::AppState};
use axum::{Json, Router, extract::State, routing::get};
use axum_extra::extract::Query;
use cryptal_proto::{AuditEventDto, ListAuditEventsResponse};
use serde::Deserialize;

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

#[derive(Deserialize)]
struct AuditQuery {
    project: Option<String>,
    actor: Option<String>,
    action: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
}

pub fn router() -> Router<AppState> {
    Router::new().route("/v1/audit", get(list_events))
}

fn event_to_dto(e: cryptal_core::AuditEvent) -> AuditEventDto {
    AuditEventDto {
        id: e.id,
        ts: e.ts,
        actor_id: e.actor_id,
        action: e.action,
        project_id: e.project_id,
        environment_id: e.environment_id,
        resource_path: e.resource_path,
        metadata_json: e.metadata_json,
    }
}

#[utoipa::path(
    get,
    path = "/v1/audit",
    tag = "Audit",
    params(
        ("project" = Option<String>, Query, description = "Filter by project ID"),
        ("actor" = Option<String>, Query, description = "Filter by actor identity ID"),
        ("action" = Option<String>, Query, description = "Filter by action name"),
        ("since" = Option<i64>, Query, description = "Filter events after this timestamp (ms)"),
        ("until" = Option<i64>, Query, description = "Filter events before this timestamp (ms)"),
        ("limit" = Option<i64>, Query, description = "Max events to return (default 100, max 1000)"),
        ("offset" = Option<i64>, Query, description = "Pagination offset"),
    ),
    responses(
        (status = 200, description = "Audit event list", body = ListAuditEventsResponse),
    )
)]
async fn list_events(
    State(s): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<ListAuditEventsResponse>, ApiError> {
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(0, MAX_LIMIT);
    let offset = q.offset.unwrap_or(0).max(0);
    let events = s.storage.list_audit_events(
        q.project.as_deref(),
        q.actor.as_deref(),
        q.action.as_deref(),
        q.since,
        q.until,
        limit,
        offset,
    )?;
    Ok(Json(ListAuditEventsResponse {
        events: events.into_iter().map(event_to_dto).collect(),
    }))
}
