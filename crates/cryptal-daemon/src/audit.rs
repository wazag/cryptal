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
        ("project" = Option<String>, Query, description = "Filter by project slug"),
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
    // `audit_log.project_id` stores the internal project ULID, but clients filter
    // by the user-facing project slug. Resolve slug → ID; an unknown slug yields
    // no events (rather than silently matching nothing against a ULID column).
    let project_id = match q.project.as_deref() {
        None => None,
        Some(slug) => match s.storage.get_project(slug) {
            Ok(p) => Some(p.id),
            Err(_) => {
                return Ok(Json(ListAuditEventsResponse { events: Vec::new() }));
            }
        },
    };
    let events = s.storage.list_audit_events(
        project_id.as_deref(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppState, RootKeySource, RotationPolicy};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use cryptal_core::crypto::Key32;
    use std::time::Duration;
    use tempfile::tempdir;
    use tower::util::ServiceExt as _;

    fn make_state() -> (AppState, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("cryptal.db");
        let policy = RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        };
        let state = AppState::new(db_path, Key32::random(), RootKeySource::Env, policy).unwrap();
        (state, dir)
    }

    async fn audit_events_for(state: &AppState, query: &str) -> Vec<AuditEventDto> {
        let app = router().with_state(state.clone());
        let req = Request::builder()
            .uri(format!("/v1/audit{query}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: ListAuditEventsResponse = serde_json::from_slice(&bytes).unwrap();
        body.events
    }

    /// The `?project=` filter takes the project SLUG (not the internal ULID) and
    /// still matches events, even though `audit_log.project_id` stores the ULID.
    #[tokio::test]
    async fn audit_project_filter_resolves_slug() {
        let (state, _dir) = make_state();
        state
            .storage
            .create_project("myapp", "My App", None)
            .unwrap();
        let path = cryptal_core::FolderPath::parse("/").unwrap();
        // put_secret records a `secret:put` audit event with project_id = myapp's ULID.
        state
            .storage
            .put_secret("myapp", "dev", &path, "api-key", "v", None, None)
            .unwrap();

        // Filtering by the slug returns the event.
        let by_slug = audit_events_for(&state, "?project=myapp").await;
        assert!(
            by_slug.iter().any(|e| e.action == "secret:put"),
            "filtering audit by the project slug must return its events"
        );

        // An unknown slug returns no events (rather than erroring or matching all).
        let unknown = audit_events_for(&state, "?project=nope").await;
        assert!(
            unknown.is_empty(),
            "unknown project slug must yield no events"
        );

        // No filter returns the event too.
        let all = audit_events_for(&state, "").await;
        assert!(all.iter().any(|e| e.action == "secret:put"));
    }
}
