use crate::state::AppState;
use axum::{
    Router,
    response::sse::{Event, KeepAlive, Sse},
    routing::get,
};
use futures_util::stream::{Stream, unfold};
use serde::Serialize;
use std::{
    convert::Infallible,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::broadcast;

/// Capacity of the event broadcast channel.  Consumers that fall more than
/// `EVENT_BUS_CAPACITY` events behind will receive a `Lagged` error and skip
/// the missed events gracefully (they stay connected).
pub const EVENT_BUS_CAPACITY: usize = 256;

/// A serialisable notification emitted after each successful secret mutation.
#[derive(Clone, Debug, Serialize)]
pub struct ServerEvent {
    /// Discriminant: `"secret.put"`, `"secret.delete"`, `"secret.restore"`,
    /// `"personal_secret.put"`, `"personal_secret.delete"`, `"personal_secret.restore"`.
    pub kind: String,
    pub project: String,
    pub env: String,
    pub path: String,
    pub name: String,
    /// Unix epoch milliseconds — same unit as `now_ms()` in `cryptal-core`.
    pub ts: i64,
}

impl ServerEvent {
    /// Convenience constructor used by mutation handlers.
    pub fn new(
        kind: impl Into<String>,
        project: impl Into<String>,
        env: impl Into<String>,
        path: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            project: project.into(),
            env: env.into(),
            path: path.into(),
            name: name.into(),
            ts: now_ms(),
        }
    }
}

/// Return current Unix epoch time in milliseconds.  Duplicates the private
/// `now_ms()` in `cryptal-core` to avoid adding a public API there.
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX epoch")
        .as_millis() as i64
}

/// SSE handler — subscribes to the event bus and streams events to the client.
///
/// Lagged messages (consumer too slow) are silently skipped; the stream ends
/// only when the `Sender` is dropped (daemon shutdown).
#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "Events",
    responses(
        (status = 200, description = "Server-Sent Events stream of secret mutations",
         content_type = "text/event-stream"),
    )
)]
pub async fn stream_events(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events.subscribe();
    let stream = unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let sse_event = Event::default()
                        .event(ev.kind.clone())
                        .json_data(&ev)
                        .unwrap_or_else(|_| Event::default().event(ev.kind).data("{}"));
                    return Some((Ok(sse_event), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Missed some events — skip them and keep listening.
                    continue;
                }
                Err(broadcast::error::RecvError::Closed) => {
                    // Daemon shutting down — end the stream.
                    return None;
                }
            }
        }
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
}

/// Route exposed on the protected router.
pub fn router() -> Router<AppState> {
    Router::new().route("/v1/events", get(stream_events))
}
