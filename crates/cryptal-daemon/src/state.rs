use crate::capability::RouteCapabilityTable;
use crate::events::{EVENT_BUS_CAPACITY, ServerEvent};
use cryptal_core::{Storage, crypto::Key32};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub started_at: Instant,
    pub cap_table: RouteCapabilityTable,
    /// Broadcast sender for secret-mutation events.  Clone to get another
    /// handle to the same channel; call `.subscribe()` to receive events.
    pub events: broadcast::Sender<ServerEvent>,
}

impl AppState {
    pub fn new(db_path: PathBuf, root_key: Key32) -> cryptal_core::Result<Self> {
        let (events, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        Ok(Self {
            storage: Arc::new(Storage::open(db_path, root_key)?),
            started_at: Instant::now(),
            cap_table: RouteCapabilityTable::new(),
            events,
        })
    }

    /// Publish a `ServerEvent` to all current subscribers.  Ignores the
    /// "no receivers" error — fire-and-forget, never blocks the caller.
    pub fn publish(&self, ev: ServerEvent) {
        let _ = self.events.send(ev);
    }
}
