use crate::capability::RouteCapabilityTable;
use cryptal_core::{Storage, crypto::Key32};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub started_at: Instant,
    pub cap_table: RouteCapabilityTable,
}

impl AppState {
    pub fn new(db_path: PathBuf, root_key: Key32) -> cryptal_core::Result<Self> {
        Ok(Self {
            storage: Arc::new(Storage::open(db_path, root_key)?),
            started_at: Instant::now(),
            cap_table: RouteCapabilityTable::new(),
        })
    }
}
