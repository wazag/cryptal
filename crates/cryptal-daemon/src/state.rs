use crate::capability::RouteCapabilityTable;
use crate::events::{EVENT_BUS_CAPACITY, ServerEvent};
use cryptal_core::{Storage, crypto::Key32};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

/// Policy controlling automatic KMS rotation, root-key reminder warnings, and
/// dynamic-secret lease sweeping.
///
/// All fields default to disabled (`None`); a background scheduler task only
/// spawns when at least one policy is active.
#[derive(Debug, Clone)]
pub struct RotationPolicy {
    /// Rotate the KMS key automatically when it is this many days old.
    /// `None` = disabled.
    pub kms_rotate_days: Option<u32>,
    /// Emit a warning audit row when the root key is this many days old.
    /// `None` = disabled.  The root key is **never** rotated automatically.
    pub root_remind_days: Option<u32>,
    /// How often the background task wakes up to check ages.
    pub check_interval: Duration,
    /// How often the lease-sweep pass runs to revoke expired dynamic-secret
    /// leases.  `None` = disabled (default).
    pub lease_sweep_interval: Option<Duration>,
}

impl RotationPolicy {
    /// Returns `true` when all policies are disabled (no task should spawn).
    pub fn is_disabled(&self) -> bool {
        self.kms_rotate_days.is_none()
            && self.root_remind_days.is_none()
            && self.lease_sweep_interval.is_none()
    }
}

/// Describes how the root key was loaded at startup.
///
/// Used by the rotate-root-key handler to decide whether the new key can be
/// persisted to disk (File variant) or must be returned to the operator (Env
/// variant, because the daemon cannot mutate a process environment variable).
#[derive(Debug, Clone)]
pub enum RootKeySource {
    /// Root key was loaded from (or freshly generated into) this file path.
    File(PathBuf),
    /// Root key was supplied via the `CRYPTAL_ROOT_KEY` environment variable.
    Env,
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub started_at: Instant,
    pub cap_table: RouteCapabilityTable,
    /// Broadcast sender for secret-mutation events.  Clone to get another
    /// handle to the same channel; call `.subscribe()` to receive events.
    pub events: broadcast::Sender<ServerEvent>,
    /// How the root key was loaded — governs rotation persistence behaviour.
    pub root_key_source: RootKeySource,
    /// Key-rotation scheduling policy.  When both fields are `None` the
    /// background scheduler task is not spawned.
    pub rotation_policy: RotationPolicy,
}

impl AppState {
    pub fn new(
        db_path: PathBuf,
        root_key: Key32,
        root_key_source: RootKeySource,
        rotation_policy: RotationPolicy,
    ) -> cryptal_core::Result<Self> {
        let (events, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        Ok(Self {
            storage: Arc::new(Storage::open(db_path, root_key)?),
            started_at: Instant::now(),
            cap_table: RouteCapabilityTable::new(),
            events,
            root_key_source,
            rotation_policy,
        })
    }

    /// Publish a `ServerEvent` to all current subscribers.  Ignores the
    /// "no receivers" error — fire-and-forget, never blocks the caller.
    pub fn publish(&self, ev: ServerEvent) {
        let _ = self.events.send(ev);
    }
}
