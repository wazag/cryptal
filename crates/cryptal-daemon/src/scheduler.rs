//! Background task that enforces key-rotation policies and sweeps expired
//! dynamic-secret leases.
//!
//! The scheduler is **opt-in**: if all of `kms_rotate_days`,
//! `root_remind_days`, and `lease_sweep_interval` are `None` (or `0` after
//! normalisation in `main.rs`) then [`spawn`] returns `None` and no background
//! task is started.
//!
//! Three policies are supported:
//!
//! * **KMS key auto-rotation** — when the KMS key age (in whole days) meets or
//!   exceeds `kms_rotate_days`, [`run_once`] calls
//!   `state.storage.rotate_kms_key(Some("scheduler"))`.  On error it logs and
//!   retries on the next tick rather than panicking.
//!
//! * **Root-key reminder** — no automatic rotation of the root key is ever
//!   performed (that would require persisting the new key, which the scheduler
//!   cannot do safely).  Instead, when `root_remind_days` is set and the root
//!   key is old enough, [`run_once`] logs a `warn!` and writes one audit row
//!   via `Storage::audit_reminder`.  A `last_reminded_age` guard prevents
//!   flooding: the reminder fires at most once per distinct age-day value.
//!
//! * **Lease sweeper** — when `lease_sweep_interval` is `Some`, a second
//!   ticker fires and calls [`run_sweep`].  Each sweep loads up to 100 expired
//!   unrevoked leases, connects to the upstream provider (one per-lease),
//!   revokes the credential, and marks the lease revoked in SQLite.  Per-lease
//!   failures are logged and the lease is left for the next sweep pass.

use crate::dynamic::postgres::PostgresProvider;
use crate::dynamic::{DynamicProvider, extract_dsn, revoke_lease};
use crate::state::AppState;
use cryptal_core::now_ms;
use std::future::Future;
use tokio::task::JoinHandle;

// ── helpers ──────────────────────────────────────────────────────────────────

/// Convert a `last_rotated_at` timestamp (Unix ms) and the current time into a
/// whole-day age.  Clamps to zero if the clock went backwards.
fn age_days(last_rotated_at: i64, now: i64) -> u64 {
    let delta = (now - last_rotated_at).max(0);
    (delta / 86_400_000) as u64
}

// ── core logic (timer-free, easily unit-testable) ─────────────────────────────

/// Inspect rotation records and act according to the current policy.
///
/// `last_reminded_age` is state threaded by the caller across repeated
/// invocations.  Pass `&mut None` on the first call.
pub fn run_once(state: &AppState, last_reminded_age: &mut Option<u64>) {
    let policy = &state.rotation_policy;
    let now = now_ms();

    // ── KMS auto-rotation ────────────────────────────────────────────────────
    if let Some(threshold_days) = policy.kms_rotate_days {
        match state.storage.rotation_record("kms") {
            Err(e) => tracing::error!(err=?e, "scheduler: failed to read KMS rotation record"),
            Ok(rec) => {
                let age = age_days(rec.last_rotated_at, now);
                if age >= threshold_days as u64 {
                    match state.storage.rotate_kms_key(Some("scheduler")) {
                        Ok(n) => tracing::info!(
                            age_days = age,
                            threshold_days,
                            rotated_projects = n,
                            "scheduler: KMS key rotated",
                        ),
                        Err(e) => tracing::error!(
                            err=?e,
                            "scheduler: KMS key rotation failed — will retry next tick",
                        ),
                    }
                }
            }
        }
    }

    // ── Root-key reminder ────────────────────────────────────────────────────
    if let Some(threshold_days) = policy.root_remind_days {
        match state.storage.rotation_record("root") {
            Err(e) => tracing::error!(err=?e, "scheduler: failed to read root rotation record"),
            Ok(rec) => {
                let age = age_days(rec.last_rotated_at, now);
                if age >= threshold_days as u64 && *last_reminded_age != Some(age) {
                    tracing::warn!(
                        age_days = age,
                        threshold_days,
                        "scheduler: root key is overdue for manual rotation",
                    );
                    if let Err(e) =
                        state
                            .storage
                            .audit_reminder("key:rotate-root-due", age, threshold_days)
                    {
                        tracing::error!(err=?e, "scheduler: failed to write root-key reminder audit row");
                    }
                    *last_reminded_age = Some(age);
                }
            }
        }
    }
}

// ── lease sweeper ─────────────────────────────────────────────────────────────

/// Core sweep logic with an injected `DynamicProvider` factory function.
///
/// Extracted so tests can inject a `MockProvider` without touching a live
/// database.  The closure receives the decrypted DSN bytes and the
/// `DynamicProviderConfig` and returns a boxed provider.
pub async fn run_sweep_inner<F>(state: &AppState, make_provider: F)
where
    F: Fn(&str, &cryptal_core::DynamicProviderConfig) -> Box<dyn DynamicProvider>,
{
    let now = now_ms();
    let expired = match state.storage.list_expired_unrevoked_leases(now, 100) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(err=?e, "lease-sweep: failed to query expired leases");
            return;
        }
    };

    let total = expired.len();
    let mut revoked = 0usize;

    for lease in expired {
        // Load the provider config.
        let config = match state.storage.get_provider_config_by_id(&lease.config_id) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    lease_id = %lease.id,
                    config_id = %lease.config_id,
                    err=?e,
                    "lease-sweep: failed to load provider config for lease — skipping"
                );
                continue;
            }
        };

        // Decrypt the DSN.
        let conn_json = match state.storage.open_provider_connection(&config.id) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    lease_id = %lease.id,
                    config_id = %config.id,
                    err=?e,
                    "lease-sweep: failed to decrypt provider connection — skipping"
                );
                continue;
            }
        };
        let dsn = match extract_dsn(&conn_json) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(
                    lease_id = %lease.id,
                    config_id = %config.id,
                    err=?e,
                    "lease-sweep: failed to parse DSN JSON — skipping"
                );
                continue;
            }
        };

        let provider = make_provider(&dsn, &config);

        match revoke_lease(&state.storage, provider.as_ref(), &lease, Some("scheduler")).await {
            Ok(()) => {
                revoked += 1;
                tracing::debug!(lease_id = %lease.id, "lease-sweep: revoked lease");
            }
            Err(e) => {
                tracing::warn!(
                    lease_id = %lease.id,
                    err=?e,
                    "lease-sweep: revoke failed — lease marked with revoke_error, will retry"
                );
            }
        }
    }

    tracing::info!(total_expired = total, revoked, "lease-sweep: pass complete");
}

/// Run a single sweep pass using the live `PostgresProvider`.
///
/// Called by the scheduler task on each `lease_sweep_interval` tick.
pub async fn run_sweep(state: &AppState) {
    run_sweep_inner(state, |dsn, config| {
        Box::new(PostgresProvider::from_config(dsn, config))
    })
    .await;
}

// ── spawner ───────────────────────────────────────────────────────────────────

/// Spawn the background scheduler task.
///
/// Returns `None` immediately (without spawning anything) when the policy is
/// disabled.  Otherwise returns the `JoinHandle` for the background task.
///
/// `shutdown` is any future that resolves when the process should stop (e.g.
/// the result of calling `shutdown_signal()`).
pub fn spawn<F>(state: AppState, shutdown: F) -> Option<JoinHandle<()>>
where
    F: Future<Output = ()> + Send + 'static,
{
    if state.rotation_policy.is_disabled() {
        return None;
    }

    let rotation_interval = state.rotation_policy.check_interval;
    let sweep_interval = state.rotation_policy.lease_sweep_interval;

    let handle = tokio::spawn(async move {
        tokio::pin!(shutdown);
        let mut ticker = tokio::time::interval(rotation_interval);
        // The first tick fires immediately; skip it so the daemon has a moment
        // to finish starting before doing any work.
        ticker.tick().await;

        let mut last_reminded_age: Option<u64> = None;

        // Optional lease-sweep ticker (the first tick fires immediately, so skip
        // it to match the rotation ticker). When the sweeper is disabled the
        // select! arm below falls back to a never-resolving future.
        let mut sweep_ticker = match sweep_interval {
            Some(dur) => {
                let mut t = tokio::time::interval(dur);
                t.tick().await;
                Some(t)
            }
            None => None,
        };

        loop {
            // Resolves on the next sweep tick, or never when the sweeper is off.
            let sweep_tick = async {
                match sweep_ticker.as_mut() {
                    Some(t) => t.tick().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = ticker.tick() => run_once(&state, &mut last_reminded_age),
                _ = sweep_tick => run_sweep(&state).await,
                _ = &mut shutdown => {
                    tracing::info!("scheduler: shutdown signal received, exiting");
                    break;
                }
            }
        }
    });

    Some(handle)
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{AppState, RootKeySource, RotationPolicy};
    use cryptal_core::{PutProviderConfigOptions, crypto::Key32};
    use std::time::Duration;
    use tempfile::{TempDir, tempdir};

    fn disabled_policy() -> RotationPolicy {
        RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        }
    }

    /// Build a fresh `AppState` over a temp DB. The returned `TempDir` guard
    /// must be kept alive for the test's duration (binding it to `_dir` keeps
    /// the database directory on disk until the test ends, then cleans it up).
    fn make_state(policy: RotationPolicy) -> (AppState, TempDir) {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("cryptal.db");
        let rk = Key32::random();
        let state = AppState::new(db_path, rk, RootKeySource::Env, policy).unwrap();
        (state, dir)
    }

    // ── run_once_rotates_kms_when_due ─────────────────────────────────────────

    #[test]
    fn run_once_rotates_kms_when_due() {
        let policy = RotationPolicy {
            kms_rotate_days: Some(0), // age 0 >= 0 → immediately due
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        };
        let (state, _dir) = make_state(policy);

        let before = state.storage.rotation_record("kms").unwrap();
        assert_eq!(before.rotation_count, 0);

        run_once(&state, &mut None);

        let after = state.storage.rotation_record("kms").unwrap();
        assert_eq!(
            after.rotation_count, 1,
            "KMS rotation count should have bumped"
        );

        // Assert an audit row with action key:rotate-kms and actor scheduler exists.
        let events = state
            .storage
            .list_audit_events(
                None,
                Some("scheduler"),
                Some("key:rotate-kms"),
                None,
                None,
                10,
                0,
            )
            .unwrap();
        assert!(
            !events.is_empty(),
            "expected a key:rotate-kms audit row with actor=scheduler"
        );
    }

    // ── run_once_skips_kms_when_disabled ──────────────────────────────────────

    #[test]
    fn run_once_skips_kms_when_disabled() {
        let policy = RotationPolicy {
            kms_rotate_days: None, // disabled
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        };
        let (state, _dir) = make_state(policy);

        run_once(&state, &mut None);

        let after = state.storage.rotation_record("kms").unwrap();
        assert_eq!(
            after.rotation_count, 0,
            "KMS count must stay 0 when policy is disabled"
        );
    }

    // ── run_once_reminds_root_once ────────────────────────────────────────────

    #[test]
    fn run_once_reminds_root_once() {
        let policy = RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: Some(0), // immediately due
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: None,
        };
        let (state, _dir) = make_state(policy);

        let mut last_reminded_age: Option<u64> = None;

        // First call — should write one audit row.
        run_once(&state, &mut last_reminded_age);
        // Second call with the same age — must NOT write a second row.
        run_once(&state, &mut last_reminded_age);

        let events = state
            .storage
            .list_audit_events(
                None,
                Some("scheduler"),
                Some("key:rotate-root-due"),
                None,
                None,
                100,
                0,
            )
            .unwrap();
        assert_eq!(
            events.len(),
            1,
            "expected exactly one key:rotate-root-due audit row after two run_once calls"
        );
    }

    // ── spawn_returns_none_when_disabled ──────────────────────────────────────

    #[tokio::test]
    async fn spawn_returns_none_when_disabled() {
        let (state, _dir) = make_state(disabled_policy());
        let handle = spawn(state, async {});
        assert!(
            handle.is_none(),
            "spawn should return None when policy is disabled"
        );
    }

    // ── spawn_returns_some_when_only_sweep_enabled ────────────────────────────

    #[tokio::test]
    async fn spawn_returns_some_when_only_sweep_enabled() {
        let policy = RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
            lease_sweep_interval: Some(Duration::from_secs(60)),
        };
        let (state, _dir) = make_state(policy);
        let handle = spawn(state, async {});
        assert!(
            handle.is_some(),
            "spawn should return Some when only sweep is enabled"
        );
        if let Some(h) = handle {
            h.abort();
        }
    }

    // ── lease sweeper tests ───────────────────────────────────────────────────

    use cryptal_core::Storage;

    fn setup_sweep_storage() -> (Storage, cryptal_core::DynamicProviderConfig) {
        let dir = tempdir().unwrap();
        let rk = Key32::random();
        let storage = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
        let _project = storage
            .create_project("sweep-test", "Sweep Test", None)
            .unwrap();
        let config = storage
            .put_provider_config(
                "sweep-test",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 3600,
                    connection_json: br#"{"dsn":"postgres://admin:s3cr3t@localhost/db"}"#,
                    creation_sql: "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                    revocation_sql: "DROP ROLE IF EXISTS \"{{username}}\";",
                    actor_id: Some("operator"),
                },
            )
            .unwrap();
        (storage, config)
    }

    /// Seed a lease with a custom `expires_at` directly in storage.
    fn seed_lease(
        storage: &Storage,
        config: &cryptal_core::DynamicProviderConfig,
        expires_at: i64,
    ) -> cryptal_core::DynamicLease {
        let username = format!("cryptal_{}", ulid::Ulid::new().to_string().to_lowercase());
        storage
            .record_lease(
                &config.id,
                &config.project_id,
                &username,
                expires_at - 100_000,
                expires_at,
                Some("test"),
            )
            .unwrap()
    }

    // Track how many revokes a provider receives across multiple instances.
    // We use an Arc<AtomicUsize> shared across the closure invocations.
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn sweep_revokes_expired_leaves_active_untouched() {
        let (storage, _) = setup_sweep_storage();
        let (state, _dir) = make_state(disabled_policy());
        // Replace storage with our pre-seeded one — not possible via AppState
        // constructor. Instead build a fresh state sharing the same temp DB.
        // We use the setup_sweep_storage-returned storage and construct a new
        // AppState that points to the same DB file.  Simplest: call setup_sweep_storage
        // but use the state's storage directly.
        drop(storage); // close; we'll use state.storage below

        // Re-seed using state.storage.
        let _project = state
            .storage
            .create_project("sweep-test", "Sweep Test", None)
            .unwrap();
        let config = state
            .storage
            .put_provider_config(
                "sweep-test",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 3600,
                    connection_json: br#"{"dsn":"postgres://admin:s3cr3t@localhost/db"}"#,
                    creation_sql: "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                    revocation_sql: "DROP ROLE IF EXISTS \"{{username}}\";",
                    actor_id: Some("operator"),
                },
            )
            .unwrap();

        let now = now_ms();
        let past = now - 10_000;
        let lease1 = seed_lease(&state.storage, &config, past);
        let lease2 = seed_lease(&state.storage, &config, past);
        let future_expiry = now + 3_600_000;
        let lease_future = seed_lease(&state.storage, &config, future_expiry);

        let revoke_count = std::sync::Arc::new(AtomicUsize::new(0));
        let revoke_count_clone = revoke_count.clone();

        run_sweep_inner(&state, move |_dsn, _cfg| {
            let count = revoke_count_clone.clone();
            Box::new(CountingProvider { count, fail: false })
        })
        .await;

        // The two expired leases should be revoked.
        let updated1 = state.storage.get_lease(&lease1.id).unwrap();
        let updated2 = state.storage.get_lease(&lease2.id).unwrap();
        let future_unchanged = state.storage.get_lease(&lease_future.id).unwrap();

        assert!(
            updated1.revoked_at.is_some(),
            "expired lease 1 must be revoked"
        );
        assert!(
            updated2.revoked_at.is_some(),
            "expired lease 2 must be revoked"
        );
        assert!(
            future_unchanged.revoked_at.is_none(),
            "active lease must be untouched"
        );
        assert!(
            future_unchanged.revoke_error.is_none(),
            "active lease must have no revoke_error"
        );
        // The mock was called exactly twice (one per expired lease).
        assert_eq!(
            revoke_count.load(Ordering::SeqCst),
            2,
            "provider should have seen exactly 2 revoke calls"
        );
    }

    #[tokio::test]
    async fn sweep_provider_failure_sets_revoke_error_not_revoked_at() {
        let (state, _dir) = make_state(disabled_policy());

        let _project = state
            .storage
            .create_project("sweep-fail", "Sweep Fail", None)
            .unwrap();
        let config = state
            .storage
            .put_provider_config(
                "sweep-fail",
                PutProviderConfigOptions {
                    name: "primary",
                    kind: "postgres",
                    default_ttl_secs: 3600,
                    connection_json: br#"{"dsn":"postgres://admin:s3cr3t@localhost/db"}"#,
                    creation_sql: "CREATE ROLE \"{{username}}\" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                    revocation_sql: "DROP ROLE IF EXISTS \"{{username}}\";",
                    actor_id: Some("operator"),
                },
            )
            .unwrap();

        let now = now_ms();
        let past = now - 10_000;
        let lease = seed_lease(&state.storage, &config, past);

        run_sweep_inner(&state, move |_dsn, _cfg| {
            Box::new(CountingProvider {
                count: std::sync::Arc::new(AtomicUsize::new(0)),
                fail: true,
            })
        })
        .await;

        let updated = state.storage.get_lease(&lease.id).unwrap();
        assert!(
            updated.revoked_at.is_none(),
            "revoked_at must stay NULL on provider failure"
        );
        assert!(
            updated.revoke_error.is_some(),
            "revoke_error must be set on provider failure"
        );
    }

    /// A test-only mock provider that counts `revoke_credential` calls and can
    /// be configured to fail.  Unlike `MockProvider`, it is `Clone`-friendly
    /// via an `Arc<AtomicUsize>` counter.
    struct CountingProvider {
        count: std::sync::Arc<AtomicUsize>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl crate::dynamic::DynamicProvider for CountingProvider {
        async fn create_credential(
            &self,
            _username: &str,
            _password: &str,
            _expiration: &str,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        async fn revoke_credential(&self, _username: &str) -> anyhow::Result<()> {
            if self.fail {
                return Err(anyhow::anyhow!("counting provider: forced failure"));
            }
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
}
