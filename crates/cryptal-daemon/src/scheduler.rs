//! Background task that enforces key-rotation policies.
//!
//! The scheduler is **opt-in**: if both `kms_rotate_days` and
//! `root_remind_days` are `None` (or `0` after normalisation in `main.rs`)
//! then [`spawn`] returns `None` and no background task is started.
//!
//! Two policies are supported:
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

    let interval = state.rotation_policy.check_interval;
    let handle = tokio::spawn(async move {
        tokio::pin!(shutdown);
        let mut ticker = tokio::time::interval(interval);
        // The first tick fires immediately; skip it so the daemon has a moment
        // to finish starting before doing any work.
        ticker.tick().await;

        let mut last_reminded_age: Option<u64> = None;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    run_once(&state, &mut last_reminded_age);
                }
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
    use cryptal_core::crypto::Key32;
    use std::time::Duration;
    use tempfile::{TempDir, tempdir};

    fn disabled_policy() -> RotationPolicy {
        RotationPolicy {
            kms_rotate_days: None,
            root_remind_days: None,
            check_interval: Duration::from_secs(3600),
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
}
