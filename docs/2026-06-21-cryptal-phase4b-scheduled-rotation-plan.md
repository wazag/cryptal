# Phase 4.B — Scheduled rotation + reminders: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Proactive rotation — daemon auto-rotates the KMS key on a configured schedule, reminds when the Root Key is stale, and exposes a rotation-status surface.

**Architecture:** New `key_rotation` table (V008) tracks per-key last-rotated time + count, seeded at open and updated inside the existing atomic rotate transactions. A Tokio background task (`scheduler.rs`) ticks on an interval and acts on a `RotationPolicy` carried in `AppState`. A new owner-gated `GET /v1/admin/rotation-status` route + client + `cryptal admin rotation-status` CLI surface the state.

**Tech Stack:** Rust 1.96, rusqlite + refinery (V008 SQL migration), axum 0.8, tokio, clap, cryptal-proto DTOs.

See design: `docs/2026-06-21-cryptal-phase4b-scheduled-rotation-design.md`.

---

## Task 1 (4.B.1): Core — `key_rotation` tracking

**Files:**
- Create: `crates/cryptal-core/migrations/V008__key_rotation.sql`
- Modify: `crates/cryptal-core/src/storage/mod.rs` (seed in `open`; `RotationRecord` + `rotation_record`; bump record inside `rotate_kms_key` / `rotate_root_key`)
- Test: in `crates/cryptal-core/src/storage/mod.rs` `#[cfg(test)]` module (matches existing rotation tests there)

- [ ] **Step 1 — Migration.** Create `V008__key_rotation.sql`:

```sql
CREATE TABLE key_rotation (
    kind            TEXT PRIMARY KEY,   -- 'kms' | 'root'
    last_rotated_at INTEGER NOT NULL,   -- unix ms
    rotation_count  INTEGER NOT NULL DEFAULT 0
);
```

- [ ] **Step 2 — `RotationRecord` + accessor.** In `storage/mod.rs` add:

```rust
/// One key's rotation record (last rotation time + how many times rotated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationRecord {
    pub last_rotated_at: i64, // unix ms
    pub rotation_count: u64,
}

impl Storage {
    /// Rotation record for a key kind: `"kms"` or `"root"`.
    pub fn rotation_record(&self, kind: &str) -> Result<RotationRecord> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT last_rotated_at, rotation_count FROM key_rotation WHERE kind = ?1",
                params![kind],
                |r| {
                    Ok(RotationRecord {
                        last_rotated_at: r.get::<_, i64>(0)?,
                        rotation_count: r.get::<_, i64>(1)? as u64,
                    })
                },
            )
            .map_err(Into::into)
        })
    }
}
```

Use the existing read helper (`with_conn`/equivalent) used by other `Storage` read methods — match the surrounding pattern in this file. Export `RotationRecord` from `cryptal_core` (add to `lib.rs` re-exports next to `Storage`).

- [ ] **Step 3 — Seed at open.** In `Storage::open`, after migrations run and `load_or_create_kms_key`, seed both rows idempotently. The `kms` seed uses the `kms_key.created_at` value; `root` uses `now_ms()`. Use `INSERT OR IGNORE` so reopen never overwrites:

```rust
// Seed key_rotation rows (idempotent). kms inherits the kms_key timestamp;
// root has no historical timestamp, so first observation counts as "rotated now".
let kms_created_at: i64 =
    conn.query_row("SELECT created_at FROM kms_key WHERE id = 1", [], |r| r.get(0))?;
let now = now_ms();
conn.execute(
    "INSERT OR IGNORE INTO key_rotation (kind, last_rotated_at, rotation_count) VALUES ('kms', ?1, 0)",
    params![kms_created_at],
)?;
conn.execute(
    "INSERT OR IGNORE INTO key_rotation (kind, last_rotated_at, rotation_count) VALUES ('root', ?1, 0)",
    params![now],
)?;
```

Place this where `open` has a live `Connection` before constructing `Self` (match how `load_or_create_kms_key` is called).

- [ ] **Step 4 — Bump inside rotate transactions.** In `rotate_kms_key`'s `with_tx`, after the `kms_key` UPDATE and before/after the audit `record_event`, add:

```rust
c.execute(
    "UPDATE key_rotation SET last_rotated_at = ?1, rotation_count = rotation_count + 1 WHERE kind = 'kms'",
    params![now],
)?;
```

In `rotate_root_key`'s `with_tx` add the same for `kind = 'root'` (define a `let now = now_ms();` there — it currently inlines `now_ms()` in the UPDATE; hoist to a `now` binding and reuse).

- [ ] **Step 5 — Tests.** Add to the storage test module:
  - `key_rotation_seeded_on_open`: fresh `Storage::open`; `rotation_record("kms")` has `rotation_count == 0` and `last_rotated_at == kms_key.created_at`; `rotation_record("root")` count `0`.
  - `rotate_kms_bumps_only_kms_record`: capture both records; `rotate_kms_key(None)`; `kms` count `1` and `last_rotated_at` advanced (>=); `root` unchanged.
  - `rotate_root_bumps_only_root_record`: symmetric.
  - `rotation_record_unknown_kind_errors`: `rotation_record("bogus").is_err()`.
  - `key_rotation_persisted_and_idempotent_on_reopen`: rotate kms once, drop, reopen with same RK; `kms` count still `1` (re-seed did not reset).

  Match the existing test helpers in this module for opening a temp `Storage` (look at `open_creates_db_and_kms_key`).

- [ ] **Step 6 — Gate + commit.** `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `cargo test -p cryptal-core`. Commit: `feat(core): track per-key rotation time + count (key_rotation V008)`.

---

## Task 2 (4.B.2): Daemon scheduler + policy

**Files:**
- Create: `crates/cryptal-daemon/src/scheduler.rs`
- Modify: `crates/cryptal-daemon/src/state.rs` (`RotationPolicy` + `AppState` field + constructor), `crates/cryptal-daemon/src/main.rs` (`Args` fields, build policy, spawn scheduler)
- Test: `#[cfg(test)]` in `scheduler.rs`

- [ ] **Step 1 — `RotationPolicy` + AppState field.** In `state.rs`:

```rust
use std::time::Duration;

/// Operator-configured rotation policy (daemon config, not stored in the DB).
#[derive(Debug, Clone)]
pub struct RotationPolicy {
    /// Auto-rotate the KMS key when older than this many days. None = disabled.
    pub kms_rotate_days: Option<u32>,
    /// Warn when the root key is older than this many days. None = disabled.
    pub root_remind_days: Option<u32>,
    /// Scheduler tick period.
    pub check_interval: Duration,
}

impl RotationPolicy {
    /// True when no rotation/reminder dimension is enabled (scheduler can be skipped).
    pub fn is_disabled(&self) -> bool {
        self.kms_rotate_days.is_none() && self.root_remind_days.is_none()
    }
}
```

Add `pub rotation_policy: RotationPolicy` to `AppState`; thread it through `AppState::new(db_path, root_key, root_key_source, rotation_policy)` and update the single call site in `main.rs`. (Also update any test constructors of `AppState`, if present — grep `AppState::new`.)

- [ ] **Step 2 — `scheduler.rs`.** Implement `run_once` (testable, no timers) and `spawn`:

```rust
//! Background rotation scheduler: auto-rotates the KMS key on a schedule and
//! emits root-key staleness reminders. Opt-in via daemon rotation policy.

use crate::state::AppState;
use std::future::Future;

const DAY_MS: i64 = 86_400_000;

fn age_days(last_rotated_at: i64, now_ms: i64) -> u64 {
    (((now_ms - last_rotated_at).max(0)) / DAY_MS) as u64
}

/// Run one scheduler pass. `last_reminded_age` carries cross-tick reminder
/// rate-limit state (so we don't log the same reminder every tick).
pub fn run_once(state: &AppState, last_reminded_age: &mut Option<u64>) {
    let now = cryptal_core::now_ms_public(); // see note below
    let policy = &state.rotation_policy;

    // --- KMS auto-rotation ---
    if let Some(days) = policy.kms_rotate_days {
        match state.storage.rotation_record("kms") {
            Ok(rec) if age_days(rec.last_rotated_at, now) >= days as u64 => {
                match state.storage.rotate_kms_key(Some("scheduler")) {
                    Ok(n) => tracing::info!(rotated_projects = n, "scheduler rotated KMS key"),
                    Err(e) => tracing::error!("scheduler KMS rotation failed: {e}"),
                }
            }
            Ok(_) => {}
            Err(e) => tracing::error!("scheduler could not read kms rotation record: {e}"),
        }
    }

    // --- Root-key reminder (no mutation) ---
    if let Some(days) = policy.root_remind_days {
        match state.storage.rotation_record("root") {
            Ok(rec) => {
                let age = age_days(rec.last_rotated_at, now);
                if age >= days as u64 && *last_reminded_age != Some(age) {
                    tracing::warn!(age_days = age, policy_days = days,
                        "root key is overdue for rotation — run `cryptal admin rotate-root-key`");
                    state.storage.audit_reminder("key:rotate-root-due", age, days);
                    *last_reminded_age = Some(age);
                }
            }
            Err(e) => tracing::error!("scheduler could not read root rotation record: {e}"),
        }
    }
}

/// Spawn the scheduler task. Returns None (no task) when the policy is disabled.
pub fn spawn(
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<()>> {
    if state.rotation_policy.is_disabled() {
        return None;
    }
    let interval = state.rotation_policy.check_interval;
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        let mut last_reminded_age: Option<u64> = None;
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = tick.tick() => run_once(&state, &mut last_reminded_age),
                _ = &mut shutdown => {
                    tracing::info!("rotation scheduler shutting down");
                    break;
                }
            }
        }
    }))
}
```

Notes for the implementer:
- `now_ms()` in `cryptal-core/src/storage/mod.rs` is `pub(crate)`. Expose a clean public helper rather than reaching in: add `pub fn now_ms() -> i64` re-export in `cryptal_core` (or a small public function), and use it here. Do NOT call `SystemTime` directly in the daemon — keep one clock helper. Name it consistently; the snippet's `now_ms_public()` is a placeholder — use the real exported name you create.
- `audit_reminder` is a small new `Storage` method that records a non-mutating audit row (actor `"scheduler"`, action passed in, metadata `{"age_days":age,"policy_days":days}`) via the same `record_event` path used by rotation, wrapped in its own `with_tx`. Add it in `storage/mod.rs` (or `storage/audit.rs` to match where audit writes live) and re-export if needed. Keep metadata free of key material.

- [ ] **Step 3 — `Args` + policy build in `main.rs`.** Add to `Args`:

```rust
/// Auto-rotate the KMS key when older than N days (0/unset = disabled).
#[arg(long, env = "CRYPTAL_KMS_ROTATE_DAYS")]
kms_rotate_days: Option<u32>,
/// Warn when the root key is older than N days (0/unset = disabled).
#[arg(long, env = "CRYPTAL_ROOT_REMIND_DAYS")]
root_remind_days: Option<u32>,
/// Rotation scheduler tick period in seconds.
#[arg(long, env = "CRYPTAL_ROTATION_CHECK_INTERVAL_SECS", default_value_t = 3600)]
rotation_check_interval_secs: u64,
```

Build the policy (treat `Some(0)` as disabled → map to `None`):

```rust
let norm = |d: Option<u32>| d.filter(|&n| n > 0);
let rotation_policy = state::RotationPolicy {
    kms_rotate_days: norm(args.kms_rotate_days),
    root_remind_days: norm(args.root_remind_days),
    check_interval: std::time::Duration::from_secs(args.rotation_check_interval_secs.max(1)),
};
```

Pass it into `AppState::new`. After state is built (before the `.await` join block), spawn:

```rust
let _scheduler = scheduler::spawn(state.clone(), shutdown_signal());
```

Add `mod scheduler;` to the module list. (`shutdown_signal()` installs its own signal handlers; an extra independent listener for the scheduler is fine.)

- [ ] **Step 4 — Tests in `scheduler.rs`.** Build an `AppState` over a temp DB (mirror how daemon tests construct state, or open a `Storage` + wrap). Use policies with `_days: Some(0)` so everything is immediately due:
  - `run_once_rotates_kms_when_due`: policy `kms_rotate_days: Some(0)`; before: `rotation_record("kms").rotation_count == 0`; call `run_once`; after: `== 1`; an audit row `key:rotate-kms` with actor `scheduler` exists.
  - `run_once_skips_kms_when_disabled`: `kms_rotate_days: None`; count stays `0`.
  - `run_once_reminds_root_once`: `root_remind_days: Some(0)`; first `run_once` writes one `key:rotate-root-due` audit row; second immediate `run_once` writes no additional row (assert count of that action == 1).
  - `spawn_returns_none_when_disabled`: both `None` → `spawn(...).is_none()`. (Run inside a `#[tokio::test]` since `spawn` touches the runtime only when enabled; the disabled path returns before spawning, so a plain test works too — match existing daemon test style.)

  Query audit rows via the existing audit list/storage API (`crates/cryptal-core/src/storage/audit.rs`) — find the read method used by `cryptal-daemon/src/audit.rs`.

- [ ] **Step 5 — Gate + commit.** Build daemon (`cargo build -p cryptal-daemon`), `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `cargo test -p cryptal-daemon -p cryptal-core`. Commit: `feat(daemon): scheduled KMS rotation + root-key reminders (opt-in policy)`.

---

## Task 3 (4.B.3): Status surface — proto + route + client + CLI + docs

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs` (DTOs), `crates/cryptal-daemon/src/admin.rs` (route + handler), `crates/cryptal-daemon/src/main.rs` (route already via `admin::router()` — just add the route there), `crates/cryptal-client/src/...` (client method), `crates/cryptal-cli/src/commands/admin.rs` (subcommand), `docs/operations.md`, `docs/roadmap.md`, `CHANGELOG.md`
- Test: daemon e2e (extend the admin rotation e2e tests), CLI integration (`crates/cryptal-cli/tests/admin_rotation.rs` or a new test file)

- [ ] **Step 1 — Proto DTOs.** In `cryptal-proto/src/lib.rs`:

```rust
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct KeyRotationStatus {
    pub last_rotated_at: i64,
    pub age_days: u64,
    pub policy_days: Option<u32>,
    pub auto: bool,
    pub due: bool,
    pub rotation_count: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RotationStatusResponse {
    pub kms: KeyRotationStatus,
    pub root: KeyRotationStatus,
}
```

Match the derive/utoipa attributes used by the existing `RotateKmsResponse` in this file (if it derives `utoipa::ToSchema`, do the same so the OpenAPI doc stays complete).

- [ ] **Step 2 — Handler + route.** In `admin.rs` add `rotation_status` handler and register `GET /v1/admin/rotation-status`:

```rust
async fn rotation_status(
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<RotationStatusResponse>), ApiError> {
    let now = /* exported now_ms */;
    let policy = &state.rotation_policy;
    let kms_rec = state.storage.rotation_record("kms")?;
    let root_rec = state.storage.rotation_record("root")?;
    let mk = |rec: cryptal_core::RotationRecord, policy_days: Option<u32>, auto: bool| {
        let age_days = (((now - rec.last_rotated_at).max(0)) / 86_400_000) as u64;
        let due = policy_days.is_some_and(|d| age_days >= d as u64);
        KeyRotationStatus { last_rotated_at: rec.last_rotated_at, age_days, policy_days, auto, due, rotation_count: rec.rotation_count }
    };
    let resp = RotationStatusResponse {
        kms: mk(kms_rec, policy.kms_rotate_days, policy.kms_rotate_days.is_some()),
        root: mk(root_rec, policy.root_remind_days, false),
    };
    Ok((StatusCode::OK, Json(resp)))
}
```

Add `.route("/v1/admin/rotation-status", get(rotation_status))` to `admin::router()` (import `get`). It inherits the owner gate via the cap table (same domain/path prefix as the other `/v1/admin/*` routes — verify `capability.rs` maps `/v1/admin/*` to `Domain::Admin` with read action; if the cap inference keys off method, GET→read still requires `admin:*:read` which only owner `*:*:*` satisfies — confirm and adjust the cap table entry if a GET admin route needs an explicit mapping).

- [ ] **Step 3 — Client method.** Add `rotation_status(&self) -> Result<RotationStatusResponse>` next to the existing `rotate_kms_key`/`rotate_root_key` client methods (GET `/v1/admin/rotation-status`). Match the existing request/deserialize pattern.

- [ ] **Step 4 — CLI subcommand.** In `commands/admin.rs` add `rotation-status` to the `admin` subcommand enum + handler: call the client, then either print JSON (`--json`) or a small aligned table:

```
KIND  LAST ROTATED          AGE   POLICY   DUE   COUNT
kms   2026-06-21T11:00:00Z  0d    90d      no    1
root  2026-03-01T09:00:00Z  112d  90d      YES   0
```

Format `last_rotated_at` (unix ms) to RFC3339 with the time crate already used in the CLI (grep for existing timestamp formatting). `policy_days` None → `-`. Honor `--quiet` (suppress the table; exit code only). Honor `--json` (serialize the response).

- [ ] **Step 5 — Tests.**
  - Daemon e2e (extend admin rotation tests): `GET /v1/admin/rotation-status` over UDS → 200; default (no policy) `kms.due == false`, `policy_days == None`. After a `rotate-kms-key`, status `kms.rotation_count == 1`, `age_days == 0`. Non-owner over TCP → 403.
  - CLI integration: spawn daemon (env-backed, like the existing `admin_rotation.rs` helper), run `cryptal admin rotation-status --json`, parse stdout as `RotationStatusResponse`, assert both kinds present.

- [ ] **Step 6 — Docs.**
  - `docs/operations.md` Key Rotation section (line ~167): add a "Scheduled rotation & reminders" subsection — the three env/flags (`CRYPTAL_KMS_ROTATE_DAYS`, `CRYPTAL_ROOT_REMIND_DAYS`, `CRYPTAL_ROTATION_CHECK_INTERVAL_SECS`), that KK auto-rotates but RK only reminds (and why), the `key:rotate-root-due` audit action, and `cryptal admin rotation-status` usage.
  - `docs/roadmap.md`: relabel Phase 4 table — 4.A Key rotation (Done), **4.B Scheduled rotation + reminders (Done)**, **4.C Dynamic secret generation (Planned)**.
  - `CHANGELOG.md`: add the 4.B entry under Unreleased.

- [ ] **Step 7 — Full gate + commit.** `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo build -p cryptal-daemon`, `cargo test --workspace`, `cargo audit`, `just lint` if defined. Commit: `feat: rotation-status surface (daemon + client + cryptal admin rotation-status)`.

---

## Final review (controller)

After all three tasks: dispatch a code reviewer over the full 4.B diff (commit-by-commit per the standing review-before-PR rule), fix findings, then open + merge the PR, sync main, tag `phase4b-scheduled-rotation-done`, update the project memory.
