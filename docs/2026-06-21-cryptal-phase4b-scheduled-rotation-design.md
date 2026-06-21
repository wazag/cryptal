# Cryptal Phase 4.B — Scheduled rotation + reminders: Design + Plan

> **Status:** Approved (autonomous, best-judgment). 2026-06-21. Second Phase 4 sub-project. Builds on 4.A (`rotate_kms_key` / `rotate_root_key`).

## Goal

Make rotation **proactive** instead of purely manual:

1. **Scheduled KK auto-rotation** — a daemon background task rotates the KMS key (KK) automatically when it exceeds a configured max age. KK rotation needs no external key material and is atomic, so it is safe to automate.
2. **RK rotation reminders** — the same task emits a warning + audit record when the Root Key (RK) exceeds a configured max age. RK rotation is **not** auto-performed (env-backed RK cannot be persisted by the daemon, and auto-rewriting `root.key` is operationally riskier), so this is a nudge, not an action.
3. **Rotation status surface** — `GET /v1/admin/rotation-status`, client method, and `cryptal admin rotation-status` so an operator can see each key's age, policy, and whether a rotation is due.

Everything is **opt-in**: with no policy configured, no background rotation happens and behaviour is identical to today.

## Background (from 4.A)

- `Storage::rotate_kms_key(actor) -> Result<u64>` and `Storage::rotate_root_key(new_rk, actor) -> Result<()>` exist and are atomic.
- Both UPDATE `kms_key.created_at`, so that column **cannot** distinguish "KK last rotated" from "RK last rotated". We need separate tracking.
- Daemon `state::AppState` holds `storage: Arc<Storage>`, `root_key_source: RootKeySource`. The Tokio runtime spawns one task per listener (`main.rs`); adding a scheduler task is a natural fit.

## Decisions

### 1. Rotation tracking — new table `key_rotation` (migration V008)

```sql
-- V008__key_rotation.sql
CREATE TABLE key_rotation (
    kind            TEXT PRIMARY KEY,   -- 'kms' | 'root'
    last_rotated_at INTEGER NOT NULL,   -- unix ms
    rotation_count  INTEGER NOT NULL DEFAULT 0
);
```

- **Seeding at `Storage::open`** (idempotent, after migrations run): if a row is missing, insert it.
  - `kms`: seed `last_rotated_at` from the existing `kms_key.created_at` (best available "KK born/rotated" timestamp), `rotation_count = 0`.
  - `root`: seed `last_rotated_at = now_ms()` (we have no historical RK timestamp; "unknown" is treated as "rotated at first observation"), `rotation_count = 0`.
- **Updates** happen inside the existing rotation transactions (same `with_tx`, atomic with the re-wrap):
  - `rotate_kms_key`: `UPDATE key_rotation SET last_rotated_at = ?now, rotation_count = rotation_count + 1 WHERE kind = 'kms'`.
  - `rotate_root_key`: same for `kind = 'root'`.

New core accessor:

```rust
/// One key's rotation record.
#[derive(Debug, Clone, Copy)]
pub struct RotationRecord {
    pub last_rotated_at: i64, // unix ms
    pub rotation_count: u64,
}

impl Storage {
    /// Fetch the rotation record for a key kind ("kms" | "root").
    pub fn rotation_record(&self, kind: &str) -> Result<RotationRecord> { ... }
}
```

`kind` is a `&str` at the storage boundary (kept simple; only two callers, both internal). The daemon/CLI use a typed enum (below) and pass `.as_str()`.

### 2. Rotation policy — daemon configuration (env / flags), not stored in DB

Policy is operator configuration, not data — keep it out of the encrypted DB and make it restart-cheap to change. Add to `cryptal-daemon` `Args`:

| Flag | Env | Meaning | Default |
|---|---|---|---|
| `--kms-rotate-days <N>` | `CRYPTAL_KMS_ROTATE_DAYS` | Auto-rotate KK when older than N days. `0`/unset = disabled. | disabled |
| `--root-remind-days <N>` | `CRYPTAL_ROOT_REMIND_DAYS` | Warn when RK older than N days. `0`/unset = disabled. | disabled |
| `--rotation-check-interval-secs <S>` | `CRYPTAL_ROTATION_CHECK_INTERVAL_SECS` | Scheduler tick period. | `3600` (1h) |

Carried in a small `RotationPolicy { kms_rotate_days: Option<u32>, root_remind_days: Option<u32>, check_interval: Duration }` placed on `AppState` (so the status route can echo policy). `None` = that dimension disabled.

### 3. Scheduler — Tokio background task in the daemon

New module `cryptal-daemon/src/scheduler.rs`:

```rust
pub fn spawn(state: AppState, shutdown: impl Future<Output = ()> + Send + 'static)
    -> Option<tokio::task::JoinHandle<()>>
```

- Returns `None` (does not spawn) when **both** `kms_rotate_days` and `root_remind_days` are unset — zero overhead when unused.
- Loop: `tokio::select!` between `interval.tick()` and the shared shutdown signal; exits cleanly on shutdown.
- On each tick call `run_once(&state)`:
  - **KK**: if `kms_rotate_days = Some(d)` and `age(kms) >= d days` → `storage.rotate_kms_key(Some("scheduler"))`; on success `tracing::info!`; on error `tracing::error!` and continue (next tick retries). The `key:rotate-kms` audit row is written by `rotate_kms_key` itself (actor `"scheduler"`).
  - **RK**: if `root_remind_days = Some(d)` and `age(root) >= d days` → `tracing::warn!` + audit a **non-mutating** reminder event `key:rotate-root-due` (actor `"scheduler"`, metadata `{ "age_days": n, "policy_days": d }`). To avoid log spam every tick, reminders are rate-limited to at most once per 24h of wall-age crossing — implemented simply by only emitting when `age_days` has increased since the last emitted value (track last-reminded-age in an in-task `Option<u64>`; resets when the daemon restarts, which is acceptable).
- `main.rs` wires it after `AppState` is built, sharing a `shutdown_signal()` future. Because `shutdown_signal()` is currently consumed per-listener, refactor to a `tokio::sync::watch` or a cloneable broadcast so both listeners and the scheduler observe shutdown. **Minimal approach:** give the scheduler its own independent `shutdown_signal()` future (same SIGTERM/SIGINT/Ctrl+C); each call installs its own handler, which is fine — multiple signal listeners coexist. This avoids refactoring listener wiring.

`run_once` is a free function taking `&AppState` so it is unit-testable without spawning a task or waiting on a timer.

### 4. Reminder audit action

Add `key:rotate-root-due` as an audit action string (no schema change — `audit_log.action` is free-text TEXT). It is informational; it carries only `age_days` / `policy_days`, never key material. Document it alongside `key:rotate-kms` / `key:rotate-root`.

### 5. Status surface

`GET /v1/admin/rotation-status` (owner-gated like the other admin routes; allowed over UDS). Response:

```rust
// cryptal-proto
pub struct RotationStatusResponse {
    pub kms: KeyRotationStatus,
    pub root: KeyRotationStatus,
}
pub struct KeyRotationStatus {
    pub last_rotated_at: i64,        // unix ms
    pub age_days: u64,
    pub policy_days: Option<u32>,    // configured max age (None = no policy)
    pub auto: bool,                  // true only for kms when kms_rotate_days set
    pub due: bool,                   // age_days >= policy_days (false if no policy)
    pub rotation_count: u64,
}
```

Handler reads `rotation_record("kms"/"root")`, computes `age_days` from `now_ms()`, fills `policy_days`/`auto`/`due` from `state.rotation_policy`. `auto` is `true` for `root` never (reminders only); `true` for `kms` iff a KK policy is set.

### 6. Client + CLI

- client: `rotation_status() -> RotationStatusResponse`.
- CLI: `cryptal admin rotation-status` — prints a small table (kind, last rotated, age, policy, due, count); honors `--json` (emit the response) and `--quiet`. No new flags for configuring policy (policy is daemon-side config, surfaced in `cryptal status`/docs, not mutated via CLI in this cut).

## Daemon wiring summary

1. Parse the three new `Args` fields → build `RotationPolicy`.
2. `AppState::new(..., rotation_policy)` stores it (add field; update the single constructor + the one call site).
3. After state build, `scheduler::spawn(state.clone(), shutdown_signal())`; keep the `JoinHandle` (ignore on shutdown like the listeners).
4. Register `/v1/admin/rotation-status` in `admin::router()`.

## Testing

**Core (`storage`):**
- `key_rotation` seeded on fresh open: `kms.last_rotated_at == kms_key.created_at`, both counts `0`.
- `rotate_kms_key` bumps `kms` record (count→1, timestamp advances) and leaves `root` untouched; `rotate_root_key` the reverse.
- `rotation_record("kms")` / `("root")` return expected values; unknown kind → error.
- Reopen preserves records (persisted), and re-seeding is idempotent (no duplicate/overwrite on second open).

**Scheduler (`run_once`, no timers):**
- Build `AppState` with a policy where `kms_rotate_days = Some(0)` (everything immediately "due"): after `run_once`, `kms` rotation_count incremented and a `key:rotate-kms` audit row exists with actor `scheduler`.
- Policy with `kms_rotate_days = None`: `run_once` does not rotate (count unchanged).
- `root_remind_days = Some(0)`: `run_once` writes one `key:rotate-root-due` audit row; a second immediate `run_once` does **not** write another (rate-limit holds within the same age_days).
- Disabled policy (both `None`): `scheduler::spawn` returns `None`.

**Daemon/e2e:**
- `GET /v1/admin/rotation-status` over UDS → 200 with both keys, `due=false` under no policy.
- Non-owner over TCP → 403 (same gate as other admin routes).
- After `POST /v1/admin/rotate-kms-key`, status shows `kms.rotation_count == 1` and a fresh `age_days == 0`.

**CLI integration:**
- `cryptal admin rotation-status` prints both kinds; `--json` parses as `RotationStatusResponse`.

**Security:**
- No key material in any new audit metadata, log line, or status response (only timestamps/ages/counts/flags). `rotation-status` returns no key bytes.

## Decomposition

1. **4.B.1 core** — V008 migration + `key_rotation` seed in `open` + `RotationRecord`/`rotation_record` + update both `rotate_*` transactions + core tests.
2. **4.B.2 scheduler** — `RotationPolicy` type, `scheduler.rs` (`spawn` + `run_once`), `Args` fields, `AppState` field + wiring in `main.rs`, scheduler unit tests.
3. **4.B.3 surface** — `RotationStatusResponse`/`KeyRotationStatus` proto, `/v1/admin/rotation-status` handler, client method, `cryptal admin rotation-status` CLI, docs (`operations.md` rotation runbook: scheduling + reminders + status; `roadmap.md` relabel 4.B; CHANGELOG), full gate + review + PR + merge.

## Out of scope (this cut)

- Auto RK rotation (file-backed could in principle auto-rotate, but the failure mode — `root.key` write fails after the DB commit, leaving an unstartable daemon — argues for keeping RK manual; reminders only).
- Per-project DEK rotation / secret re-encryption (heavier follow-up, also deferred by 4.A).
- Per-secret staleness reminders (secret-age nudges) — possible later; not key rotation.
- Configuring policy via API/CLI (policy stays daemon config); cron-expression schedules (only a fixed interval + day-based age here).
- Persisting reminder rate-limit state across restarts (in-memory is sufficient).

## Roadmap reconciliation

`docs/roadmap.md` currently lists Phase 4.B as "Dynamic secret generation". Relabel: **4.A** key rotation (done), **4.B** scheduled rotation + reminders (this), **4.C** dynamic secret generation (planned, large net-new subsystem — separate design + checkpoint before building).
