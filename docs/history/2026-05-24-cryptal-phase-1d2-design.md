# Cryptal Phase 1.D2 — `actor_id` Plumbing on Writes (Design)

**Date:** 2026-05-24
**Issue:** [#8](https://github.com/wazag/cryptal/issues/8)
**Status:** Approved
**Predecessor:** Phase 1.D5 (auth gate + TCP/TLS listener, PR #32 merged)
**Successors:** 1.D3 (audit log writes — extends actor_id capture to every mutation), 1.D4 (personal secrets, #5)

---

## 1. Goal

Wire the authenticated identity into the three storage methods that already have an `actor_id` schema column or are getting one in this phase. After 1.D2:

- `secret_version.actor_id` is populated on every `put_secret` and `restore_version`.
- `secret_tag.actor_id` + `secret_tag.attached_at` are populated on every `attach_tag` (new V005 migration adds the columns).
- UDS calls continue to record `actor_id = NULL` (no auth gate → no Identity available).
- TCP calls record `actor_id = <identity.id>` extracted from the auth middleware.

**Out of scope (deferred to 1.D3 or beyond):**
- Audit log row writes (#7, 1.D3).
- `actor_id` on management writes (identity / identity-kind / project / env / folder / token CRUD). Those tables don't have `actor_id` columns; recording who-did-what for them belongs in audit_log, which 1.D3 owns.
- Detach actor capture (no row remains after a DELETE FROM secret_tag).
- Hot-path identity extraction for handlers that don't change in this phase.

---

## 2. Architecture (delta from 1.D5)

| File | Change |
|---|---|
| `cryptal-core/migrations/V005__actor_on_secret_tag.sql` | new — `ALTER TABLE secret_tag ADD COLUMN actor_id TEXT; ADD COLUMN attached_at INTEGER;` |
| `cryptal-core/src/storage/secrets.rs` | `put_secret` + `restore_version` gain `actor_id: Option<&str>` last param; populate `secret_version.actor_id`. |
| `cryptal-core/src/storage/tags.rs` | `attach_tag` gains `actor_id: Option<&str>` last param; populate `secret_tag.actor_id` + `attached_at`. |
| `cryptal-core/tests/migrations_v005.rs` | new — schema-shape test (columns present, nullable). |
| `cryptal-core/tests/secrets.rs` | extend — three new assertions for `secret_version.actor_id` (with-actor, None-actor, restore-with-actor). |
| `cryptal-core/tests/tags.rs` | extend — two new assertions for `secret_tag.actor_id` + `attached_at`. |
| `cryptal-daemon/src/secrets.rs` | `put_secret` and `restore` handlers extract `Option<Extension<Identity>>`, pass `identity.as_ref().map(|e| e.0.id.as_str())` to storage. |
| `cryptal-daemon/src/tags.rs` | `attach` handler same shape. |
| `cryptal-client/tests/e2e_tcp_actor.rs` | new — TCP put_secret → assert `secret_version.actor_id == identity.id`. |
| `cryptal-client/tests/e2e_uds_actor_is_null.rs` | new — UDS put_secret → assert `secret_version.actor_id IS NULL`. |
| `cryptal-client/src/lib.rs`, `cryptal-py/src/lib.rs`, `python/cryptal/__init__.py` | **no change**. actor_id is server-side, derived from the token at the daemon. |

**Call-site sweep:** every existing storage-layer test that calls `put_secret`, `restore_version`, or `attach_tag` gets a trailing `None` argument. Mechanical edit across `tests/secrets.rs`, `tests/tags.rs`, `tests/imports.rs`, `tests/versions.rs`.

**Auth wire reuse:** the auth middleware in `crates/cryptal-daemon/src/auth.rs` (Phase 1.D5) already does `req.extensions_mut().insert(identity);` on every successful authenticated request. No change to auth.rs.

**Domain re-export:** `Identity` is already re-exported from `cryptal_core` (1.D). Handlers add `use cryptal_core::Identity;`.

**No new dependencies.**

---

## 3. V005 migration

```sql
ALTER TABLE secret_tag ADD COLUMN actor_id TEXT;
ALTER TABLE secret_tag ADD COLUMN attached_at INTEGER;
```

SQLite supports `ALTER TABLE ADD COLUMN` natively — no table rebuild, no `PRAGMA foreign_keys` bracketing needed. Existing rows get `NULL` for both columns.

**No FK constraint** on `actor_id`. Adding one would require a full table rebuild. Consistent with V001's `secret_version.actor_id`, which is also unconstrained TEXT. The "should reference identity.id" invariant is a storage-layer convention enforced by callers.

**`attached_at` semantics:** always populated by `attach_tag` going forward (via `now_ms()`), independent of whether `actor_id` is `Some` or `None`. Pre-existing rows have `NULL` for both — the schema permits it, and no existing test reads these new columns.

Migration test (`tests/migrations_v005.rs`):
- Both columns appear in `PRAGMA table_info(secret_tag)`.
- Both are nullable.

---

## 4. Storage signature changes

Three methods gain `actor_id: Option<&str>` as the final parameter.

### `put_secret`

```rust
pub fn put_secret(
    &self,
    project_slug: &str,
    env_slug: &str,
    path: &FolderPath,
    name: &str,
    value: &str,
    comment: Option<&str>,
    actor_id: Option<&str>,
) -> Result<SecretWithValue>
```

Internal: the existing `INSERT INTO secret_version (..., actor_id, ...)` currently binds a `NULL` literal for `actor_id`. Replace with the new bind parameter.

### `restore_version`

```rust
pub fn restore_version(
    &self,
    project_slug: &str,
    env_slug: &str,
    path: &FolderPath,
    name: &str,
    version: i64,
    comment: Option<&str>,
    actor_id: Option<&str>,
) -> Result<SecretWithValue>
```

Same internal change to its `secret_version` INSERT.

### `attach_tag`

```rust
pub fn attach_tag(
    &self,
    project_slug: &str,
    env_slug: &str,
    path: &FolderPath,
    secret_name: &str,
    tag_slug: &str,
    actor_id: Option<&str>,
) -> Result<()>
```

Internal: the existing `INSERT INTO secret_tag (secret_id, tag_id) VALUES (?1, ?2)` becomes:

```sql
INSERT INTO secret_tag (secret_id, tag_id, actor_id, attached_at)
VALUES (?1, ?2, ?3, ?4)
```

with `now_ms()` for the timestamp.

### `detach_tag` — unchanged

A DELETE leaves no row to carry `actor_id`. Detach actor will be captured in `audit_log` when 1.D3 lands.

### Clippy

`put_secret` goes from 6 → 7 params; `restore_version` 6 → 7; `attach_tag` 5 → 6. Default `clippy::too_many_arguments` threshold warns at >7, so all three stay under the line and no suppression is needed. If a future bump of the threshold or addition of further params triggers the lint, suppress at the function with `#[allow(clippy::too_many_arguments)]`, consistent with prior Phase 1 suppressions in `storage/imports.rs` and `cryptal-py/src/lib.rs`.

### Signature-style choice

`Option<&str>` (just the ID), not `Option<&Identity>`. Storage doesn't need `name` / `kind` / `created_at`. `&str` is the minimal coupling and matches the existing 1-segment style elsewhere.

---

## 5. Daemon handler extraction

Three handlers gain `Option<Extension<Identity>>` and pass the ID through.

**`cryptal-daemon/src/secrets.rs` — `put_secret`:**

```rust
async fn put_secret(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&req.path)?;
    let secret = s.storage.put_secret(
        &project, &env, &path, &req.name, &req.value,
        req.comment.as_deref(), actor_id,
    )?;
    Ok(Json(to_value_dto(secret)))
}
```

Same shape for `restore_version` and `tags::attach_tag`.

**Why `Option<Extension<Identity>>` and not `Extension<Identity>`:**
- TCP requests pass through the auth middleware → `Identity` IS in extensions → `Some(Extension(identity))`.
- UDS requests have no middleware → no `Identity` in extensions. Required `Extension<T>` would 500. `Option<Extension<T>>` returns `None` gracefully.

**axum 0.8 compatibility:** `Extension<T>` implements `OptionalFromRequestParts`, so `Option<Extension<T>>` works as a handler param. Unlike `ConnectInfo<T>` (which does NOT implement `OptionalFromRequestParts` and required the request-extensions-read workaround in 1.D5's auth.rs), `Extension<T>` does, so the idiomatic `Option<...>` form works directly.

**Extractor ordering:** `State<AppState>` first (as today), then `Option<Extension<Identity>>`, then `Path<...>`, then `Json<...>`. Matches the convention established by other handler files.

**Imports added to the two changed handler files:**

```rust
use axum::Extension;
use cryptal_core::Identity;
```

---

## 6. Testing

### `cryptal-core` unit + integration tests

**`tests/migrations_v005.rs` (new):**
- Both `actor_id` and `attached_at` columns present in `PRAGMA table_info(secret_tag)`.
- Both nullable (`NOT NULL = 0`).

**`tests/secrets.rs` (extend):**
- `put_secret_persists_actor_id` — `put_secret(..., Some("ident_abc"))`; assert latest `secret_version.actor_id == "ident_abc"` via direct SQL query.
- `put_secret_with_none_actor_persists_null` — call with `None`; assert `secret_version.actor_id IS NULL`.
- `restore_version_persists_actor_id` — put twice then `restore_version(..., Some("ident_xyz"))`; assert restored row has `actor_id == "ident_xyz"`.

**`tests/tags.rs` (extend):**
- `attach_tag_persists_actor_id_and_timestamp` — `attach_tag(..., Some("ident_abc"))`; assert `secret_tag.actor_id == "ident_abc"` AND `attached_at > 0`.
- `attach_tag_with_none_actor_still_sets_timestamp` — `attach_tag(..., None)`; assert `actor_id IS NULL` AND `attached_at > 0`.

### `cryptal-client` e2e tests

**`tests/e2e_tcp_actor.rs` (new):**
- Spawn daemon with `--listen-tcp 127.0.0.1:0` (1.D5 fixture pattern).
- Mint a token via UDS; capture the identity id used.
- Build TCP client + `put_secret` over TCP.
- Open daemon's sqlite directly; read the new `secret_version` row; assert `actor_id == captured_identity_id`.

**`tests/e2e_uds_actor_is_null.rs` (new):**
- Spawn daemon UDS-only (no `--listen-tcp`).
- `put_secret` over UDS.
- Open sqlite; assert `secret_version.actor_id IS NULL`.

The two new e2e tests together pin the regression guarantee: UDS continues to record NULL (no breakage), TCP records the authenticated identity.

### Existing call sites — mechanical sweep

Every test that calls the three changed methods gets a trailing `None` argument added. Estimated impact:
- `cryptal-core/tests/secrets.rs` (~6 call sites)
- `cryptal-core/tests/tags.rs` (~3 call sites)
- `cryptal-core/tests/imports.rs` (~4 call sites)
- `cryptal-core/tests/versions.rs` (~5 call sites)
- `cryptal-client/tests/e2e_secrets.rs`, `e2e_versions.rs`, `e2e_tags.rs` — **no change**. These go through the client API, which is transport-side and doesn't take `actor_id`.
- `tests/python/test_*_e2e.py` — **no change** for the same reason.

### What's NOT tested in 1.D2

- Audit log row writes — 1.D3 owns those.
- `actor_id` on management writes (identity / identity-kind / project / env / folder / token CRUD) — those tables don't have `actor_id` columns. Capturing who-did-what for them belongs in the audit_log path landing in 1.D3.
- Detach actor capture — see §4.

---

## 7. Deferred items (issues filed or already tracked)

| Item | Tracking |
|---|---|
| Audit log row writes on every mutation | #7 (1.D3) |
| `actor_id` on management writes | Bundled into 1.D3's audit log strategy |
| Personal secrets per identity | #5 (1.D4) |
| Detach actor capture | 1.D3 audit log |
| AI-agent-safe secrets (handle + materialize/exec) | #26 |
