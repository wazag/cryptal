# Cryptal Phase 1.D3 — Audit Log Writes on Every Mutation (Design)

**Date:** 2026-05-25
**Issue:** [#7](https://github.com/wazag/cryptal/issues/7)
**Status:** Approved
**Predecessor:** Phase 1.D2 (`actor_id` plumbing on writes, PR #33 merged)
**Successors:** 1.D4 (personal secrets, #5), #26 (AI-agent-safe secrets), future `GET /v1/audit` endpoint.

---

## 1. Goal

Wire audit-log row writes into every mutation in the daemon — project / environment / folder / secret / tag / folder-import / identity-kind / identity / token CRUD. Each mutation emits a row in `audit_log` carrying `actor_id`, `action`, `project_id`, `environment_id`, `resource_path`, and a small method-specific `metadata_json` object. The row is INSERT'd in the SAME transaction as the mutation it audits — commit-or-rollback together.

After 1.D3:

- Every mutation across ~24 storage methods emits an `audit_log` row.
- `actor_id` reflects the authenticated identity on TCP, `NULL` on UDS (same semantic as 1.D2 established).
- `record_auth_event` from 1.D5 stays as-is (auth-failure path, best-effort, no transaction join).
- Mutation events are load-bearing (transaction-joined; an audit failure rolls back the mutation).

**Out of scope:**
- `GET /v1/audit` query endpoint — write-only this phase. Forensics via direct SQLite for now. File as follow-up.
- Audit log retention / pruning.
- Pre/post value snapshots in `metadata_json` (only "which fields changed" for updates).
- Failed-input audit events (e.g. 400 on bad slug).
- Per-record-event-failure handling beyond plain rollback.

---

## 2. Architecture (delta from 1.D2)

| File | Change |
|---|---|
| `cryptal-core/src/storage/audit.rs` | extend with `record_event(c, actor_id, action, project_id?, env_id?, resource_path, metadata)` helper. |
| `cryptal-core/src/storage/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` | every mutation method gains `actor_id: Option<&str>` as the final parameter and calls `self.record_event(...)` inside its `with_tx` block. Methods currently using `with_conn` migrate to `with_tx`. |
| `cryptal-daemon/src/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` | every mutation handler extracts `Option<Extension<Identity>>` and passes `actor_id` through. Read-only handlers unchanged. |
| `cryptal-core/tests/audit.rs` | extend with shared helper `latest_audit_row(db_path)`. |
| `cryptal-core/tests/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` | new tests per resource family asserting audit rows. Existing tests get trailing `None` sweep. |
| `cryptal-client/tests/e2e_tcp_audit_trail.rs` | new — mint token, do several mutations over TCP, assert audit_log captures the identity, assert no `cryp_…` plaintext in metadata. |

**No schema migration.** The `audit_log` table from V001 already has every column we need.

**No new dependencies.** `serde_json` is a workspace dep already.

**Audit reads stay out-of-band.** Forensics queries SQLite directly. The future `GET /v1/audit` endpoint is filed separately so it gets its own filtering/pagination/auth design.

---

## 3. `record_event` helper

```rust
// In crates/cryptal-core/src/storage/audit.rs, alongside record_auth_event:

impl Storage {
    /// Record a mutation event inside the caller's transaction.
    /// Caller MUST hold an open Connection (typically via `with_tx`).
    pub(crate) fn record_event(
        &self,
        c: &rusqlite::Connection,
        actor_id: Option<&str>,
        action: &str,
        project_id: Option<&str>,
        environment_id: Option<&str>,
        resource_path: &str,
        metadata: serde_json::Value,
    ) -> Result<()> {
        c.execute(
            "INSERT INTO audit_log
               (id, ts, actor_id, action, project_id, environment_id, resource_path, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                Ulid::new().to_string(),
                now_ms(),
                actor_id,
                action,
                project_id,
                environment_id,
                resource_path,
                metadata.to_string(),
            ],
        )?;
        Ok(())
    }
}
```

**Visibility:** `pub(crate)` — only callable within `cryptal-core`. Daemon and client never call it directly.

**Transactional contract:** caller passes the `&Connection` from inside their `with_tx` closure. The INSERT joins the caller's transaction; commit/rollback covers both atomically.

**Failure handling:** errors propagate via `?`. An audit failure rolls back the whole transaction. Unauditable mutations are refused mutations. (This is stricter than `record_auth_event`, which silently swallows errors — auth events are background metadata; mutation events are load-bearing.)

**Locking:** takes `&Connection`, not `&self`, so it does NOT try to re-acquire the storage Mutex. Runs entirely under the lock the caller already holds.

---

## 4. Action naming + `resource_path` + metadata

### Action strings (always `<resource>:<verb>`, lowercase, colon-separated)

Same convention as the existing `auth:missing` / `auth:forbidden` events.

| Storage method | Action |
|---|---|
| `create_project` | `project:create` |
| `update_project_name` | `project:update` |
| `delete_project` | `project:delete` |
| `create_environment` | `environment:create` |
| `update_environment` | `environment:update` |
| `delete_environment` | `environment:delete` |
| `create_folder` | `folder:create` |
| `update_folder` | `folder:update` |
| `delete_folder` | `folder:delete` |
| `put_secret` | `secret:put` |
| `delete_secret` | `secret:delete` |
| `restore_version` | `secret:restore` |
| `create_tag` | `tag:create` |
| `update_tag` | `tag:update` |
| `delete_tag` | `tag:delete` |
| `attach_tag` | `tag:attach` |
| `detach_tag` | `tag:detach` |
| `create_folder_import` | `import:create` |
| `update_folder_import` | `import:update` |
| `delete_folder_import` | `import:delete` |
| `create_identity_kind` | `identity_kind:create` |
| `delete_identity_kind` | `identity_kind:delete` |
| `create_identity` | `identity:create` |
| `update_identity` | `identity:update` |
| `delete_identity` | `identity:delete` |
| `mint_token` | `token:mint` |
| `revoke_token` | `token:revoke` |

### `resource_path`

Mirrors the canonical REST URL minus the `/v1/` prefix.

| Resource | Example |
|---|---|
| project | `projects/myapp` |
| environment | `projects/myapp/environments/prod` |
| folder | `projects/myapp/environments/prod/folders/db` |
| secret | `projects/myapp/environments/prod/secrets/db/host` |
| tag | `projects/myapp/tags/critical` |
| folder import | `projects/myapp/environments/prod/folders/db/imports/<import-id>` |
| identity_kind | `identity-kinds/bot` |
| identity | `identities/<identity-id>` |
| token | `tokens/<token-id>` |

### `project_id` and `environment_id` columns

Populated when meaningful; NULL otherwise. Lets future audit queries filter by project / env quickly.

| Resource | project_id | environment_id |
|---|---|---|
| project | the project's own ID | NULL |
| environment | parent project_id | the env's own ID |
| folder | resolved project_id | resolved env_id |
| secret | resolved project_id | resolved env_id |
| tag | parent project_id | NULL |
| import | resolved project_id | resolved env_id |
| identity_kind | NULL | NULL |
| identity | NULL | NULL |
| token | NULL | NULL |

### `metadata_json` shapes (minimal, method-specific)

```text
project:create        {"name": "<display-name>"}
project:update        {"changed": ["name"]}
project:delete        {}
environment:create    {"slug": "<slug>", "name": "<display-name>"}
environment:update    {"changed": [ ... subset of "name","position" ... ]}
environment:delete    {}
folder:create         {}
folder:update         {"changed": [ ... subset of "name","parent_path" ... ]}
folder:delete         {}
secret:put            {"version": <new-version-number>}
secret:delete         {}
secret:restore        {"restored_from": <old-version>, "new_version": <new-version>}
tag:create            {"slug": "<slug>", "color": "<hex-or-null>"}
tag:update            {"changed": [ ... subset of "slug","color" ... ]}
tag:delete            {}
tag:attach            {"tag": "<tag-slug>"}
tag:detach            {"tag": "<tag-slug>"}
import:create         {"source_env": "<slug>", "source_path": "<path>", "recursive": <bool>}
import:update         {"changed": [ ... subset of "source_env","source_path","recursive","position" ... ]}
import:delete         {}
identity_kind:create  {"description": "<text-or-null>"}
identity_kind:delete  {}
identity:create       {"name": "<display>", "kind": "<slug>"}
identity:update       {"changed": [ ... subset of "name","kind" ... ]}
identity:delete       {}
token:mint            {"scope": ["<cap1>","<cap2>"], "expires_at": <unix-ms-or-null>}
token:revoke          {}
```

**Plaintext-leak discipline:** `token:mint` records the scope and the expiry, NEVER the plaintext token (`cryp_…`) and NEVER the PHC hash. The token's own ID is already in `resource_path`. A unit test in `tests/tokens.rs` explicitly asserts `!metadata_json_str.contains("cryp_")` to prevent future regressions.

---

## 5. Storage signature changes

Every mutation method gains `actor_id: Option<&str>` as the FINAL parameter. The three already wired in 1.D2 (`put_secret`, `restore_version`, `attach_tag`) keep theirs and additionally call `record_event` inside their existing `with_tx`.

### Transactional migration

Methods using `with_conn` (no transaction) migrate to `with_tx`. Two SQL statements now run (mutation + audit) — they must commit-or-rollback together.

| Method | Before | After |
|---|---|---|
| `create_project` | `with_tx` | `with_tx` |
| `update_project_name` | `with_conn` | `with_tx` |
| `delete_project` | `with_conn` | `with_tx` |
| `create_environment` | `with_tx` | `with_tx` |
| `update_environment` | `with_conn` | `with_tx` |
| `delete_environment` | `with_conn` | `with_tx` |
| `create_folder` | `with_conn` | `with_tx` |
| `update_folder` | `with_conn`/mixed | `with_tx` |
| `delete_folder` | `with_conn` | `with_tx` |
| `put_secret` | `with_tx` | `with_tx` |
| `delete_secret` | `with_conn` | `with_tx` |
| `restore_version` | `with_tx` | `with_tx` |
| `create_tag` | `with_conn` | `with_tx` |
| `update_tag` | `with_conn` | `with_tx` |
| `delete_tag` | `with_conn` | `with_tx` |
| `attach_tag` | `with_tx` | `with_tx` |
| `detach_tag` | `with_tx` | `with_tx` |
| `create_folder_import` | mixed | `with_tx` |
| `update_folder_import` | mixed | `with_tx` |
| `delete_folder_import` | `with_conn` | `with_tx` |
| `create_identity_kind` | `with_conn` | `with_tx` |
| `delete_identity_kind` | `with_conn` | `with_tx` |
| `create_identity` | `with_conn` | `with_tx` |
| `update_identity` | `with_conn` | `with_tx` |
| `delete_identity` | `with_conn` | `with_tx` |
| `mint_token` | `with_conn` | `with_tx` |
| `revoke_token` | `with_conn` | `with_tx` |

### Emission position inside each method

`record_event` is the LAST call inside the `with_tx` closure, after the mutation SQL but before returning. If `record_event` errors, the entire transaction rolls back — neither the mutation nor the audit row commits.

Skeleton pattern:

```rust
self.with_tx(|c| {
    // ... existing mutation SQL ...
    let inserted_rows = c.execute("INSERT/UPDATE/DELETE ...", params![...])?;

    self.record_event(
        c,
        actor_id,
        "<resource>:<verb>",
        project_id_opt.as_deref(),
        env_id_opt.as_deref(),
        &resource_path,
        serde_json::json!({ /* method-specific fields */ }),
    )?;

    Ok(returned_value)
})
```

### `*:update` events — "changed fields" detection

Updates accept `Option<&T>` per mutable field. The audit metadata records which fields the caller asked to change (intent), not whether the new value differs from the old (effect):

```rust
let mut changed: Vec<&str> = Vec::new();
if new_name.is_some()     { changed.push("name"); }
if new_kind.is_some()     { changed.push("kind"); }
// ... etc per method
let metadata = serde_json::json!({ "changed": changed });
```

This avoids an extra SELECT per update. Forensics can JOIN against `secret_version` (for value diffs) or the resource's own row for current state.

### Idempotent operations

`attach_tag` (uses `INSERT OR IGNORE`) and `detach_tag` (no-op when row absent) emit audit events UNCONDITIONALLY. Every CALL is auditable; whether the underlying row state changed is a separate fact.

### Validation failures

Methods that bail on validation (e.g. bad slug, unknown identity kind) BEFORE entering `with_tx` emit no audit row. Failed-input attempts aren't audited at the storage layer this phase. Future phase could add 4xx audit events at the daemon level if needed (filed as follow-up).

---

## 6. Daemon handler changes

Every mutation handler in the 9 route files gains the same extractor pattern that 1.D2 established for the three secrets-handler methods:

```rust
async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(...): Path<...>,
    Json(req): Json<...Request>,
) -> Result<Json<...Dto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    // ... existing body, with `actor_id` appended to the storage call
}
```

Handlers touched (~24 across the 9 route files):

| File | Mutation handlers |
|---|---|
| `projects.rs` | `create`, `update`, `destroy` |
| `environments.rs` | `create`, `update`, `destroy` |
| `folders.rs` | `create`, `update`, `destroy` |
| `secrets.rs` | `put_one` (1.D2 ✓), `destroy`, `restore_version` (1.D2 ✓), `attach_tag` (1.D2 ✓), `detach_tag` |
| `tags.rs` | `create`, `update`, `destroy` (resource-level tag CRUD; secret-attach handlers live in `secrets.rs`) |
| `imports.rs` | `create`, `update`, `destroy` |
| `identity_kinds.rs` | `create`, `destroy` |
| `identities.rs` | `create`, `update`, `destroy` |
| `tokens.rs` | `mint`, `revoke` |

Read-only handlers (`get_one`, `list`, `list_versions`, `get_version`, etc.) are NOT changed. Read events are not audited.

Imports added per route file (those that don't already have them from 1.D2):

```rust
use axum::Extension;
use cryptal_core::Identity;
```

`secrets.rs` already has both from 1.D2. Other 8 files gain them.

`detach_tag` storage method also gains `actor_id` (its handler picks up the extractor in this phase). Update `attach_tag`'s 1.D2 stay-the-same comment to keep the pattern uniform.

---

## 7. Testing

### Storage-layer unit tests

`tests/audit.rs` (extend, already has the auth-event tests from 1.D5):
- Add shared helper `fn latest_audit_row(db_path) -> (action, actor_id, project_id, env_id, resource_path, metadata_json)`.

Per resource family (additions):

`tests/projects.rs` — 3 new tests (`*_records_audit_event` for create / update / delete).
`tests/environments.rs` — 3 new tests.
`tests/folders.rs` — 3 new tests.
`tests/secrets.rs` — 2 new tests (delete-emits + put/restore-emits-audit; existing 1.D2 tests verify `secret_version.actor_id` only, not audit rows).
`tests/tags.rs` — 5 new tests (create / update / delete / attach / detach).
`tests/imports.rs` — 3 new tests.
`tests/identity_kinds.rs` — 2 new tests.
`tests/identities.rs` — 3 new tests.
`tests/tokens.rs` — 2 new tests (mint + revoke) PLUS an explicit `assert!(!metadata_str.contains("cryp_"))` plaintext-leak smoke.

Per-test shape (illustrative for `project:create`):

```rust
#[test]
fn create_project_records_audit_event() {
    let (dir, s) = fresh_store();
    s.create_project("myapp", "My App", Some("ident_abc")).unwrap();
    let row = latest_audit_row(dir.path().join("cryptal.db"));
    assert_eq!(row.action, "project:create");
    assert_eq!(row.actor_id.as_deref(), Some("ident_abc"));
    assert_eq!(row.resource_path, "projects/myapp");
    let m: serde_json::Value = serde_json::from_str(&row.metadata_json).unwrap();
    assert_eq!(m["name"], "My App");
}
```

### `cryptal-client` e2e — `tests/e2e_tcp_audit_trail.rs` (new)

Single end-to-end test:

1. Spawn daemon with `--listen-tcp 127.0.0.1:<free port>` (pre-generated cert via `rcgen`).
2. Mint a root token via UDS.
3. Over TCP (authenticated): create project, create env, create folder, put secret, attach tag (auto-create tag first), restore secret to v1, revoke the token (revoking your own token is OK; subsequent calls will 401 but we're done by then).
4. Open SQLite directly.
5. Assert `audit_log` has rows for every mutation, each with `actor_id == identity.id`.
6. Assert `SELECT COUNT(*) FROM audit_log WHERE metadata_json LIKE '%cryp_%'` is 0 (no plaintext leak anywhere in the audit trail).

### Existing-test sweep

Compiler-driven. Every test that currently calls any of the 24 mutation methods needs a trailing `None` for the new `actor_id` parameter. Iterate `cargo build -p cryptal-core --tests` and `cargo build -p cryptal-daemon` until clean. Mostly mechanical.

### Coverage discipline

- Every mutation method has a unit test directly asserting its audit row.
- Plaintext-leak assertion lives in `token:*` tests + the e2e test.
- "Changed fields" metadata for updates is asserted on at least one resource per family — exhaustive across all 7 update methods isn't necessary; the pattern is the same.
- Transaction atomicity is implicit: if `record_event` were broken, the existing mutation tests would fail (because the transaction would roll back the mutation). No separate "force audit failure" test.

### What's NOT tested in 1.D3

- Audit retention / pruning (not a feature yet).
- `GET /v1/audit` query endpoint (separate issue).
- Pre/post snapshots in metadata (explicit non-goal).
- Failed-input audit events (explicit non-goal).

---

## 8. Deferred items (issues filed or to be filed)

| Item | Tracking |
|---|---|
| `GET /v1/audit` query endpoint (filter by actor / action / time range / project) | new issue (file at impl time) |
| Pre/post value snapshots in metadata | future phase if forensics demands |
| Audit retention / pruning policy | new issue (file at impl time) |
| 4xx audit events from daemon (failed input recorded too) | future phase |
| Personal secrets | #5 (1.D4) |
| AI-agent-safe secrets (handle / materialize / redaction) | #26 |
| Fine-grained per-endpoint capability enforcement | #31 |
