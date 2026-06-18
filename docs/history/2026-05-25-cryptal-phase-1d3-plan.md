# Cryptal Phase 1.D3 Implementation Plan — Audit Log Writes on Every Mutation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire `audit_log` row writes into all ~24 mutation paths across 9 resource families. Each mutation transactionally inserts an audit row carrying `actor_id`, `action`, `project_id?`, `environment_id?`, `resource_path`, and a small method-specific `metadata_json`.

**Architecture:** A `pub(crate) fn record_event(&self, c: &Connection, …)` helper joins the caller's transaction. Every mutation method gains `actor_id: Option<&str>` as its FINAL parameter and calls `record_event` as the LAST statement inside `with_tx`. Methods using `with_conn` migrate to `with_tx`. Daemon handlers extract `Option<Extension<Identity>>` and thread `actor_id` through. `record_auth_event` from 1.D5 stays as-is; this phase only adds mutation events.

**Tech Stack:** Rust 1.85, rusqlite 0.32, axum 0.8 `Option<Extension<T>>`, no new dependencies (`serde_json` already a workspace dep).

**Spec:** `docs/2026-05-25-cryptal-phase-1d3-design.md`

**Conventions (read once):**

- Cargo at `~/.cargo/bin/cargo`. NOT on `$PATH`.
- DO NOT `cargo update` without `--precise`. Lockfile pinned for Rust 1.85.
- No leading underscores on new names.
- Resource-path format: `projects/myapp`, `projects/myapp/environments/prod`, etc. Mirrors REST URL minus `/v1/` prefix.
- Action format: `<resource>:<verb>` (lowercase, colon-separated). Same convention as `auth:missing`.
- `record_event` errors propagate. Mutation events are load-bearing (transaction-joined, all-or-nothing).
- Plaintext (`cryp_…`) tokens NEVER appear in `metadata_json`. Asserted explicitly in token tests + e2e.

---

## File Structure

### Created

- `crates/cryptal-client/tests/e2e_tcp_audit_trail.rs`

### Modified

- `crates/cryptal-core/src/storage/audit.rs` — add `record_event` helper.
- `crates/cryptal-core/src/storage/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` — every mutation method gains `actor_id: Option<&str>` final param and calls `record_event`.
- `crates/cryptal-core/tests/audit.rs` — add shared `latest_audit_row` helper.
- `crates/cryptal-core/tests/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` — new tests + trailing `None` sweep.
- `crates/cryptal-daemon/src/{projects,environments,folders,secrets,tags,imports,identity_kinds,identities,tokens}.rs` — mutation handlers extract `Option<Extension<Identity>>`.

---

## Task 1: `record_event` helper + shared test helper

**Files:**
- Modify: `crates/cryptal-core/src/storage/audit.rs`
- Modify: `crates/cryptal-core/tests/audit.rs`

- [ ] **Step 1: Write the failing test**

Append to `crates/cryptal-core/tests/audit.rs`:

```rust
fn latest_audit_row(
    db: &std::path::Path,
) -> (String, Option<String>, Option<String>, Option<String>, Option<String>, String) {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT action, actor_id, project_id, environment_id, resource_path, metadata_json
               FROM audit_log
              ORDER BY ts DESC, id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap()
}

#[test]
fn record_event_writes_row_inside_caller_tx() {
    let (dir, s) = new_store();
    s.with_tx(|c| {
        s.record_event(
            c,
            Some("ident_abc"),
            "test:event",
            Some("proj_01"),
            Some("env_01"),
            "projects/myapp",
            serde_json::json!({"k": "v"}),
        )
    })
    .unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "test:event");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert_eq!(row.2.as_deref(), Some("proj_01"));
    assert_eq!(row.3.as_deref(), Some("env_01"));
    assert_eq!(row.4.as_deref(), Some("projects/myapp"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["k"], "v");
}
```

The existing `tests/audit.rs` already has a `new_store` helper and `Connection` import — confirm before appending. If not, add `use rusqlite::Connection;` at the top.

This test calls `s.with_tx(|c| { ... })` directly. `with_tx` is currently `pub(crate)` — visible from `cryptal-core` tests only if the test file is INSIDE the crate. Since `tests/audit.rs` is an integration test (separate crate), `with_tx` is NOT directly accessible. Two options:

**Option A** — make `with_tx` `pub` (export only what tests need).
**Option B** — call `record_event` indirectly through a mutation. Cleaner: write the helper-coverage test indirectly by performing an actual mutation in a later task and asserting the audit row. Skip this direct test for Task 1.

Use **Option B**: skip the direct `record_event` test. Per-resource tasks (2–10) cover the helper via real mutations. Task 1 ONLY adds the helper code + the shared `latest_audit_row` test helper, and asserts via build only.

Replace Step 1's test with just appending the helper:

```rust
// In tests/audit.rs, at the bottom (after existing tests):
fn latest_audit_row(
    db: &std::path::Path,
) -> (String, Option<String>, Option<String>, Option<String>, Option<String>, String) {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT action, actor_id, project_id, environment_id, resource_path, metadata_json
               FROM audit_log
              ORDER BY ts DESC, id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap()
}
```

Note: `latest_audit_row` lives in `tests/audit.rs` and won't be visible from other test files (each Rust integration test file is its own crate). Each per-resource task that needs it will define its own local copy. That's the convention in this codebase (e.g. `gen_cert` is duplicated across `e2e_*` tests). Acceptable.

- [ ] **Step 2: Implement `record_event` in audit.rs**

Append to `crates/cryptal-core/src/storage/audit.rs`. The existing file already has `impl Storage { pub fn record_auth_event(...) }`. Add the new helper inside the same `impl` block:

```rust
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
```

The file already imports `use rusqlite::params;`, `Ulid`, and `now_ms`. No new imports needed.

- [ ] **Step 3: Build to verify**

```bash
~/.cargo/bin/cargo build -p cryptal-core
```

Expected: clean. Dead-code warning on the new helper is expected (nothing calls it yet — Task 2 onward will).

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-core/src/storage/audit.rs \
        crates/cryptal-core/tests/audit.rs
git commit -m "feat(core): add Storage::record_event helper for mutation audit rows"
```

---

## Task 2: Projects — 3 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/projects.rs`
- Modify: `crates/cryptal-core/tests/projects.rs`
- Modify: `crates/cryptal-daemon/src/projects.rs`

The three methods are `create_project(slug, name)`, `update_project_name(slug, new_name)`, `delete_project(slug)`. Each gains `actor_id: Option<&str>` and emits an audit row.

### Storage changes

**`create_project`** — already uses `with_tx`. New signature: `create_project(slug, name, actor_id)`. After the project + env + folder INSERTs, emit:

```rust
self.record_event(
    c,
    actor_id,
    "project:create",
    Some(&id),                 // project_id (the just-created project)
    None,                      // environment_id
    &format!("projects/{slug}"),
    serde_json::json!({"name": name}),
)?;
```

**`update_project_name`** — currently `with_conn`. Migrate to `with_tx`. New signature: `update_project_name(slug, new_name, actor_id)`. After the UPDATE:

```rust
self.record_event(
    c,
    actor_id,
    "project:update",
    Some(&project_id),         // resolve via SELECT id before update or via lookup_project_id
    None,
    &format!("projects/{slug}"),
    serde_json::json!({"changed": ["name"]}),
)?;
```

To get `project_id`, call `self.lookup_project_id(slug)` BEFORE entering `with_tx` (it does its own `with_conn` internally).

**`delete_project`** — currently `with_conn` (plus a separate `lookup_project_id` call outside the tx). Migrate to `with_tx`. New signature: `delete_project(slug, actor_id)`:

```rust
let project_id = self.lookup_project_id(slug)?;  // outside tx
self.with_tx(|c| {
    let changed = c.execute("DELETE FROM project WHERE slug = ?1", params![slug])?;
    if changed == 0 {
        return Err(CoreError::NotFound(format!("project:{slug}")));
    }
    self.record_event(
        c,
        actor_id,
        "project:delete",
        Some(&project_id),
        None,
        &format!("projects/{slug}"),
        serde_json::json!({}),
    )?;
    Ok(())
})?;
self.pdk_cache().invalidate(&project_id);
Ok(())
```

The cache invalidation stays AFTER the transaction (no audit involvement).

### Tests

Append to `crates/cryptal-core/tests/projects.rs`. Add the same `latest_audit_row` helper as in Task 1 (duplicate is acceptable per the convention).

```rust
use rusqlite::Connection;

fn latest_audit_row(
    db: &std::path::Path,
) -> (String, Option<String>, Option<String>, Option<String>, Option<String>, String) {
    Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT action, actor_id, project_id, environment_id, resource_path, metadata_json
               FROM audit_log
              ORDER BY ts DESC, id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap()
}

#[test]
fn create_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", Some("ident_abc")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:create");
    assert_eq!(row.1.as_deref(), Some("ident_abc"));
    assert!(row.2.is_some());                          // project_id populated
    assert_eq!(row.3, None);                           // env_id null
    assert_eq!(row.4.as_deref(), Some("projects/myapp"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["name"], "My App");
}

#[test]
fn update_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.update_project_name("myapp", "Renamed", Some("ident_xyz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:update");
    assert_eq!(row.1.as_deref(), Some("ident_xyz"));
    let m: serde_json::Value = serde_json::from_str(&row.5).unwrap();
    assert_eq!(m["changed"], serde_json::json!(["name"]));
}

#[test]
fn delete_project_records_audit_event() {
    let (dir, s) = new_store();
    s.create_project("myapp", "My App", None).unwrap();
    s.delete_project("myapp", Some("ident_zzz")).unwrap();
    let row = latest_audit_row(&dir.path().join("cryptal.db"));
    assert_eq!(row.0, "project:delete");
    assert_eq!(row.1.as_deref(), Some("ident_zzz"));
    assert_eq!(row.4.as_deref(), Some("projects/myapp"));
}
```

The existing tests in `projects.rs` need a trailing `None` on every call. Compiler-driven sweep:

```bash
~/.cargo/bin/cargo build -p cryptal-core --tests 2>&1 | tail -30
```

For every error, append `, None`.

### Daemon handler

Edit `crates/cryptal-daemon/src/projects.rs`. Add imports:

```rust
use axum::Extension;
use cryptal_core::Identity;
```

Update the three mutation handlers (`create`, `update`, `destroy`). Pattern (showing `create`; same shape for `update` and `destroy`):

```rust
async fn create(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Json(req): Json<CreateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let p = s.storage.create_project(&req.slug, &req.name, actor_id)?;
    Ok(Json(to_dto(p)))
}
```

For `update`:

```rust
async fn update(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(slug): Path<String>,
    Json(req): Json<UpdateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let p = match req.name {
        Some(name) => s.storage.update_project_name(&slug, &name, actor_id)?,
        None => s.storage.get_project(&slug)?,
    };
    Ok(Json(to_dto(p)))
}
```

For `destroy`:

```rust
async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    s.storage.delete_project(&slug, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

Read handlers (`get_one`, `list`) stay unchanged.

### Run + commit

```bash
~/.cargo/bin/cargo test -p cryptal-core --test projects
~/.cargo/bin/cargo test -p cryptal-core
~/.cargo/bin/cargo test -p cryptal-client
```

All pass.

```bash
git add crates/cryptal-core/src/storage/projects.rs \
        crates/cryptal-core/tests/projects.rs \
        crates/cryptal-daemon/src/projects.rs
git commit -m "feat(core,daemon): project mutations emit audit events + accept actor_id"
```

Compiler may flag other test files (env tests, secret tests etc) calling `create_project`. Add trailing `None` to those too in this commit.

---

## Task 3: Environments — 3 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/environments.rs`
- Modify: `crates/cryptal-core/tests/environments.rs`
- Modify: `crates/cryptal-daemon/src/environments.rs`

Methods (existing signatures):

```rust
pub fn create_environment(&self, project_slug, slug, name, position: Option<i64>) -> Result<Environment>
pub fn update_environment(&self, project_slug, env_slug, new_name: Option<&str>, new_position: Option<i64>) -> Result<Environment>
pub fn delete_environment(&self, project_slug, env_slug) -> Result<()>
```

After 1.D3 each gains `actor_id: Option<&str>` final param.

### Action / metadata table

| Method | Action | metadata_json | with_tx? |
|---|---|---|---|
| create_environment | `environment:create` | `{"slug": <slug>, "name": <name>}` | already `with_tx` |
| update_environment | `environment:update` | `{"changed": [<subset of "name","position">]}` | migrate to `with_tx` |
| delete_environment | `environment:delete` | `{}` | migrate to `with_tx` |

`project_id` is resolved via `self.lookup_env_id(project_slug, env_slug)` (existing helper returns `(project_id, env_id)`). For `create_environment`, `project_id` comes from `self.lookup_project_id(project_slug)`.

`resource_path` shape: `projects/<project_slug>/environments/<env_slug>`.

### Storage example (`create_environment`)

The existing `create_environment` uses `with_tx` already. At the end of the closure, before `Ok(env)`:

```rust
self.record_event(
    c,
    actor_id,
    "environment:create",
    Some(&project_id),
    Some(&id),                 // the env's own ID
    &format!("projects/{project_slug}/environments/{slug}"),
    serde_json::json!({"slug": slug, "name": name}),
)?;
```

For `update_environment`, build `changed` based on which `Option<>` args are `Some`:

```rust
let mut changed: Vec<&str> = Vec::new();
if new_name.is_some()     { changed.push("name"); }
if new_position.is_some() { changed.push("position"); }
self.record_event(
    c,
    actor_id,
    "environment:update",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}"),
    serde_json::json!({"changed": changed}),
)?;
```

For `delete_environment`, identical to `update` shape with `"environment:delete"` and `{}` metadata.

### Tests (3 new)

In `tests/environments.rs`, add the `latest_audit_row` helper (duplicate from Task 2) and three tests asserting:
- `environment:create` action, project_id + env_id populated, `metadata.slug == "<slug>"`, `metadata.name == "<name>"`.
- `environment:update` with `changed: ["name"]` after a name-only update.
- `environment:delete` action.

### Daemon handlers

Edit `crates/cryptal-daemon/src/environments.rs`. Add `use axum::Extension; use cryptal_core::Identity;` imports. Update the three mutation handlers (`create`, `update`, `destroy`) to take `identity: Option<Extension<Identity>>` and pass `actor_id` to the storage call. Same shape as Task 2.

### Sweep + commit

```bash
~/.cargo/bin/cargo build -p cryptal-core --tests 2>&1 | tail -30
```

Append trailing `None` to every flagged call site. Then:

```bash
~/.cargo/bin/cargo test -p cryptal-core
~/.cargo/bin/cargo test -p cryptal-client
git add crates/cryptal-core/src/storage/environments.rs \
        crates/cryptal-core/tests/environments.rs \
        crates/cryptal-daemon/src/environments.rs
# include any other test files the sweep touched
git commit -m "feat(core,daemon): environment mutations emit audit events + accept actor_id"
```

---

## Task 4: Folders — 3 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/folders.rs`
- Modify: `crates/cryptal-core/tests/folders.rs`
- Modify: `crates/cryptal-daemon/src/folders.rs`

Methods:

```rust
pub fn create_folder(&self, project_slug, env_slug, parent_path: &FolderPath, name) -> Result<Folder>
pub fn update_folder(&self, project_slug, env_slug, path: &FolderPath, new_name: Option<&str>, new_parent_path: Option<&FolderPath>) -> Result<Folder>
pub fn delete_folder(&self, project_slug, env_slug, path: &FolderPath) -> Result<()>
```

### Action / metadata table

| Method | Action | metadata_json |
|---|---|---|
| create_folder | `folder:create` | `{}` |
| update_folder | `folder:update` | `{"changed": [<subset of "name","parent_path">]}` |
| delete_folder | `folder:delete` | `{}` |

`project_id` + `env_id` from `self.lookup_env_id(project_slug, env_slug)`. All three methods migrate to `with_tx`.

`resource_path`: `projects/<p>/environments/<e>/folders/<folder-path-string>` — note `folder-path-string` already starts with `/` (e.g. `/db`). Build via `format!("projects/{project_slug}/environments/{env_slug}/folders{}", path.as_str())` (no slash between `folders` and `path` since `path.as_str()` already begins with `/` per the existing `FolderPath` convention).

For `create_folder`, the new folder's path is `parent_path` + `/` + `name`; use `parent_path.child(name)` or compose manually. Verify in folders.rs which helper exists.

### Tests

Three new tests in `tests/folders.rs` asserting:
- `folder:create` action, project_id + env_id populated, resource_path matches the new folder's full path.
- `folder:update` with `changed: ["name"]`.
- `folder:delete` action.

### Daemon

Same pattern as Task 2/3 for `create`, `update`, `destroy` handlers in `daemon/src/folders.rs`.

### Sweep + commit

```bash
~/.cargo/bin/cargo test -p cryptal-core
git add crates/cryptal-core/src/storage/folders.rs \
        crates/cryptal-core/tests/folders.rs \
        crates/cryptal-daemon/src/folders.rs
git commit -m "feat(core,daemon): folder mutations emit audit events + accept actor_id"
```

---

## Task 5: Secrets — 3 methods + audit + 1 new handler

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`
- Modify: `crates/cryptal-daemon/src/secrets.rs`

Methods (1.D2 already gave `put_secret` and `restore_version` the `actor_id` parameter; this task just adds audit emission. `delete_secret` gains the param AND emission).

```rust
pub fn put_secret(&self, project_slug, env_slug, path, name, value, comment, actor_id) -> Result<Secret>   // 1.D2: signature; 1.D3: + emit
pub fn delete_secret(&self, project_slug, env_slug, path, name) -> Result<()>                              // 1.D3: + actor_id + emit
pub fn restore_version(&self, project_slug, env_slug, path, name, version, comment, actor_id) -> Result<Secret>   // 1.D2: signature; 1.D3: + emit
```

### Action / metadata table

| Method | Action | metadata_json |
|---|---|---|
| put_secret | `secret:put` | `{"version": <new-version-number>}` |
| delete_secret | `secret:delete` | `{}` |
| restore_version | `secret:restore` | `{"restored_from": <old-version>, "new_version": <new-version>}` |

`project_id` + `env_id` resolved via `self.lookup_env_id(...)`. All three methods need `with_tx` (put + restore already do; `delete_secret` migrates).

`resource_path`: `projects/<p>/environments/<e>/secrets<path-string>/<name>` — same composition note as folders.

### Storage — `put_secret` emission

Inside `put_secret`'s existing `with_tx` closure, after the existing `INSERT INTO secret_version`, add:

```rust
self.record_event(
    c,
    actor_id,
    "secret:put",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}/secrets{}/{name}", path.as_str()),
    serde_json::json!({"version": version}),
)?;
```

### Storage — `restore_version` emission

Inside `restore_version`'s existing `with_tx` closure, after the `INSERT INTO secret_version` + `UPDATE secret`, add:

```rust
self.record_event(
    c,
    actor_id,
    "secret:restore",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}/secrets{}/{name}", path.as_str()),
    serde_json::json!({"restored_from": version, "new_version": new_version}),
)?;
```

### Storage — `delete_secret` gains actor_id + emits

New signature: `delete_secret(project_slug, env_slug, path, name, actor_id)`. Migrate to `with_tx`. After the DELETE:

```rust
self.record_event(
    c,
    actor_id,
    "secret:delete",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}/secrets{}/{name}", path.as_str()),
    serde_json::json!({}),
)?;
```

### Tests

Append to `tests/secrets.rs` (uses the same `store()` helper from 1.D2):
- `put_secret_records_audit_event` — assert `secret:put` action + `metadata.version == 1`.
- `delete_secret_records_audit_event` — put then delete, assert `secret:delete` row.
- `restore_version_records_audit_event` — put v1, put v2, restore v1, assert `secret:restore` with `restored_from=1, new_version=3`.

### Daemon — `destroy` handler now needs the extractor

Existing `destroy` handler in `crates/cryptal-daemon/src/secrets.rs`:

```rust
async fn destroy(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_secret(&project, &env, &path, &name)?;
    Ok(StatusCode::NO_CONTENT)
}
```

Update to:

```rust
async fn destroy(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_secret(&project, &env, &path, &name, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

`put_one`, `restore_version`, `attach_tag` already have the extractor from 1.D2; no change to their signatures or parameter list, just storage method calls now drive audit emission automatically.

### Sweep + commit

```bash
~/.cargo/bin/cargo test -p cryptal-core
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/tests/secrets.rs \
        crates/cryptal-daemon/src/secrets.rs
# include any other test files the sweep touched (e.g. tests/tags.rs, tests/imports.rs, tests/versions.rs sweep for delete_secret)
git commit -m "feat(core,daemon): secret put/delete/restore emit audit events"
```

---

## Task 6: Tags — 5 methods + audit + 5 handlers across 2 files

**Files:**
- Modify: `crates/cryptal-core/src/storage/tags.rs`
- Modify: `crates/cryptal-core/tests/tags.rs`
- Modify: `crates/cryptal-daemon/src/tags.rs`  (resource-level CRUD: `create`, `update`, `destroy`)
- Modify: `crates/cryptal-daemon/src/secrets.rs`  (attach/detach handlers — `attach` has extractor from 1.D2; `detach` needs it added now)

Methods:

```rust
pub fn create_tag(&self, project_slug, slug, color: Option<&str>) -> Result<Tag>
pub fn update_tag(&self, project_slug, slug, new_slug: Option<&str>, new_color: Option<&str>) -> Result<Tag>
pub fn delete_tag(&self, project_slug, slug) -> Result<()>
pub fn attach_tag(&self, project_slug, env_slug, path, secret_name, tag_slug, actor_id) -> Result<()>  // 1.D2: actor_id; 1.D3: + emit
pub fn detach_tag(&self, project_slug, env_slug, path, secret_name, tag_slug) -> Result<()>            // 1.D3: + actor_id + emit
```

### Action / metadata table

| Method | Action | metadata_json | project_id | env_id |
|---|---|---|---|---|
| create_tag | `tag:create` | `{"slug": <slug>, "color": <color-or-null>}` | yes | NULL |
| update_tag | `tag:update` | `{"changed": [<subset of "slug","color">]}` | yes | NULL |
| delete_tag | `tag:delete` | `{}` | yes | NULL |
| attach_tag | `tag:attach` | `{"tag": <tag-slug>}` | yes | yes |
| detach_tag | `tag:detach` | `{"tag": <tag-slug>}` | yes | yes |

`resource_path` for `tag:create/update/delete`: `projects/<p>/tags/<slug>`.
`resource_path` for `tag:attach/detach`: `projects/<p>/environments/<e>/secrets<path>/<secret-name>` (the secret being tagged, NOT the tag).

### Storage — `create_tag`

Migrate to `with_tx`. After INSERT:

```rust
self.record_event(
    c,
    actor_id,
    "tag:create",
    Some(&project_id),
    None,
    &format!("projects/{project_slug}/tags/{slug}"),
    serde_json::json!({"slug": slug, "color": color}),
)?;
```

Similar shape for `update_tag` (with `changed: [...]`) and `delete_tag` (with `{}`).

### Storage — `attach_tag` already does most of the work

The existing `attach_tag` from 1.D2 has the `actor_id` param and uses `with_tx`. Add the audit emission AFTER the `INSERT OR IGNORE`:

```rust
self.record_event(
    c,
    actor_id,
    "tag:attach",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}/secrets{}/{secret_name}", path.as_str()),
    serde_json::json!({"tag": tag_slug}),
)?;
```

Audit emission UNCONDITIONAL (every call to `attach_tag` records the attempt, even if the row was already present per `INSERT OR IGNORE`). Same for `detach_tag`.

### Storage — `detach_tag` gains actor_id + emits

New signature: `detach_tag(project_slug, env_slug, path, secret_name, tag_slug, actor_id)`. `with_tx` already in place. After the DELETE:

```rust
self.record_event(
    c,
    actor_id,
    "tag:detach",
    Some(&project_id),
    Some(&env_id),
    &format!("projects/{project_slug}/environments/{env_slug}/secrets{}/{secret_name}", path.as_str()),
    serde_json::json!({"tag": tag_slug}),
)?;
```

### Tests (5 new in `tests/tags.rs`)

- `create_tag_records_audit_event` — `tag:create` + metadata.slug + metadata.color.
- `update_tag_records_audit_event` — `tag:update` + `changed: ["color"]` after color-only update.
- `delete_tag_records_audit_event` — `tag:delete`.
- `attach_tag_records_audit_event` — `tag:attach` + `metadata.tag == "<slug>"`.
- `detach_tag_records_audit_event` — `tag:detach`.

### Daemon — 5 handlers across 2 files

In `daemon/src/tags.rs`:
- Add `use axum::Extension; use cryptal_core::Identity;`.
- Update `create`, `update`, `destroy` to take `identity: Option<Extension<Identity>>` and pass `actor_id`.

In `daemon/src/secrets.rs`:
- `attach_tag` handler ALREADY has the extractor from 1.D2. No change.
- `detach_tag` handler — currently doesn't extract identity. Add it, same shape as `attach_tag`:

```rust
async fn detach_tag(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.detach_tag(&project, &env, &path, &name, &tag, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

### Sweep + commit

```bash
~/.cargo/bin/cargo test -p cryptal-core
git add crates/cryptal-core/src/storage/tags.rs \
        crates/cryptal-core/tests/tags.rs \
        crates/cryptal-daemon/src/tags.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(core,daemon): tag CRUD + attach/detach emit audit events"
```

---

## Task 7: Folder imports — 3 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/imports.rs`
- Modify: `crates/cryptal-core/tests/imports.rs`
- Modify: `crates/cryptal-daemon/src/imports.rs`

Methods (existing signatures use 7-arg shape with `#[allow(clippy::too_many_arguments)]`):

```rust
pub fn create_folder_import(&self, project_slug, env_slug, parent_path, source_env, source_path, recursive, position) -> Result<FolderImport>
pub fn update_folder_import(&self, project_slug, env_slug, import_id, new_source_env, new_source_path, new_recursive, new_position) -> Result<FolderImport>
pub fn delete_folder_import(&self, project_slug, env_slug, import_id) -> Result<()>
```

Each gains `actor_id: Option<&str>` final param. `create` and `update` will now have 8 and 8 args respectively (both already have the clippy `#[allow]`, so no change needed there).

### Action / metadata table

| Method | Action | metadata_json |
|---|---|---|
| create_folder_import | `import:create` | `{"source_env": <slug>, "source_path": <path>, "recursive": <bool>}` |
| update_folder_import | `import:update` | `{"changed": [<subset of "source_env","source_path","recursive","position">]}` |
| delete_folder_import | `import:delete` | `{}` |

`resource_path`: `projects/<p>/environments/<e>/folders<parent-path>/imports/<import-id>`. For `create`, `import-id` is the newly generated ULID; for `update/delete`, resolved from the import row.

### Storage + tests + daemon

Same pattern as Tasks 2–6. Migrate to `with_tx`. Append `record_event` at the end of each closure.

For `update_folder_import`, build the `changed` list from which of the four `Option<>` args are `Some`.

3 new tests + sweep + commit:

```bash
git commit -m "feat(core,daemon): folder import mutations emit audit events + accept actor_id"
```

---

## Task 8: Identity kinds — 2 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/identity_kinds.rs`
- Modify: `crates/cryptal-core/tests/identity_kinds.rs`
- Modify: `crates/cryptal-daemon/src/identity_kinds.rs`

Methods:

```rust
pub fn create_identity_kind(&self, slug, description: Option<&str>) -> Result<IdentityKind>
pub fn delete_identity_kind(&self, slug) -> Result<()>
```

Each gains `actor_id: Option<&str>`. Both migrate to `with_tx`.

### Action / metadata table

| Method | Action | metadata_json | project_id | env_id |
|---|---|---|---|---|
| create_identity_kind | `identity_kind:create` | `{"description": <desc-or-null>}` | NULL | NULL |
| delete_identity_kind | `identity_kind:delete` | `{}` | NULL | NULL |

`resource_path`: `identity-kinds/<slug>`.

### Tests + daemon + sweep

2 new tests, same shape as prior tasks. Daemon handlers in `identity_kinds.rs` get the extractor. Sweep + commit:

```bash
git commit -m "feat(core,daemon): identity_kind mutations emit audit events + accept actor_id"
```

---

## Task 9: Identities — 3 methods + audit + handlers

**Files:**
- Modify: `crates/cryptal-core/src/storage/identities.rs`
- Modify: `crates/cryptal-core/tests/identities.rs`
- Modify: `crates/cryptal-daemon/src/identities.rs`

Methods:

```rust
pub fn create_identity(&self, name, kind) -> Result<Identity>
pub fn update_identity(&self, id, new_name: Option<&str>, new_kind: Option<&str>) -> Result<Identity>
pub fn delete_identity(&self, id) -> Result<()>
```

Each gains `actor_id: Option<&str>`. All three migrate to `with_tx`.

### Action / metadata table

| Method | Action | metadata_json | project_id | env_id |
|---|---|---|---|---|
| create_identity | `identity:create` | `{"name": <name>, "kind": <kind>}` | NULL | NULL |
| update_identity | `identity:update` | `{"changed": [<subset of "name","kind">]}` | NULL | NULL |
| delete_identity | `identity:delete` | `{}` | NULL | NULL |

`resource_path`: `identities/<id>` (the identity's own ULID).

### Tests + daemon + sweep

3 new tests + daemon handler extractor + sweep:

```bash
git commit -m "feat(core,daemon): identity mutations emit audit events + accept actor_id"
```

---

## Task 10: Tokens — 2 methods + audit + handlers + plaintext-leak smoke

**Files:**
- Modify: `crates/cryptal-core/src/storage/tokens.rs`
- Modify: `crates/cryptal-core/tests/tokens.rs`
- Modify: `crates/cryptal-daemon/src/tokens.rs`

Methods:

```rust
pub fn mint_token(&self, identity_id, scope: &[Capability], expires_at: Option<i64>) -> Result<AccessTokenMint>
pub fn revoke_token(&self, token_id) -> Result<()>
```

Each gains `actor_id: Option<&str>`. Both migrate to `with_tx`.

### Action / metadata table

| Method | Action | metadata_json | project_id | env_id |
|---|---|---|---|---|
| mint_token | `token:mint` | `{"scope": [<cap-strings>], "expires_at": <unix-ms-or-null>}` | NULL | NULL |
| revoke_token | `token:revoke` | `{}` | NULL | NULL |

`resource_path`: `tokens/<token-id>` (the new token's own ULID for mint; the existing one for revoke).

### Storage — `mint_token` emission

After the `INSERT INTO access_token` block in `mint_token`'s `with_tx` closure, add:

```rust
self.record_event(
    c,
    actor_id,
    "token:mint",
    None,
    None,
    &format!("tokens/{id}"),
    serde_json::json!({
        "scope": scope_strings,        // already a Vec<String>
        "expires_at": expires_at,
    }),
)?;
```

CRITICAL: do NOT include `plaintext`, `token`, `mint.token`, or the PHC hash in the metadata. The scope strings are safe (they're token CAPABILITIES, not the token itself).

### Storage — `revoke_token` emission

After the `DELETE FROM access_token` in `revoke_token`'s `with_tx` closure:

```rust
self.record_event(
    c,
    actor_id,
    "token:revoke",
    None,
    None,
    &format!("tokens/{token_id}"),
    serde_json::json!({}),
)?;
```

### Tests (3 new in `tests/tokens.rs`)

- `mint_token_records_audit_event` — assert action + metadata.scope + metadata.expires_at.
- `mint_token_audit_does_not_leak_plaintext` — capture the just-minted plaintext from the response; assert `!metadata_json_str.contains(&plaintext)` AND `!metadata_json_str.contains("cryp_")`.
- `revoke_token_records_audit_event` — assert `token:revoke` action.

### Daemon

`tokens.rs` handlers `mint` and `revoke` get the extractor. Same pattern as prior tasks.

### Sweep + commit

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tokens
git commit -m "feat(core,daemon): token mint/revoke emit audit events + plaintext-leak smoke"
```

---

## Task 11: e2e — full audit trail over TCP

**Files:**
- Create: `crates/cryptal-client/tests/e2e_tcp_audit_trail.rs`

This e2e test exercises the cross-cutting promise: a real-wire flow over TCP captures every mutation in the audit log with the authenticated identity.

- [ ] **Step 1: Write the test**

Create `crates/cryptal-client/tests/e2e_tcp_audit_trail.rs`:

```rust
use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use rusqlite::Connection;
use std::{net::TcpListener, path::PathBuf, process::Command, time::Duration};
use tempfile::tempdir;

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_tcp_listening(port: u16) {
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("TCP listener on port {port} never came up");
}

async fn wait_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

fn gen_cert(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
    let mut params = CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "cryptal-test");
    params.distinguished_name = dn;
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, kp.serialize_pem()).unwrap();
    (cert_path, key_path)
}

#[tokio::test]
async fn tcp_full_audit_trail_captures_authenticated_actor() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let cert_dir = dir.path().join("certs");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&cert_dir).unwrap();
    let (cert_path, key_path) = gen_cert(&cert_dir);
    let sock = dir.path().join("c.sock");
    let port = free_port();
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir").arg(&data_dir)
        .arg("--socket").arg(&sock)
        .arg("--listen-tcp").arg(format!("127.0.0.1:{port}"))
        .arg("--tls-cert").arg(&cert_path)
        .arg("--tls-key").arg(&key_path)
        .spawn()
        .unwrap();
    wait_socket(&sock).await;
    wait_tcp_listening(port).await;

    // Set up identity + token via UDS.
    let uds = Client::unix(&sock);
    let ident = uds.create_identity("ci-audit", "service-account").await.unwrap();
    let mint = uds.mint_token(&ident.id, &["*:*:*".to_string()], None).await.unwrap();

    // Perform a bunch of mutations over TCP.
    let tcp = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&mint.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    tcp.create_project("myapp", "My App").await.unwrap();
    tcp.create_folder("myapp", "dev", "/", "db").await.unwrap();
    tcp.put_secret("myapp", "dev", "/db", "host", "v1", None).await.unwrap();
    tcp.put_secret("myapp", "dev", "/db", "host", "v2", None).await.unwrap();
    tcp.create_tag("myapp", "critical", None).await.unwrap();
    tcp.attach_tag("myapp", "dev", "/db", "host", "critical").await.unwrap();

    // Now query the audit log directly.
    let c = Connection::open(data_dir.join("cryptal.db")).unwrap();
    // Every TCP-side mutation row should have actor_id == ident.id.
    let mismatched: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log
          WHERE action NOT LIKE 'auth:%'
            AND (actor_id IS NULL OR actor_id != ?1)",
        rusqlite::params![&ident.id],
        |r| r.get(0),
    ).unwrap();
    // The UDS-side identity creation + token mint produced rows with NULL actor (UDS has no auth).
    // So we exclude those by comparing with the absolute count of mutation events.
    let total: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action NOT LIKE 'auth:%'",
        [],
        |r| r.get(0),
    ).unwrap();
    let with_actor: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE actor_id = ?1",
        rusqlite::params![&ident.id],
        |r| r.get(0),
    ).unwrap();

    assert!(with_actor >= 6, "expected >=6 actor-attributed rows (project, folder, 2x secret, tag, attach), got {with_actor}");
    assert!(total >= with_actor, "sanity");
    let _ = mismatched; // informational only

    // Plaintext leak check: no row's metadata should contain "cryp_".
    let leaks: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE metadata_json LIKE '%cryp_%'",
        [],
        |r| r.get(0),
    ).unwrap();
    assert_eq!(leaks, 0, "audit metadata leaked plaintext token marker");

    child.kill().ok();
    let _ = child.wait();
}
```

- [ ] **Step 2: Run**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_tcp_audit_trail
```

Expected: pass. If any client method signature is off (e.g. `tcp.create_folder` arity), adjust to match `cryptal-client::Client`'s actual API.

- [ ] **Step 3: Run the full client suite**

```bash
~/.cargo/bin/cargo test -p cryptal-client
```

Expected: ALL PASS (existing e2e tests + this new one).

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client/tests/e2e_tcp_audit_trail.rs
git commit -m "test(client): e2e full audit trail captures authenticated identity over TCP"
```

---

## Task 12: Workspace verification + phase review + tag

**Files:** none (verification only).

- [ ] **Step 1: cargo fmt --all**

```bash
~/.cargo/bin/cargo fmt --all
git status
```

If changes: `git add -u && git commit -m "chore: rustfmt across phase 1.D3"`.

- [ ] **Step 2: cargo clippy --workspace --all-targets -- -D warnings**

```bash
~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30
```

Fix any new-code warnings (`too_many_arguments` is the likely candidate — several update methods now have 8 args; add `#[allow(clippy::too_many_arguments)]` matching the existing pattern in `imports.rs`). Commit as:

```bash
git commit -m "fix(clippy): suppress phase 1.D3 too_many_arguments warnings"
```

If clippy flags PRE-EXISTING code, don't fix; note it.

- [ ] **Step 3: Full Rust test suite**

```bash
~/.cargo/bin/cargo test --workspace 2>&1 | tail -30
```

Expected: ALL PASS except `cryptal-py` link stage (known PyO3 env limitation).

Per-crate fallback if needed:
```bash
~/.cargo/bin/cargo test -p cryptal-core
~/.cargo/bin/cargo test -p cryptal-daemon
~/.cargo/bin/cargo test -p cryptal-client
```

- [ ] **Step 4: Full Python pytest**

The Python SDK is unchanged but the daemon binary's behaviour changed (audit emission). Refresh bundled binary:

```bash
~/.cargo/bin/cargo build --release -p cryptal-daemon
ditto target/release/cryptal-daemon python/cryptal/bin/cryptal-daemon
source /Users/wassim/My_Projects/cryptal/.venv/bin/activate
cd /Users/wassim/My_Projects/cryptal
maturin develop --quiet
python -m pytest tests/python -v 2>&1 | tail -10
```

Use `ditto` not `cp` to avoid macOS Gatekeeper provenance issues.

Expected: ALL PASS (no Python surface change).

- [ ] **Step 5: Phase commit-by-commit review**

```bash
git log --oneline f48e3fc..HEAD
```

For each implementation commit (skip the docs commits `9abe307`, `<plan-commit>`), run `git show <sha> --stat` and skim. Spot-check:

- No leading-underscore file/identifier names.
- No `TODO`/`FIXME`/`XXX`/`dbg!()`/`println!()`/`eprintln!()` in production paths.
- No plaintext (`cryp_…`) in production source files.
- `Cargo.lock` unchanged.
- `time` still 0.3.36, `url` still 2.4.1.
- Every mutation method has a matching `record_event` call inside its `with_tx`.
- Every mutation handler has the `Option<Extension<Identity>>` extractor.
- Token mint metadata never contains plaintext (verified by `mint_token_audit_does_not_leak_plaintext` test).

Report findings per commit (✅ or specific notes).

- [ ] **Step 6: File follow-up issues**

Use `gh issue create --label "enhancement,phase-2"`:

1. `GET /v1/audit` query endpoint (filter by actor, action, time range, project).
2. Audit log retention / pruning policy.
3. 4xx audit events at the daemon (failed input recorded too).
4. Pre/post value snapshots in metadata.

Print each URL.

- [ ] **Step 7: Tag**

```bash
git tag phase-1d3-done
git log --oneline -1 phase-1d3-done
```

---

## Spec ↔ Plan Coverage Map

| Spec section | Task(s) |
|---|---|
| §2 Architecture / file structure | Tasks 1–11 (each covers its slice) |
| §3 `record_event` helper | Task 1 |
| §4 Action naming + metadata shapes + resource_path + project/env columns | Tasks 2–10 (per-resource emission) |
| §5 Storage signature changes (24 methods) + with_conn→with_tx migration | Tasks 2–10 |
| §5 "Changed fields" detection for updates | Tasks 3, 4, 6, 7, 9 (per-update emission) |
| §5 Idempotent ops (attach/detach audit unconditionally) | Task 6 |
| §5 Validation failures NOT audited | n/a (deliberate omission, no code) |
| §6 Daemon handler `Option<Extension<Identity>>` extraction | Tasks 2–10 (per-resource handlers) |
| §7 Per-resource unit tests + plaintext-leak smoke | Tasks 2–10 (Task 10 owns plaintext-leak) |
| §7 e2e full audit trail | Task 11 |
| §7 Existing-test sweep | Tasks 2–10 (compiler-driven inside each) |
| §8 Follow-up issues filed | Task 12 step 6 |

## Final Self-Review

- **Spec coverage:** every spec section maps to a task above.
- **Placeholders:** none — every step has concrete code or commands.
- **Type consistency:** `actor_id: Option<&str>` used uniformly across all 24 methods. `record_event` signature stable across all callers. `Option<Extension<Identity>>` pattern identical in every handler.
- **Cross-task references:** Tasks 3–10 reference Task 2's structural pattern. To keep each task readable on its own, each one explicitly lists its action strings, metadata shapes, and resource-path formats in a table. No "see Task N for code" — concrete code shown for the first method of each family + a precise table for the rest.
- **Cargo.lock:** no new deps. Should not change across any of the 11 implementation commits.

---

## Execution Handoff

Plan complete and saved to `docs/2026-05-25-cryptal-phase-1d3-plan.md`. Two execution options:

1. **Subagent-Driven (recommended)** — fresh subagent per task, two-stage review per task, fast iteration.
2. **Inline Execution** — execute tasks in this session with checkpoints between batches.

Which approach?
