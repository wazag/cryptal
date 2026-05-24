# Cryptal Phase 1.D2 Implementation Plan — `actor_id` Plumbing on Writes

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire the authenticated identity from the auth middleware into the three write paths whose schema already has (or now gains) an `actor_id` column — `put_secret`, `restore_version`, `attach_tag`.

**Architecture:** V005 ALTER adds `actor_id` + `attached_at` to `secret_tag`. Each of the three storage methods gains `actor_id: Option<&str>` as the final parameter and binds it into its INSERT. The matching daemon handlers extract `Option<Extension<Identity>>` from the request and pass `identity.as_ref().map(|e| e.0.id.as_str())` through. UDS continues to send `None` (no auth middleware → no `Identity` in extensions); TCP sends the authenticated identity ID.

**Tech Stack:** Rust 1.85, rusqlite 0.32 with `ALTER TABLE ADD COLUMN`, axum 0.8 `Option<Extension<T>>` extractor, no new dependencies.

**Spec:** `docs/2026-05-24-cryptal-phase-1d2-design.md`

**Conventions (read once):**

- Cargo at `~/.cargo/bin/cargo`. NOT on `$PATH` in sandboxes.
- DO NOT `cargo update` without `--precise`. Lockfile pinned for Rust 1.85.
- No leading underscores on new names.
- All three changed storage methods stay under the 7-arg clippy threshold. No `#[allow]` needed.

---

## File Structure

### Created

- `crates/cryptal-core/migrations/V005__actor_on_secret_tag.sql`
- `crates/cryptal-core/tests/migrations_v005.rs`
- `crates/cryptal-client/tests/e2e_tcp_actor.rs`
- `crates/cryptal-client/tests/e2e_uds_actor_is_null.rs`

### Modified

- `crates/cryptal-core/src/storage/secrets.rs` — `put_secret` + `restore_version` gain `actor_id: Option<&str>`; bind into `secret_version` INSERT.
- `crates/cryptal-core/src/storage/tags.rs` — `attach_tag` gains `actor_id: Option<&str>`; bind into `secret_tag` INSERT alongside new `attached_at = now_ms()`.
- `crates/cryptal-core/tests/secrets.rs` — three new assertions + trailing `None` on existing call sites.
- `crates/cryptal-core/tests/tags.rs` — two new assertions + trailing `None` on existing call sites.
- `crates/cryptal-core/tests/imports.rs` — trailing `None` on `put_secret` / `attach_tag` calls.
- `crates/cryptal-core/tests/versions.rs` — trailing `None` on `put_secret` / `restore_version` calls.
- `crates/cryptal-daemon/src/secrets.rs` — `put_one`, `restore_version`, `attach_tag` handlers extract `Option<Extension<Identity>>` and pass `actor_id` through. (All three daemon handlers live in `secrets.rs`, not split across resource files.)

---

## Task 1: V005 migration — `actor_id` + `attached_at` columns on `secret_tag`

**Files:**
- Create: `crates/cryptal-core/migrations/V005__actor_on_secret_tag.sql`
- Create: `crates/cryptal-core/tests/migrations_v005.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/migrations_v005.rs`:

```rust
use rusqlite::Connection;

#[test]
fn v005_adds_actor_id_and_attached_at_to_secret_tag() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<(String, i64)> = conn
        .prepare("PRAGMA table_info(secret_tag)")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();

    let actor = cols.iter().find(|(n, _)| n == "actor_id");
    let attached = cols.iter().find(|(n, _)| n == "attached_at");
    assert!(actor.is_some(), "actor_id column missing: {cols:?}");
    assert!(attached.is_some(), "attached_at column missing: {cols:?}");
    // notnull flag in PRAGMA table_info is column index 3; 0 = nullable.
    assert_eq!(actor.unwrap().1, 0, "actor_id should be nullable");
    assert_eq!(attached.unwrap().1, 0, "attached_at should be nullable");
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v005
```

Expected: FAIL — migration V005 doesn't exist yet so the columns are missing.

- [ ] **Step 3: Write the migration**

Create `crates/cryptal-core/migrations/V005__actor_on_secret_tag.sql`:

```sql
ALTER TABLE secret_tag ADD COLUMN actor_id TEXT;
ALTER TABLE secret_tag ADD COLUMN attached_at INTEGER;
```

- [ ] **Step 4: Run the test to verify it passes**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v005
```

Expected: PASS.

Also run all migration tests to confirm no regression:

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations --test migrations_v002 --test migrations_v003 --test migrations_v004 --test migrations_v005
```

Expected: ALL PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/migrations/V005__actor_on_secret_tag.sql \
        crates/cryptal-core/tests/migrations_v005.rs
git commit -m "feat(core): V005 migration adds actor_id + attached_at to secret_tag"
```

---

## Task 2: Storage — `put_secret` and `restore_version` accept `actor_id`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`
- Modify: `crates/cryptal-core/tests/versions.rs` (sweep `restore_version` call sites)

The existing `put_secret` and `restore_version` each have an `INSERT INTO secret_version (id, secret_id, version, value_ct, value_nonce, comment, created_at)` that does NOT bind `actor_id` even though the column exists in V001. This task adds the binding.

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
use rusqlite::Connection;

#[test]
fn put_secret_persists_actor_id() {
    let (dir, s) = setup_with_path();
    s.put_secret(
        "myapp",
        "dev",
        &"/db".parse().unwrap(),
        "host",
        "localhost",
        None,
        Some("ident_abc"),
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor.as_deref(), Some("ident_abc"));
}

#[test]
fn put_secret_with_none_actor_persists_null() {
    let (dir, s) = setup_with_path();
    s.put_secret(
        "myapp",
        "dev",
        &"/db".parse().unwrap(),
        "host",
        "localhost",
        None,
        None,
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(actor.is_none(), "expected NULL, got {actor:?}");
}

#[test]
fn restore_version_persists_actor_id() {
    let (dir, s) = setup_with_path();
    let path = "/db".parse().unwrap();
    s.put_secret("myapp", "dev", &path, "host", "v1", None, None).unwrap();
    s.put_secret("myapp", "dev", &path, "host", "v2", None, None).unwrap();
    s.restore_version(
        "myapp",
        "dev",
        &path,
        "host",
        1,
        None,
        Some("ident_xyz"),
    )
    .unwrap();
    let actor: Option<String> = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor.as_deref(), Some("ident_xyz"));
}
```

These tests depend on a helper `setup_with_path()` that returns `(TempDir, Storage, …)` and pre-creates a project + environment + folder. The existing tests use a `new_store_with_seed()` helper or similar; reuse whichever is already in `tests/secrets.rs` — if no helper returns the tempdir, the new tests need their own. Open the existing file and use the established pattern; if the file's helper is named differently, replace `setup_with_path()` with the existing name and adjust the destructuring tuple (the key thing is access to the database path to open a side connection).

If the existing helper does NOT expose the temp dir, add a small one at the top of the test file:

```rust
fn setup_with_path() -> (tempfile::TempDir, cryptal_core::Storage) {
    let dir = tempfile::tempdir().unwrap();
    let s = cryptal_core::Storage::open(
        dir.path().join("cryptal.db"),
        cryptal_core::crypto::Key32::random(),
    )
    .unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &"/".parse().unwrap(), "db").unwrap();
    (dir, s)
}
```

(Use whichever style matches the existing helpers — copy-paste, then adjust.)

- [ ] **Step 2: Run tests to verify failures**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets put_secret_persists_actor_id put_secret_with_none_actor_persists_null restore_version_persists_actor_id
```

Expected: FAIL — `put_secret` and `restore_version` don't accept an `actor_id` argument; the call sites won't compile.

- [ ] **Step 3: Add the `actor_id` parameter to `put_secret`**

Edit `crates/cryptal-core/src/storage/secrets.rs`. Find the `put_secret` signature (around line 15) and extend it:

```rust
    /// Upsert: create if absent, otherwise bump version + update value.
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
        comment: Option<&str>,
        actor_id: Option<&str>,
    ) -> Result<Secret> {
```

Then find the `INSERT INTO secret_version` block (around lines 87–98) and add `actor_id` to the column list and the bind set:

```rust
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    version,
                    ct,
                    nonce.to_vec(),
                    comment,
                    actor_id,
                    now
                ],
            )?;
```

- [ ] **Step 4: Add the `actor_id` parameter to `restore_version`**

Edit the same file. Find `restore_version` (around line 422) and extend its signature:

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
    ) -> Result<Secret> {
```

Then find its `INSERT INTO secret_version` block (around lines 494–507) and update it:

```rust
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    new_version,
                    new_ct,
                    new_nonce.to_vec(),
                    effective_comment,
                    actor_id,
                    now
                ],
            )?;
```

- [ ] **Step 5: Update existing call sites — sweep**

The following test files call `put_secret` and/or `restore_version` and must add a trailing `None` argument to each call. Open each file, locate every call, append `, None` before the closing `)`. The compiler will tell you if you miss one.

Files to sweep:
- `crates/cryptal-core/tests/secrets.rs`
- `crates/cryptal-core/tests/tags.rs`
- `crates/cryptal-core/tests/imports.rs`
- `crates/cryptal-core/tests/versions.rs`

Run `~/.cargo/bin/cargo build -p cryptal-core --tests 2>&1` to find any missed sites — the compiler errors will name them.

The daemon handlers in `crates/cryptal-daemon/src/secrets.rs` (`put_one`, `restore_version`) also call these methods. Task 4 updates them; for this commit, add a trailing `None` to keep the build green:

In `crates/cryptal-daemon/src/secrets.rs`, find `s.storage.put_secret(...)` in `put_one` (around line 104). Add `None` as the final argument:

```rust
    s.storage.put_secret(
        &project,
        &env,
        &path,
        &req.name,
        &req.value,
        req.comment.as_deref(),
        None,
    )?;
```

Find `s.storage.restore_version(...)` in `restore_version` (around line 222). Add `None`:

```rust
    s.storage.restore_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
        None,
    )?;
```

(Task 4 will replace these `None`s with the extracted identity ID.)

- [ ] **Step 6: Run the tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets
```

Expected: ALL PASS (existing tests + 3 new ones).

Also run the full cryptal-core test suite to confirm no regression:

```bash
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: ALL PASS.

Also confirm the daemon still builds:

```bash
~/.cargo/bin/cargo build -p cryptal-daemon
```

Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/tests/secrets.rs \
        crates/cryptal-core/tests/tags.rs \
        crates/cryptal-core/tests/imports.rs \
        crates/cryptal-core/tests/versions.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(core): put_secret + restore_version accept actor_id, persist on secret_version"
```

---

## Task 3: Storage — `attach_tag` accepts `actor_id` and populates `attached_at`

**Files:**
- Modify: `crates/cryptal-core/src/storage/tags.rs`
- Modify: `crates/cryptal-core/tests/tags.rs`

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/tests/tags.rs`:

```rust
use rusqlite::Connection;

#[test]
fn attach_tag_persists_actor_id_and_timestamp() {
    let (dir, s) = setup_with_seed();
    s.attach_tag(
        "myapp",
        "dev",
        &"/db".parse().unwrap(),
        "host",
        "prod",
        Some("ident_abc"),
    )
    .unwrap();
    let row: (Option<String>, Option<i64>) = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id, attached_at FROM secret_tag LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row.0.as_deref(), Some("ident_abc"));
    assert!(row.1.unwrap() > 0);
}

#[test]
fn attach_tag_with_none_actor_still_sets_timestamp() {
    let (dir, s) = setup_with_seed();
    s.attach_tag(
        "myapp",
        "dev",
        &"/db".parse().unwrap(),
        "host",
        "prod",
        None,
    )
    .unwrap();
    let row: (Option<String>, Option<i64>) = Connection::open(dir.path().join("cryptal.db"))
        .unwrap()
        .query_row(
            "SELECT actor_id, attached_at FROM secret_tag LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(row.0.is_none());
    assert!(row.1.unwrap() > 0);
}
```

Use whichever helper is established in the existing `tests/tags.rs` for setup (project + env + folder + secret + tag pre-seeded); the name `setup_with_seed` here is illustrative. If the existing helper doesn't return the temp dir, follow the pattern from Task 2 Step 1 to add a small helper or extend the existing one.

- [ ] **Step 2: Run tests to verify failures**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags attach_tag_persists_actor_id_and_timestamp attach_tag_with_none_actor_still_sets_timestamp
```

Expected: FAIL — `attach_tag` doesn't accept an `actor_id` argument.

- [ ] **Step 3: Update `attach_tag` signature + SQL**

Edit `crates/cryptal-core/src/storage/tags.rs`. Find `attach_tag` (around line 155) and update both the signature and the INSERT:

```rust
    pub fn attach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        let tag_id = self.lookup_tag_id(&project_id, tag_slug)?;
        let now = now_ms();

        self.with_tx(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = 'shared'",
                    params![folder_id, secret_name],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, secret_name))
                    }
                    other => CoreError::Storage(other),
                })?;
            // Idempotent — second attach silently keeps the first row's actor/timestamp.
            c.execute(
                "INSERT OR IGNORE INTO secret_tag (secret_id, tag_id, actor_id, attached_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![secret_id, tag_id, actor_id, now],
            )?;
            Ok(())
        })
    }
```

The `now_ms` import is via `use super::{Storage, now_ms};` if not already present at the top of `tags.rs`. The file currently uses `now_ms` in other places (e.g. `create_tag` / `update_tag`); confirm and add the import if missing.

**Idempotency note in the code comment:** `INSERT OR IGNORE` retains the first writer's `actor_id` and `attached_at` — a second attach by a different identity will leave the original row untouched. This is the intentional first-attach-wins behavior. The audit log (1.D3) will eventually record both attach attempts independently.

- [ ] **Step 4: Update existing call sites**

The previous task's compiler sweep may not have caught every `attach_tag` call. Run:

```bash
~/.cargo/bin/cargo build -p cryptal-core --tests 2>&1 | grep 'attach_tag'
```

For every site listed, append `, None` before the closing `)`. Likely files: `crates/cryptal-core/tests/tags.rs`, `crates/cryptal-core/tests/imports.rs`.

Also update the daemon handler `crates/cryptal-daemon/src/secrets.rs` — `attach_tag` (around line 243). Add `None` as the final argument:

```rust
    s.storage.attach_tag(&project, &env, &path, &name, &tag, None)?;
```

(Task 4 will replace this `None` with the extracted identity ID.)

- [ ] **Step 5: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: all tags tests pass + full cryptal-core suite passes.

Daemon build sanity:

```bash
~/.cargo/bin/cargo build -p cryptal-daemon
```

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/tags.rs \
        crates/cryptal-core/tests/tags.rs \
        crates/cryptal-core/tests/imports.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(core): attach_tag accepts actor_id, persists actor_id + attached_at"
```

---

## Task 4: Daemon handlers — extract `Option<Extension<Identity>>` and thread `actor_id`

**Files:**
- Modify: `crates/cryptal-daemon/src/secrets.rs`

The handlers `put_one`, `restore_version`, and `attach_tag` currently pass `None` (set in Tasks 2 + 3 to keep the build green). Now extract the identity from request extensions and pass its ID instead.

- [ ] **Step 1: Add the import**

At the top of `crates/cryptal-daemon/src/secrets.rs`, add:

```rust
use axum::Extension;
use cryptal_core::Identity;
```

The existing import block at the top of the file already pulls in `axum::{Json, Router, extract::{...}}` etc. Add the `use axum::Extension;` line and the new `cryptal_core::Identity` import on their own lines for clarity (avoid merging into the existing `use cryptal_core::FolderPath;` to keep the diff minimal).

- [ ] **Step 2: Update `put_one`**

Find `async fn put_one` (around line 98) and update both the parameter list and the storage call:

```rust
async fn put_one(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_secret(
        &project,
        &env,
        &path,
        &req.name,
        &req.value,
        req.comment.as_deref(),
        actor_id,
    )?;
    let full = s
        .storage
        .get_secret(&project, &env, &path, &req.name, false, false)?;
    Ok(Json(to_dto(full)))
}
```

- [ ] **Step 3: Update `restore_version`**

Find `async fn restore_version` (around line 215) and update:

```rust
async fn restore_version(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
        actor_id,
    )?;
    let full = s
        .storage
        .get_secret(&project, &env, &path, &name, false, false)?;
    Ok(Json(to_dto(full)))
}
```

- [ ] **Step 4: Update `attach_tag`**

Find `async fn attach_tag` (around line 237) and update:

```rust
async fn attach_tag(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let actor_id = identity.as_ref().map(|e| e.0.id.as_str());
    let path = FolderPath::parse(&q.path)?;
    s.storage.attach_tag(&project, &env, &path, &name, &tag, actor_id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

`detach_tag` and other handlers stay UNCHANGED.

- [ ] **Step 5: Build + regression test**

```bash
~/.cargo/bin/cargo build -p cryptal-daemon
~/.cargo/bin/cargo test -p cryptal-client
```

Expected:
- Build clean.
- All existing cryptal-client e2e tests pass (UDS-mode tests). UDS doesn't insert an Identity into extensions, so `identity` is `None` → `actor_id = None` → unchanged behavior from the prior phase.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(daemon): thread actor_id from Identity extension into write handlers"
```

---

## Task 5: Client e2e — TCP captures actor, UDS records NULL

**Files:**
- Create: `crates/cryptal-client/tests/e2e_tcp_actor.rs`
- Create: `crates/cryptal-client/tests/e2e_uds_actor_is_null.rs`

These mirror the test scaffolding from Phase 1.D5 (`crates/cryptal-client/tests/e2e_tcp_auth.rs` and `e2e_uds_unauthenticated.rs`). Reuse the `free_port`, `wait_tcp_listening`, `gen_cert` helpers — at this point the daemon crate already has `rcgen` as a dev-dep (added in 1.D5), so cert generation is available.

- [ ] **Step 1: Create `e2e_tcp_actor.rs`**

Create `crates/cryptal-client/tests/e2e_tcp_actor.rs`:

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
async fn tcp_put_secret_persists_authenticated_actor_id() {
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
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--socket")
        .arg(&sock)
        .arg("--listen-tcp")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--tls-cert")
        .arg(&cert_path)
        .arg("--tls-key")
        .arg(&key_path)
        .spawn()
        .unwrap();
    wait_tcp_listening(port).await;

    // Set up project + folder via UDS, then mint a root token.
    let uds = Client::unix(&sock);
    uds.create_project("myapp", "My App").await.unwrap();
    uds.create_folder("myapp", "dev", "/", "db").await.unwrap();
    let ident = uds
        .create_identity("ci-actor", "service-account")
        .await
        .unwrap();
    let mint = uds
        .mint_token(&ident.id, &["*:*:*".to_string()], None)
        .await
        .unwrap();

    // Put a secret over TCP.
    let tcp = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&mint.token)
        .trust_cert_file(&cert_path)
        .unwrap()
        .build()
        .unwrap();
    tcp.put_secret("myapp", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();

    // Assert the secret_version row carries the actor.
    let c = Connection::open(data_dir.join("cryptal.db")).unwrap();
    let actor: Option<String> = c
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor, Some(ident.id.clone()));

    child.kill().ok();
    child.wait().ok();
}
```

If `cryptal-client` doesn't already have `rusqlite` as a dev-dep, add it. (Phase 1.D5's `e2e_audit_auth.rs` added it; verify with `grep rusqlite crates/cryptal-client/Cargo.toml`.)

- [ ] **Step 2: Create `e2e_uds_actor_is_null.rs`**

Create `crates/cryptal-client/tests/e2e_uds_actor_is_null.rs`:

```rust
use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use rusqlite::Connection;
use std::{process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("socket {} never appeared", path.display());
}

#[tokio::test]
async fn uds_put_secret_records_null_actor_id() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let sock = dir.path().join("c.sock");
    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();
    wait_socket(&sock).await;

    let uds = Client::unix(&sock);
    uds.create_project("myapp", "My App").await.unwrap();
    uds.create_folder("myapp", "dev", "/", "db").await.unwrap();
    uds.put_secret("myapp", "dev", "/db", "host", "localhost", None)
        .await
        .unwrap();

    let c = Connection::open(data_dir.join("cryptal.db")).unwrap();
    let actor: Option<String> = c
        .query_row(
            "SELECT actor_id FROM secret_version ORDER BY created_at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(actor.is_none(), "expected NULL, got {actor:?}");

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 3: Run the two new e2e tests**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_tcp_actor --test e2e_uds_actor_is_null
```

Expected: 2/2 pass.

- [ ] **Step 4: Run the full client suite**

```bash
~/.cargo/bin/cargo test -p cryptal-client
```

Expected: ALL PASS (existing 1.D5 e2e tests + 2 new ones).

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-client/tests/e2e_tcp_actor.rs \
        crates/cryptal-client/tests/e2e_uds_actor_is_null.rs
git commit -m "test(client): e2e for TCP actor_id capture + UDS NULL actor regression"
```

---

## Task 6: Workspace verification + phase review + tag

**Files:** none (verification only).

- [ ] **Step 1: cargo fmt --all**

```bash
~/.cargo/bin/cargo fmt --all
git status
```

If `cargo fmt` produced changes, inspect briefly (should be whitespace only), then commit:

```bash
git add -u
git commit -m "chore: rustfmt across phase 1.D2"
```

If `git status` shows no changes, skip the commit.

- [ ] **Step 2: cargo clippy --workspace --all-targets -- -D warnings**

```bash
~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30
```

Expected: clean.

If clippy flags issues in NEW code from Phase 1.D2 (the three storage methods, the three daemon handlers, the new tests), STOP and fix; commit as:

```bash
git commit -m "fix(clippy): suppress phase 1.D2 warnings"
```

If clippy flags PRE-EXISTING code, DO NOT fix. Note in the report.

- [ ] **Step 3: Full Rust test suite**

```bash
~/.cargo/bin/cargo test --workspace 2>&1 | tail -30
```

Expected: ALL PASS except `cryptal-py` link stage (known pre-existing PyO3 environment limitation).

- [ ] **Step 4: Python pytest**

The Python SDK is unchanged in this phase, but the daemon binary it bundles may need refreshing. Refresh and run:

```bash
~/.cargo/bin/cargo build --release -p cryptal-daemon
ditto target/release/cryptal-daemon python/cryptal/bin/cryptal-daemon
source /Users/wassim/My_Projects/cryptal/.venv/bin/activate
cd /Users/wassim/My_Projects/cryptal
maturin develop --quiet
python -m pytest tests/python -v 2>&1 | tail -10
```

(Use `ditto` instead of `cp` to avoid macOS Gatekeeper provenance issues — same fix established in Phase 1.D5 Task 12.)

Expected: ALL PASS (no Python surface changed; this is purely a regression check).

- [ ] **Step 5: Phase commit-by-commit review**

```bash
git log --oneline 645e1d5..HEAD
```

For each implementation commit (skip the docs commit `19e6f1b`), run `git show <sha> --stat` and a quick `git show <sha>`. Spot-check:

- No leading-underscore file or identifier names.
- No `TODO` / `FIXME` / `XXX` / `dbg!()` / `println!()` / `eprintln!()` in production paths.
- No plaintext token (`cryp_…`) appearing in production source files outside test fixtures.
- `Cargo.lock` unchanged (no new dependencies in this phase).
- `time` still at 0.3.36, `url` still at 2.4.1.
- UDS path continues to record `actor_id = NULL` (verified by `e2e_uds_actor_is_null.rs`).
- TCP path records the authenticated identity (verified by `e2e_tcp_actor.rs`).

Report findings per commit (✅ or specific notes).

- [ ] **Step 6: Tag**

```bash
git tag phase-1d2-done
git log --oneline -1 phase-1d2-done
```

Confirm the tag points to HEAD.

---

## Spec ↔ Plan Coverage Map

| Spec section | Task(s) |
|---|---|
| §2 Architecture (file structure delta) | Tasks 1–5 (each task covers its slice) |
| §3 V005 migration | Task 1 |
| §4 `put_secret` signature + INSERT change | Task 2 |
| §4 `restore_version` signature + INSERT change | Task 2 |
| §4 `attach_tag` signature + INSERT change | Task 3 |
| §4 `detach_tag` unchanged | n/a (deliberate omission, not exercised) |
| §4 Clippy threshold note | n/a (no suppression needed; doc-only) |
| §5 Daemon handler extraction (Option<Extension<Identity>>) | Task 4 |
| §6 Unit + integration tests (migration + storage) | Tasks 1–3 |
| §6 e2e (TCP actor + UDS null actor) | Task 5 |
| §6 Existing call-site sweep | Tasks 2 + 3 (compiler-driven) |
| §7 Deferred items | Not implemented here; tracked in their own issues |

---

## Final Self-Review

- **Spec coverage:** every spec section maps to a task above.
- **Placeholders:** none — every step contains exact code or exact commands.
- **Type consistency:** `actor_id: Option<&str>` used identically in all three storage signatures. `Option<Extension<Identity>>` used identically in all three handlers. `Identity` is re-exported from `cryptal_core` as established in 1.D, so the handler import is direct.
- **Build coupling:** Tasks 2 + 3 each include the matching daemon-handler `None` placeholder so the daemon keeps compiling between commits. Task 4 then replaces those placeholders with the real extraction. This keeps every commit independently green.
- **No new deps:** `Cargo.lock` should not change in any of the six commits. `rusqlite` for the new e2e tests is already a dev-dep on `cryptal-client` (added in 1.D5's `e2e_audit_auth.rs`); `rcgen` is also already a dev-dep there.

---

## Execution Handoff

Plan complete and saved to `docs/2026-05-25-cryptal-phase-1d2-plan.md`. Two execution options:

1. **Subagent-Driven (recommended)** — fresh subagent per task, two-stage review per task, fast iteration.
2. **Inline Execution** — execute tasks in this session with checkpoints between batches.

Which approach?
