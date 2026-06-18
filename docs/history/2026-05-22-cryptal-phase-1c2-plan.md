# cryptal — Phase 1.C2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add project-scoped tags with optional color, attach/detach to secrets, opt-in `include_tags` on secret reads, and AND-filter list by tag — all end-to-end through Rust core/proto/daemon/client + Python SDK. No schema migration; V001 already has `tag` and `secret_tag`.

**Architecture:** Pure additive (zero schema migration). New file `crates/cryptal-core/src/storage/tags.rs` hosts all 7 storage methods. `get_secret`/`list_secrets` grow `include_tags: bool` (and for list, `filter_tags: &[String]`). All in-tree callers pass `false`/`&[]` to preserve 1.B/1.C behavior. Daemon adds `tags.rs` (5 CRUD routes) + 2 attach/detach routes nested under secrets + extends `get_one`/`list` to accept new query params (`axum-extra` for repeated `?tag=`).

**Tech Stack:** Same as 1.C — Rust 1.85 (edition 2024), `rusqlite 0.32`, `axum 0.8` over UDS, `pyo3 0.23` abi3-py310. New dep: `axum-extra = { version = "0.10", features = ["query"] }` in the daemon.

**Spec reference:** [docs/2026-05-21-cryptal-phase-1c2-design.md](2026-05-21-cryptal-phase-1c2-design.md).

**Hard project rules (from earlier phases):**
- **No leading underscores** on names unless strictly language-required.
- **Phase review before PR:** full commit-by-commit review pass after every phase before opening the PR (`memory/feedback_phase_review_before_pr.md`).

**Cargo path:** `~/.cargo/bin/cargo` is not on `$PATH` for tool sandboxes. Prefix or `export PATH="$HOME/.cargo/bin:$PATH"`.

**Lock pin policy:** Cargo.lock pins `time=0.3.36`, `url=2.4.1` for Rust 1.85 compat. **Do NOT `cargo update`** without `--precise`.

---

## Task 1: Domain `Tag` + extend `SecretWithValue` + re-export

**Files:**
- Modify: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Append `Tag` struct + extend `SecretWithValue`**

Edit `crates/cryptal-core/src/domain.rs`. Find the `SecretWithValue` struct (manually-Debug'd from 1.B). Currently:

```rust
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWithValue {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}
```

Add `tags` field (with `#[serde(default)]` so 1.B/1.C serialized DTOs deserialize cleanly):

```rust
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWithValue {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub tags: Vec<Tag>,
}
```

Find the manual `impl fmt::Debug for SecretWithValue { ... }` (from BUG #2 fix). Add a `tags` line:

```rust
impl fmt::Debug for SecretWithValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretWithValue")
            .field("id", &self.id)
            .field("folder_id", &self.folder_id)
            .field("path", &self.path)
            .field("name", &self.name)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("current_version", &self.current_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("tags", &self.tags)
            .finish()
    }
}
```

Append the `Tag` struct at the bottom of the file (before any `#[cfg(test)]` block — `redaction_tests` lives at the end; insert before it):

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Tag {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub color: Option<String>,
}
```

- [ ] **Step 2: Re-export `Tag` from `lib.rs`**

Find:

```rust
pub use domain::{
    Environment, Folder, Project, Secret, SecretVersionMeta, SecretVersionWithValue,
    SecretWithValue,
};
```

Change to:

```rust
pub use domain::{
    Environment, Folder, Project, Secret, SecretVersionMeta, SecretVersionWithValue,
    SecretWithValue, Tag,
};
```

- [ ] **Step 3: Run tests**

Run: `~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"`
Expected: all previous tests still pass (no behavior change yet; just added a default-empty field).

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-core/src/domain.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add Tag domain type, SecretWithValue.tags field"
```

---

## Task 2: Storage signature extension — `get_secret`/`list_secrets` accept tag params

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: every in-tree caller of `get_secret` and `list_secrets`

This task is purely mechanical: extend the signatures so callers pass `false` / `&[]` for the new params. Behavior unchanged. Sets up Task 5 to add the actual logic.

- [ ] **Step 1: Extend `get_secret` signature**

In `crates/cryptal-core/src/storage/secrets.rs`. Current signature:

```rust
    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<SecretWithValue> {
```

Change to:

```rust
    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        #[allow(unused_variables)]
        include_tags: bool,
    ) -> Result<SecretWithValue> {
```

The `#[allow(unused_variables)]` silences the warning until Task 5 wires it. (Plan caveat: clippy on attribute placement may need it on the parameter binding, not the param itself — see Task 5; for now, if rustc rejects this position, drop the attribute and accept the warning until Task 5.)

- [ ] **Step 2: Extend `list_secrets` signature**

Current:

```rust
    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
    ) -> Result<Vec<SecretWithValue>> {
```

Change to:

```rust
    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
        #[allow(unused_variables)]
        include_tags: bool,
        #[allow(unused_variables)]
        filter_tags: &[String],
    ) -> Result<Vec<SecretWithValue>> {
```

(Same caveat re: attribute placement.)

- [ ] **Step 3: Update all in-tree storage callers**

Enumerate callers via `grep -rn "\.get_secret(" crates/ tests/` and `grep -rn "\.list_secrets(" crates/ tests/`.

For each `get_secret(..., name)` call, append `, false`:
- `crates/cryptal-core/tests/secrets.rs` — multiple test calls
- `crates/cryptal-core/src/storage/secrets.rs` — internal callers (`put_secret` re-reads via `get_secret`? Actually no; only the daemon does. Verify.)
- `crates/cryptal-daemon/src/secrets.rs` — `put_one`, `get_one`, restore handler. Pass `false`/`include_tags` based on context: `put_one` doesn't need tags (`false`); `get_one` will be updated in Task 8 to read query param; `restore_version` handler re-reads via `get_secret` to return the SecretWithValueDto and doesn't need tags (`false`).

For each `list_secrets(..., recursive)` call, append `, false, &[]`:
- `crates/cryptal-core/tests/secrets.rs` — multiple
- `crates/cryptal-daemon/src/secrets.rs` — `list` handler. Task 8 will rewire from query params.

- [ ] **Step 4: Build**

```bash
~/.cargo/bin/cargo build --workspace --exclude cryptal-py 2>&1 | tail -10
```
Expected: Finished. Any callers I missed surface as compile errors — fix them.

- [ ] **Step 5: Run full core tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green, same counts as before (no behavior change).

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/tests/secrets.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "refactor(core,daemon): extend get_secret/list_secrets with tag params (unused)"
```

---

## Task 3: Storage tag CRUD (`storage/tags.rs`)

**Files:**
- Create: `crates/cryptal-core/src/storage/tags.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs` (add `mod tags;`)
- Create: `crates/cryptal-core/tests/tags.rs`

- [ ] **Step 1: Write failing tests**

Create `crates/cryptal-core/tests/tags.rs`:

```rust
use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    (dir, s)
}

#[test]
fn tag_crud_round_trip() {
    let (_d, s) = store();
    let t = s.create_tag("myapp", "db", Some("#3aa")).unwrap();
    assert_eq!(t.slug, "db");
    assert_eq!(t.color.as_deref(), Some("#3aa"));

    let got = s.get_tag("myapp", "db").unwrap();
    assert_eq!(got.id, t.id);

    let list = s.list_tags("myapp").unwrap();
    assert_eq!(list.len(), 1);

    let renamed = s
        .update_tag("myapp", "db", Some("database"), Some("#ffffff"))
        .unwrap();
    assert_eq!(renamed.slug, "database");
    assert_eq!(renamed.color.as_deref(), Some("#ffffff"));

    s.delete_tag("myapp", "database").unwrap();
    assert!(matches!(
        s.get_tag("myapp", "database"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_slug_rejected_with_already_exists() {
    let (_d, s) = store();
    s.create_tag("myapp", "db", None).unwrap();
    assert!(matches!(
        s.create_tag("myapp", "db", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_slug_rejected_with_invalid() {
    let (_d, s) = store();
    assert!(matches!(
        s.create_tag("myapp", "Bad Slug!", None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_tag("myapp", "", None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn valid_colors_accepted() {
    let (_d, s) = store();
    s.create_tag("myapp", "t1", Some("#fff")).unwrap();
    s.create_tag("myapp", "t2", Some("#fff0")).unwrap();
    s.create_tag("myapp", "t3", Some("#ffffff")).unwrap();
    s.create_tag("myapp", "t4", Some("#ffffff00")).unwrap();
    s.create_tag("myapp", "t5", None).unwrap();
}

#[test]
fn invalid_colors_rejected() {
    let (_d, s) = store();
    for bad in ["red", "#xyz", "#ff", "rgb(1,2,3)", "fff", "#ffff00ff00"] {
        assert!(
            matches!(s.create_tag("myapp", "t", Some(bad)), Err(CoreError::Invalid(_))),
            "expected Invalid for color {bad:?}"
        );
    }
}

#[test]
fn missing_project_not_found() {
    let (_d, s) = store();
    assert!(matches!(
        s.list_tags("nope"),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test tags`
Expected: FAIL — no `create_tag` / `get_tag` / `list_tags` / `update_tag` / `delete_tag` methods.

- [ ] **Step 3: Create `storage/tags.rs`**

```rust
use super::{Storage, now_ms};
use crate::Result;
use crate::domain::Tag;
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_tag(
        &self,
        project_slug: &str,
        slug: &str,
        color: Option<&str>,
    ) -> Result<Tag> {
        validate_tag_slug(slug)?;
        validate_tag_color(color)?;
        let project_id = self.lookup_project_id(project_slug)?;
        let id = Ulid::new().to_string();
        let _ = now_ms(); // tag table has no timestamps in V001; unused but keeps pattern
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO tag (id, project_id, slug, color) VALUES (?1, ?2, ?3, ?4)",
                params![id, project_id, slug, color],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Tag {
            id,
            project_id,
            slug: slug.to_string(),
            color: color.map(|s| s.to_string()),
        })
    }

    pub fn get_tag(&self, project_slug: &str, slug: &str) -> Result<Tag> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, slug, color FROM tag
                   WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
                |r| {
                    Ok(Tag {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        color: r.get(3)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_tags(&self, project_slug: &str) -> Result<Vec<Tag>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, project_id, slug, color FROM tag
                   WHERE project_id = ?1
                  ORDER BY slug",
            )?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(Tag {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        color: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_tag(
        &self,
        project_slug: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> Result<Tag> {
        if let Some(ns) = new_slug {
            validate_tag_slug(ns)?;
        }
        if let Some(nc) = new_color {
            validate_tag_color(Some(nc))?;
        }
        if new_slug.is_none() && new_color.is_none() {
            return self.get_tag(project_slug, slug);
        }
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let changed = c
                .execute(
                    "UPDATE tag
                        SET slug  = COALESCE(?1, slug),
                            color = COALESCE(?2, color)
                      WHERE project_id = ?3 AND slug = ?4",
                    params![new_slug, new_color, project_id, slug],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::AlreadyExists(format!(
                            "tag:{}",
                            new_slug.unwrap_or(slug)
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("tag:{slug}")));
            }
            Ok(())
        })?;
        let resolved_slug = new_slug.unwrap_or(slug);
        self.get_tag(project_slug, resolved_slug)
    }

    pub fn delete_tag(&self, project_slug: &str, slug: &str) -> Result<()> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let changed = c.execute(
                "DELETE FROM tag WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("tag:{slug}")));
            }
            Ok(())
        })
    }

    pub(crate) fn lookup_tag_id(&self, project_id: &str, slug: &str) -> Result<String> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM tag WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("tag:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }
}

fn validate_tag_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("tag slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(CoreError::Invalid(
            "tag slug must match [A-Za-z0-9_.-]+".into(),
        ));
    }
    Ok(())
}

fn validate_tag_color(color: Option<&str>) -> Result<()> {
    let Some(c) = color else { return Ok(()) };
    if !c.starts_with('#') {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    let hex = &c[1..];
    if !matches!(hex.len(), 3 | 4 | 6 | 8) {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    if !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(CoreError::Invalid(format!(
            "invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {c:?}"
        )));
    }
    Ok(())
}
```

- [ ] **Step 4: Wire module**

Edit `crates/cryptal-core/src/storage/mod.rs`. Find the module list (alphabetical):

```rust
mod environments;
mod folders;
mod pdk_cache;
mod projects;
mod secrets;
```

Add `tags`:

```rust
mod environments;
mod folders;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
```

- [ ] **Step 5: Run, expect 6 passed**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags
```
Expected: 6 passed.

Then full:

```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/tags.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/tags.rs
git commit -m "feat(core): add Tag CRUD with slug + color validation"
```

---

## Task 4: Storage attach/detach (idempotent) + cascade test

**Files:**
- Modify: `crates/cryptal-core/src/storage/tags.rs`
- Modify: `crates/cryptal-core/tests/tags.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/tags.rs`:

```rust
use cryptal_core::FolderPath;

fn store_with_secret() -> (tempfile::TempDir, Storage) {
    let (dir, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &FolderPath::parse("/db").unwrap(), "host", "v1", None)
        .unwrap();
    (dir, s)
}

fn pp(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn attach_idempotent() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();
    // Second attach is still Ok (idempotent), no AlreadyExists.
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();
}

#[test]
fn detach_idempotent_when_absent() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None).unwrap();
    // Detach before attach — still Ok.
    s.detach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();
}

#[test]
fn attach_missing_tag_404() {
    let (_d, s) = store_with_secret();
    assert!(matches!(
        s.attach_tag("myapp", "dev", &pp("/db"), "host", "nope"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn attach_missing_secret_404() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None).unwrap();
    assert!(matches!(
        s.attach_tag("myapp", "dev", &pp("/db"), "missing", "db"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn delete_tag_cascades_secret_tag() {
    use rusqlite::Connection;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &pp("/db"), "host", "v1", None).unwrap();
    let t = s.create_tag("myapp", "db", None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();

    s.delete_tag("myapp", "db").unwrap();

    // Verify the secret_tag join row also vanished via FK cascade.
    let conn = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM secret_tag WHERE tag_id = ?1",
            rusqlite::params![t.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}
```

- [ ] **Step 2: Run, expect failure**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags
```
Expected: FAIL — no `attach_tag` / `detach_tag` methods.

- [ ] **Step 3: Append `attach_tag` + `detach_tag` to `storage/tags.rs`**

Inside the `impl Storage` block (before its closing `}`):

```rust
    pub fn attach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        let tag_id = self.lookup_tag_id(&project_id, tag_slug)?;

        self.with_tx(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = 'shared'",
                    params![folder_id, secret_name],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(
                        format!("secret:{}/{}", path_string, secret_name),
                    ),
                    other => CoreError::Storage(other),
                })?;
            // Idempotent — second attach silently succeeds.
            c.execute(
                "INSERT OR IGNORE INTO secret_tag (secret_id, tag_id) VALUES (?1, ?2)",
                params![secret_id, tag_id],
            )?;
            Ok(())
        })
    }

    pub fn detach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        let tag_id = self.lookup_tag_id(&project_id, tag_slug)?;

        self.with_tx(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = 'shared'",
                    params![folder_id, secret_name],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(
                        format!("secret:{}/{}", path_string, secret_name),
                    ),
                    other => CoreError::Storage(other),
                })?;
            // Idempotent — zero rows affected is still Ok.
            c.execute(
                "DELETE FROM secret_tag WHERE secret_id = ?1 AND tag_id = ?2",
                params![secret_id, tag_id],
            )?;
            Ok(())
        })
    }
```

- [ ] **Step 4: Run, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags
```
Expected: 11 passed (6 from Task 3 + 5 new).

Full:
```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/tags.rs crates/cryptal-core/tests/tags.rs
git commit -m "feat(core): add idempotent attach/detach with FK cascade verified"
```

---

## Task 5: Tag-aware secret reads — populate `tags` + AND filter

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/tags.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/tags.rs`:

```rust
#[test]
fn get_secret_with_tags_returns_them() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", Some("#3aa")).unwrap();
    s.create_tag("myapp", "prod", None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "prod").unwrap();

    let got = s.get_secret("myapp", "dev", &pp("/db"), "host", true).unwrap();
    let slugs: Vec<&str> = got.tags.iter().map(|t| t.slug.as_str()).collect();
    assert!(slugs.contains(&"db"));
    assert!(slugs.contains(&"prod"));
    let db_tag = got.tags.iter().find(|t| t.slug == "db").unwrap();
    assert_eq!(db_tag.color.as_deref(), Some("#3aa"));

    // Without include_tags, tags is empty.
    let plain = s.get_secret("myapp", "dev", &pp("/db"), "host", false).unwrap();
    assert!(plain.tags.is_empty());
}

#[test]
fn list_secrets_filter_tags_and_match() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None).unwrap();
    s.create_tag("myapp", "prod", None).unwrap();

    // /db/host has only "db"; should be excluded when filter is ["db","prod"].
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();

    // Add a second secret with BOTH "db" and "prod".
    s.put_secret("myapp", "dev", &pp("/db"), "user", "alice", None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "user", "db").unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "user", "prod").unwrap();

    let filter = vec!["db".to_string(), "prod".to_string()];
    let filtered = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &filter)
        .unwrap();
    let names: Vec<&str> = filtered.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, vec!["user"]);

    // Single-tag filter: ["db"] returns both.
    let single = vec!["db".to_string()];
    let both = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &single)
        .unwrap();
    assert_eq!(both.len(), 2);

    // Empty filter returns all (original 1.B behavior).
    let all = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &[])
        .unwrap();
    assert_eq!(all.len(), 2);
}

#[test]
fn list_secrets_include_tags_populates_them() {
    let (_d, s) = store_with_secret();
    s.create_tag("myapp", "db", None).unwrap();
    s.attach_tag("myapp", "dev", &pp("/db"), "host", "db").unwrap();

    let with_tags = s
        .list_secrets("myapp", "dev", &pp("/db"), false, true, &[])
        .unwrap();
    assert_eq!(with_tags.len(), 1);
    assert_eq!(with_tags[0].tags.len(), 1);
    assert_eq!(with_tags[0].tags[0].slug, "db");

    let without = s
        .list_secrets("myapp", "dev", &pp("/db"), false, false, &[])
        .unwrap();
    assert_eq!(without.len(), 1);
    assert!(without[0].tags.is_empty());
}
```

- [ ] **Step 2: Run, expect failures**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags include_tags
~/.cargo/bin/cargo test -p cryptal-core --test tags filter_tags
~/.cargo/bin/cargo test -p cryptal-core --test tags get_secret_with_tags
```
Expected: FAIL — the new params do nothing yet, so tags stay empty and filter doesn't restrict.

- [ ] **Step 3: Implement in `storage/secrets.rs`**

Remove the `#[allow(unused_variables)]` attributes added in Task 2. Wire the params.

**3a) `get_secret`** — after constructing `SecretWithValue`, populate `tags` if requested:

Find the existing `get_secret` ending where it returns `Ok(SecretWithValue { ... })`. Wrap that block: store the secret_id alongside, then conditionally fetch tags. The cleanest patch is to add a helper inside the same function. Replace the final `Ok(SecretWithValue { ... })` with:

```rust
            let secret = SecretWithValue {
                id: id.clone(),
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                value,
                current_version: version,
                created_at,
                updated_at,
                tags: Vec::new(),
            };
            if !include_tags {
                return Ok(secret);
            }
            let tags = fetch_tags_for_secret(c, &id)?;
            Ok(SecretWithValue { tags, ..secret })
```

Add `fetch_tags_for_secret` as a free function at the bottom of the file:

```rust
fn fetch_tags_for_secret(
    conn: &rusqlite::Connection,
    secret_id: &str,
) -> Result<Vec<crate::domain::Tag>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.project_id, t.slug, t.color
           FROM tag t
           JOIN secret_tag st ON st.tag_id = t.id
          WHERE st.secret_id = ?1
          ORDER BY t.slug",
    )?;
    let rows = stmt
        .query_map(params![secret_id], |r| {
            Ok(crate::domain::Tag {
                id: r.get(0)?,
                project_id: r.get(1)?,
                slug: r.get(2)?,
                color: r.get(3)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
```

Note `&rusqlite::Connection` — works for both `with_conn` and `with_tx` contexts.

**3b) `list_secrets`** — extend both branches (recursive + folder-only) to apply `filter_tags` and populate `tags`.

This is the heaviest edit. Replace the existing `list_secrets` body with:

```rust
    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
        include_tags: bool,
        filter_tags: &[String],
    ) -> Result<Vec<SecretWithValue>> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        // Validate path resolves (gives 404 cleanly even when recursive).
        self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            // Step A: gather candidate secret rows (id + ciphertext + metadata).
            // Apply filter_tags here so we never decrypt rows we don't want.
            type CtRow = (String, String, String, String, Vec<u8>, Vec<u8>, i64, i64, i64);
            let rows: Vec<CtRow> = list_candidate_secrets(
                c,
                &env_id,
                path,
                recursive,
                filter_tags,
            )?;

            // Step B: decrypt each, optionally fetch tags.
            let mut out = Vec::with_capacity(rows.len());
            for (id, folder_id, fpath, name, ct, nonce, version, created_at, updated_at) in rows {
                let aad = aad_secret_value(&id, version as u32);
                let pt = aead.open(&ct, &nonce, &aad)?;
                let value = String::from_utf8(pt)
                    .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
                let tags = if include_tags {
                    fetch_tags_for_secret(c, &id)?
                } else {
                    Vec::new()
                };
                out.push(SecretWithValue {
                    id,
                    folder_id,
                    path: fpath,
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                    tags,
                });
            }
            Ok(out)
        })
    }
```

Add `list_candidate_secrets` as a free function at the bottom of the file. It handles four sub-cases: root vs non-root path, with vs without tag filter. The cleanest implementation:

```rust
fn list_candidate_secrets(
    conn: &rusqlite::Connection,
    env_id: &str,
    path: &FolderPath,
    recursive: bool,
    filter_tags: &[String],
) -> Result<Vec<(
    String,    // s.id
    String,    // s.folder_id
    String,    // f.path
    String,    // s.name
    Vec<u8>,   // s.value_ct
    Vec<u8>,   // s.value_nonce
    i64,       // s.current_version
    i64,       // s.created_at
    i64,       // s.updated_at
)>> {
    // Build the path predicate.
    let (path_predicate, path_params): (&'static str, Vec<Box<dyn rusqlite::ToSql>>) =
        if recursive {
            if path.is_root() {
                ("1 = 1", vec![])
            } else {
                let path_str = path.as_str().to_string();
                let descendant_prefix = format!("{path_str}/");
                let prefix_len = descendant_prefix.len() as i64;
                (
                    "(f.path = ?p1 OR substr(f.path, 1, ?p2) = ?p3)",
                    vec![
                        Box::new(path_str),
                        Box::new(prefix_len),
                        Box::new(descendant_prefix),
                    ],
                )
            }
        } else {
            (
                "f.path = ?p1",
                vec![Box::new(path.as_str().to_string())],
            )
        };

    // Build the tag predicate.
    let tag_count = filter_tags.len() as i64;
    let mut sql = String::from(
        "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                s.current_version, s.created_at, s.updated_at
           FROM secret s
           JOIN folder f ON f.id = s.folder_id ",
    );
    if !filter_tags.is_empty() {
        sql.push_str(
            "JOIN secret_tag st ON st.secret_id = s.id
             JOIN tag t       ON t.id = st.tag_id ",
        );
    }
    sql.push_str("WHERE f.environment_id = ?env AND s.type = 'shared' AND ");
    sql.push_str(path_predicate);
    if !filter_tags.is_empty() {
        sql.push_str(" AND t.slug IN (");
        for i in 0..filter_tags.len() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!("?tag{i}"));
        }
        sql.push_str(")");
        sql.push_str(" GROUP BY s.id HAVING COUNT(DISTINCT t.slug) = ?tagcount");
    }
    sql.push_str(" ORDER BY f.path, s.name");

    // Convert named-placeholder strategy to positional. rusqlite supports both,
    // but mixing is awkward. Re-render with all-positional `?N` ordering.
    let sql = sql
        .replace("?env", "?1")
        .replace("?p1", "?2")
        .replace("?p2", "?3")
        .replace("?p3", "?4")
        .replace("?tagcount", "?LAST");
    // Build positional params slice in matching order.
    let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
    params_vec.push(Box::new(env_id.to_string()));
    for p in path_params {
        params_vec.push(p);
    }
    for tag in filter_tags {
        params_vec.push(Box::new(tag.clone()));
    }
    if !filter_tags.is_empty() {
        params_vec.push(Box::new(tag_count));
    }
    // Renumber `?tag0`, `?tag1`, ... and `?LAST`.
    let mut sql_final = sql;
    let path_slot_count = match path_predicate.matches('?').count() {
        n if n > 0 => n,
        _ => 0,
    };
    let mut next = 1 + path_slot_count + 1; // env(1) + path(2..N) → next is N+1
    for i in 0..filter_tags.len() {
        sql_final = sql_final.replace(&format!("?tag{i}"), &format!("?{next}"));
        next += 1;
    }
    sql_final = sql_final.replace("?LAST", &format!("?{next}"));

    let mut stmt = conn.prepare(&sql_final)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params_vec.iter().map(|b| b.as_ref())), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, Vec<u8>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, i64>(8)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
```

**Implementer note on this query builder:** the SQL stitching with `?env`, `?p1`, `?tag{i}`, `?LAST` is a bit fiddly — please simplify if you can keep semantics identical. A cleaner alternative is to use rusqlite's `named_params!` macro with `:env`, `:p1`, `:tag0`, `:tag1`, etc. If you take that route, drop the `replace(...)` chain and use `named_params!`. The behavior the tests assert is:
- Recursive root + empty filter: returns every shared secret in the env.
- Recursive non-root + empty filter: returns the path's secret + every descendant's.
- Non-recursive + empty filter: returns only the exact path's secrets.
- Any of the above + non-empty filter: same set, restricted to rows carrying ALL listed tags.
- `include_tags=true`: each returned row's `tags` Vec is populated; else empty.

- [ ] **Step 4: Run tests, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tags
```
Expected: 14 passed (11 from Tasks 3+4 + 3 new).

Then:
```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green. In particular: the existing 1.B `tests/secrets.rs` tests must still pass (they call `list_secrets(..., false, &[])` and `get_secret(..., false)` per Task 2's caller updates).

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/tags.rs
git commit -m "feat(core): populate tags + AND filter on get_secret / list_secrets"
```

---

## Task 6: Proto DTOs

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Append DTOs + extend `SecretWithValueDto`**

Find `SecretWithValueDto` and add `tags` field (with `#[serde(default)]`):

```rust
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWithValueDto {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub tags: Vec<TagDto>,
}
```

(The manual `impl fmt::Debug for SecretWithValueDto` from 1.B's BUG #2 fix doesn't print `tags`, but adding it is fine — same pattern as Task 1's domain change. Append `.field("tags", &self.tags)` to the Debug impl, before `.finish()`.)

Append new DTOs at the end of `crates/cryptal-proto/src/lib.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagDto {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTagRequest {
    pub slug: String,
    #[serde(default)]
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTagRequest {
    #[serde(default)]
    pub new_slug: Option<String>,
    #[serde(default)]
    pub new_color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListTagsResponse {
    pub tags: Vec<TagDto>,
}
```

- [ ] **Step 2: Verify compile**

```bash
~/.cargo/bin/cargo check -p cryptal-proto 2>&1 | tail -5
```
Expected: Finished, no errors.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-proto/src/lib.rs
git commit -m "feat(proto): add Tag DTOs, extend SecretWithValueDto.tags"
```

---

## Task 7: Daemon tag routes + axum-extra dep

**Files:**
- Create: `crates/cryptal-daemon/src/tags.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`
- Modify: `crates/cryptal-daemon/Cargo.toml`

- [ ] **Step 1: Add `axum-extra` dep**

Edit `crates/cryptal-daemon/Cargo.toml`. Add to `[dependencies]`:

```toml
axum-extra = { version = "0.10", features = ["query"] }
```

- [ ] **Step 2: Create `crates/cryptal-daemon/src/tags.rs`**

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_proto::{
    CreateTagRequest, ListTagsResponse, TagDto, UpdateTagRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/projects/{project}/tags", post(create).get(list))
        .route(
            "/v1/projects/{project}/tags/{tag}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(t: cryptal_core::Tag) -> TagDto {
    TagDto {
        id: t.id,
        project_id: t.project_id,
        slug: t.slug,
        color: t.color,
    }
}

async fn create(
    State(s): State<AppState>,
    Path(project): Path<String>,
    Json(req): Json<CreateTagRequest>,
) -> Result<Json<TagDto>, ApiError> {
    Ok(Json(to_dto(
        s.storage.create_tag(&project, &req.slug, req.color.as_deref())?,
    )))
}

async fn list(
    State(s): State<AppState>,
    Path(project): Path<String>,
) -> Result<Json<ListTagsResponse>, ApiError> {
    Ok(Json(ListTagsResponse {
        tags: s
            .storage
            .list_tags(&project)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, tag)): Path<(String, String)>,
) -> Result<Json<TagDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_tag(&project, &tag)?)))
}

async fn update(
    State(s): State<AppState>,
    Path((project, tag)): Path<(String, String)>,
    Json(req): Json<UpdateTagRequest>,
) -> Result<Json<TagDto>, ApiError> {
    Ok(Json(to_dto(s.storage.update_tag(
        &project,
        &tag,
        req.new_slug.as_deref(),
        req.new_color.as_deref(),
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path((project, tag)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_tag(&project, &tag)?;
    Ok(StatusCode::NO_CONTENT)
}
```

- [ ] **Step 3: Wire into `main.rs`**

Add `mod tags;` and merge router. Current module list (after 1.C):

```rust
mod environments;
mod error;
mod folders;
mod health;
mod listener;
mod lock;
mod projects;
mod secrets;
mod state;
```

Add `tags`:

```rust
mod environments;
mod error;
mod folders;
mod health;
mod listener;
mod lock;
mod projects;
mod secrets;
mod state;
mod tags;
```

In the `app` builder, add `.merge(tags::router())`:

```rust
    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .merge(secrets::router())
        .merge(tags::router())
        .with_state(state.clone());
```

- [ ] **Step 4: Build, expect green**

```bash
~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -5
```
Expected: Finished.

- [ ] **Step 5: Defer commit until Task 8**

(Bundle daemon route additions in one commit to keep history readable.)

---

## Task 8: Daemon attach/detach + tag-aware secret reads

**Files:**
- Modify: `crates/cryptal-daemon/src/secrets.rs`

- [ ] **Step 1: Add `axum-extra` Query import + extend imports**

Find the existing `use axum::{...};` and `use serde::Deserialize;` lines at the top of `crates/cryptal-daemon/src/secrets.rs`. Add `axum_extra::extract::Query as ExtraQuery` and extend proto imports:

```rust
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post, put},
};
use axum_extra::extract::Query as ExtraQuery;
use cryptal_core::FolderPath;
use cryptal_proto::{
    ListSecretVersionsResponse, ListSecretsResponse, PutSecretRequest, RestoreVersionRequest,
    SecretVersionMetaDto, SecretVersionWithValueDto, SecretWithValueDto,
};
use serde::Deserialize;
```

(`Query` from `axum` stays for single-value query structs; `ExtraQuery` handles repeated `?tag=`.)

- [ ] **Step 2: Add a new query struct for `list` and extend `GetQuery` for `get_one`**

Find the existing `ListQuery` struct (from 1.B's `list` handler). Currently:

```rust
#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_root")]
    path: String,
    #[serde(default)]
    recursive: bool,
}
```

Change to:

```rust
#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_root")]
    path: String,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    include_tags: bool,
    #[serde(default, rename = "tag")]
    tags: Vec<String>,
}
```

Extend `GetQuery` (for single-secret `get_one`):

```rust
#[derive(Deserialize)]
struct GetQuery {
    path: String,
    #[serde(default)]
    include_tags: bool,
}
```

- [ ] **Step 3: Update `get_one` and `list` handlers**

Find `get_one`:

```rust
async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(s.storage.get_secret(&project, &env, &path, &name)?)))
}
```

Change to:

```rust
async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(
        s.storage
            .get_secret(&project, &env, &path, &name, q.include_tags)?,
    )))
}
```

Find `list`:

```rust
async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretsResponse {
        secrets: s
            .storage
            .list_secrets(&project, &env, &path, q.recursive)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}
```

Change the extractor to `ExtraQuery` and wire all params:

```rust
async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretsResponse {
        secrets: s
            .storage
            .list_secrets(&project, &env, &path, q.recursive, q.include_tags, &q.tags)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}
```

Update `to_dto`. Find it:

```rust
fn to_dto(s: cryptal_core::SecretWithValue) -> SecretWithValueDto {
    SecretWithValueDto {
        id: s.id,
        folder_id: s.folder_id,
        path: s.path,
        name: s.name,
        value: s.value,
        current_version: s.current_version,
        created_at: s.created_at,
        updated_at: s.updated_at,
    }
}
```

Change to pass tags through:

```rust
fn to_dto(s: cryptal_core::SecretWithValue) -> SecretWithValueDto {
    SecretWithValueDto {
        id: s.id,
        folder_id: s.folder_id,
        path: s.path,
        name: s.name,
        value: s.value,
        current_version: s.current_version,
        created_at: s.created_at,
        updated_at: s.updated_at,
        tags: s
            .tags
            .into_iter()
            .map(|t| cryptal_proto::TagDto {
                id: t.id,
                project_id: t.project_id,
                slug: t.slug,
                color: t.color,
            })
            .collect(),
    }
}
```

- [ ] **Step 4: Update any other in-daemon callers of `get_secret`**

`put_one` and `restore_version` re-read via `get_secret(&project, &env, &path, &name)` after writing. Task 2 already updated them to pass `false` for `include_tags`. Confirm those calls now read e.g.:

```rust
    let full = s.storage.get_secret(&project, &env, &path, &req.name, false)?;
```

No further change needed in this task.

- [ ] **Step 5: Add attach/detach route + handlers**

Extend `router()`. Current end of the function returns `.route(.../restore, post(restore_version))`. Add two more routes after `restore`:

```rust
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}",
            put(attach_tag).delete(detach_tag),
        )
```

Add the two handlers at the bottom of the file:

```rust
async fn attach_tag(
    State(s): State<AppState>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .attach_tag(&project, &env, &path, &name, &tag)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn detach_tag(
    State(s): State<AppState>,
    Path((project, env, name, tag)): Path<(String, String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage
        .detach_tag(&project, &env, &path, &name, &tag)?;
    Ok(StatusCode::NO_CONTENT)
}
```

- [ ] **Step 6: Build, expect green**

```bash
~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -5
```
Expected: Finished. No new warnings.

- [ ] **Step 7: Smoke test**

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rm -f /tmp/cryptal-1c2.sock /tmp/cryptal-1c2.lock
rm -rf /tmp/cryptal-1c2-data
CRYPTAL_SOCKET=/tmp/cryptal-1c2.sock \
  cargo run -p cryptal-daemon --quiet -- \
  --data-dir /tmp/cryptal-1c2-data --socket /tmp/cryptal-1c2.sock &
DAEMON=$!
until [ -S /tmp/cryptal-1c2.sock ]; do sleep 0.2; done

curl -s --unix-socket /tmp/cryptal-1c2.sock -H "Content-Type: application/json" \
  -d '{"slug":"myapp","name":"My App"}' http://localhost/v1/projects > /dev/null
curl -s --unix-socket /tmp/cryptal-1c2.sock -X POST -H "Content-Type: application/json" \
  -d '{"parent_path":"/","name":"db"}' \
  http://localhost/v1/projects/myapp/environments/dev/folders > /dev/null
curl -s --unix-socket /tmp/cryptal-1c2.sock -X PUT -H "Content-Type: application/json" \
  -d '{"path":"/db","name":"host","value":"localhost"}' \
  http://localhost/v1/projects/myapp/environments/dev/secrets > /dev/null

echo "---create tag db with color---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"slug":"db","color":"#3aa"}' \
  http://localhost/v1/projects/myapp/tags

echo "---list tags---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock \
  http://localhost/v1/projects/myapp/tags

echo "---invalid color rejected---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"slug":"bad","color":"red"}' \
  http://localhost/v1/projects/myapp/tags

echo "---attach (204)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock -X PUT \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/tags/db?path=/db"

echo "---get secret with include_tags=true---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host?path=/db&include_tags=true"

echo "---create tag prod, attach, then list with tag=db&tag=prod---"
curl -s --unix-socket /tmp/cryptal-1c2.sock -X POST -H "Content-Type: application/json" \
  -d '{"slug":"prod"}' http://localhost/v1/projects/myapp/tags > /dev/null
curl -s --unix-socket /tmp/cryptal-1c2.sock -X PUT \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/tags/prod?path=/db" > /dev/null
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets?path=/&recursive=true&include_tags=true&tag=db&tag=prod"

echo "---detach (204)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock -X DELETE \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/tags/db?path=/db"

echo "---delete tag db---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c2.sock -X DELETE \
  http://localhost/v1/projects/myapp/tags/db

kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
rm -f /tmp/cryptal-1c2.sock /tmp/cryptal-1c2.lock
rm -rf /tmp/cryptal-1c2-data
```

Expected:
- create tag db: HTTP=200 with TagDto
- list tags: HTTP=200 with `{tags: [...]}`
- invalid color: HTTP=400 with Problem+JSON detail
- attach: HTTP=204 (empty body)
- get with include_tags=true: HTTP=200, returned dto has `tags: [{slug:"db",...}]`
- list with both tags: HTTP=200, returns the secret with both tags populated
- detach: HTTP=204
- delete tag: HTTP=204

- [ ] **Step 8: Commit (bundles Task 7 + Task 8)**

```bash
git add crates/cryptal-daemon
git commit -m "feat(daemon): add tag routes, attach/detach, tag-aware secret reads"
```

---

## Task 9: Client extensions

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`
- Modify: existing client test files (call sites)

- [ ] **Step 1: Extend proto imports + add 7 new methods**

Extend the `use cryptal_proto::{...}` block to include `CreateTagRequest, ListTagsResponse, TagDto, UpdateTagRequest`.

Update `get_secret` and `list_secrets` signatures. Current:

```rust
    pub async fn get_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}"),
        )
        .await
    }

    pub async fn list_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
    ) -> Result<ListSecretsResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets?path={escaped}&recursive={recursive}"
            ),
        )
        .await
    }
```

Change to:

```rust
    pub async fn get_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&include_tags={include_tags}"
            ),
        )
        .await
    }

    pub async fn list_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: &[String],
    ) -> Result<ListSecretsResponse> {
        let escaped = urlencoding::encode(path);
        let mut url = format!(
            "/v1/projects/{project}/environments/{env}/secrets?path={escaped}&recursive={recursive}&include_tags={include_tags}"
        );
        for tag in tags {
            url.push_str(&format!("&tag={}", urlencoding::encode(tag)));
        }
        self.send_empty(Method::GET, &url).await
    }
```

Append the seven new tag methods to the `impl Client` block:

```rust
    pub async fn create_tag(
        &self,
        project: &str,
        slug: &str,
        color: Option<&str>,
    ) -> Result<TagDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/tags"),
            &CreateTagRequest {
                slug: slug.into(),
                color: color.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn get_tag(&self, project: &str, slug: &str) -> Result<TagDto> {
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/tags/{slug}"),
        )
        .await
    }

    pub async fn list_tags(&self, project: &str) -> Result<ListTagsResponse> {
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/tags"),
        )
        .await
    }

    pub async fn update_tag(
        &self,
        project: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> Result<TagDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/tags/{slug}"),
            &UpdateTagRequest {
                new_slug: new_slug.map(|s| s.to_string()),
                new_color: new_color.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_tag(&self, project: &str, slug: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/tags/{slug}"),
            )
            .await?;
        Ok(())
    }

    pub async fn attach_tag(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::PUT,
                &format!(
                    "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path={escaped}"
                ),
            )
            .await?;
        Ok(())
    }

    pub async fn detach_tag(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!(
                    "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path={escaped}"
                ),
            )
            .await?;
        Ok(())
    }
```

- [ ] **Step 2: Update in-tree client test callers**

`crates/cryptal-client/tests/e2e_secrets.rs` and `crates/cryptal-client/tests/e2e_versions.rs` both call `get_secret(...)` and/or `list_secrets(...)`. Enumerate via grep:

```bash
grep -rn "\.get_secret\|\.list_secrets" crates/cryptal-client/tests/
```

For each `get_secret(...)`, append `, false`.
For each `list_secrets(..., recursive)`, append `, false, &[]`.

- [ ] **Step 3: Build + run client tests**

```bash
~/.cargo/bin/cargo test -p cryptal-client 2>&1 | grep "test result:"
```
Expected: 3 passed (existing e2e_projects + e2e_secrets + e2e_versions still green).

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client/src/lib.rs \
        crates/cryptal-client/tests/e2e_secrets.rs \
        crates/cryptal-client/tests/e2e_versions.rs
git commit -m "feat(client): add tag CRUD + attach/detach, extend get/list with tag params"
```

---

## Task 10: Rust E2E `tests/e2e_tags.rs`

**Files:**
- Create: `crates/cryptal-client/tests/e2e_tags.rs`

- [ ] **Step 1: Write test**

```rust
use assert_cmd::cargo::CommandCargoExt;
use cryptal_client::Client;
use std::{process::Command, time::Duration};
use tempfile::tempdir;

async fn wait_for_socket(path: &std::path::Path) {
    for _ in 0..50 {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon socket never appeared at {}", path.display());
}

#[tokio::test]
async fn full_tag_lifecycle() {
    let dir = tempdir().unwrap();
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let sock = sock_dir.path().join("c.sock");
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();

    let rk_b64 = cryptal_core::crypto::Key32::random().to_base64();

    let mut child = Command::cargo_bin("cryptal-daemon")
        .unwrap()
        .env("CRYPTAL_ROOT_KEY", &rk_b64)
        .arg("--data-dir")
        .arg(&data)
        .arg("--socket")
        .arg(&sock)
        .spawn()
        .unwrap();

    wait_for_socket(&sock).await;
    let client = Client::unix(&sock);

    // Setup
    client.create_project("myapp", "My App").await.unwrap();
    client.create_folder("myapp", "dev", "/", "db").await.unwrap();
    client.put_secret("myapp", "dev", "/db", "host", "localhost", None).await.unwrap();

    // Tag CRUD
    let t = client.create_tag("myapp", "db", Some("#3aa")).await.unwrap();
    assert_eq!(t.slug, "db");
    assert_eq!(t.color.as_deref(), Some("#3aa"));

    let listed = client.list_tags("myapp").await.unwrap();
    assert_eq!(listed.tags.len(), 1);

    // Attach
    client.attach_tag("myapp", "dev", "/db", "host", "db").await.unwrap();

    // get_secret include_tags=true returns the tag
    let with_tags = client.get_secret("myapp", "dev", "/db", "host", true).await.unwrap();
    assert_eq!(with_tags.tags.len(), 1);
    assert_eq!(with_tags.tags[0].slug, "db");

    // get_secret default include_tags=false returns empty
    let plain = client.get_secret("myapp", "dev", "/db", "host", false).await.unwrap();
    assert!(plain.tags.is_empty());

    // list_secrets filter by tag finds it
    let filtered = client
        .list_secrets("myapp", "dev", "/", true, false, &["db".to_string()])
        .await
        .unwrap();
    assert_eq!(filtered.secrets.len(), 1);

    // Detach + verify
    client.detach_tag("myapp", "dev", "/db", "host", "db").await.unwrap();
    let after = client.get_secret("myapp", "dev", "/db", "host", true).await.unwrap();
    assert!(after.tags.is_empty());

    // Delete tag
    client.delete_tag("myapp", "db").await.unwrap();

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 2: Run, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_tags 2>&1 | tail -10
```
Expected: 1 passed.

Full client suite:
```bash
~/.cargo/bin/cargo test -p cryptal-client 2>&1 | grep "test result:"
```
Expected: 4 passed (e2e_projects + e2e_secrets + e2e_versions + e2e_tags).

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-client/tests/e2e_tags.rs
git commit -m "test(client): add E2E tag lifecycle test"
```

---

## Task 11: PyO3 bindings + Python SDK + Python E2E

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`
- Modify: `python/cryptal/__init__.py`
- Create: `tests/python/test_tags_e2e.py`

- [ ] **Step 1: Extend `get_secret` and `list_secrets` PyO3 methods**

Find the existing `get_secret` PyO3 method in `crates/cryptal-py/src/lib.rs`. Add `include_tags` param + `#[pyo3(signature = ...)]`:

```rust
    #[pyo3(signature = (project, env, path, name, include_tags=false))]
    fn get_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.get_secret(&project, &env, &path, &name, include_tags).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }
```

Find `list_secrets` PyO3 method. Extend:

```rust
    #[pyo3(signature = (project, env, path, recursive=false, include_tags=false, tags=None))]
    fn list_secrets(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: Option<Vec<String>>,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let tags_vec = tags.unwrap_or_default();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_secrets(&project, &env, &path, recursive, include_tags, &tags_vec).await
                })
            })
            .map_err(map_err)?;
        resp.secrets.iter().map(|s| secret_value_dto_to_dict(py, s)).collect()
    }
```

- [ ] **Step 2: Add 7 new PyO3 methods**

Append inside the `#[pymethods] impl Client` block (before its closing `}`):

```rust
    #[pyo3(signature = (project, slug, color=None))]
    fn create_tag(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        color: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let color = color.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.create_tag(&project, &slug, color.as_deref()).await
                })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn get_tag(&self, py: Python<'_>, project: &str, slug: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.get_tag(&project, &slug).await
                })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn list_tags(&self, py: Python<'_>, project: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_tags(&project).await
                })
            })
            .map_err(map_err)?;
        resp.tags.iter().map(|t| tag_dto_to_dict(py, t)).collect()
    }

    #[pyo3(signature = (project, slug, new_slug=None, new_color=None))]
    fn update_tag(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let new_slug = new_slug.map(|s| s.to_string());
        let new_color = new_color.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_tag(&project, &slug, new_slug.as_deref(), new_color.as_deref()).await
                })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn delete_tag(&self, py: Python<'_>, project: &str, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        py.allow_threads(|| {
            self.runtime.block_on(async move {
                c.delete_tag(&project, &slug).await
            })
        })
        .map_err(map_err)
    }

    fn attach_tag(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let tag = tag.to_string();
        py.allow_threads(|| {
            self.runtime.block_on(async move {
                c.attach_tag(&project, &env, &path, &name, &tag).await
            })
        })
        .map_err(map_err)
    }

    fn detach_tag(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let tag = tag.to_string();
        py.allow_threads(|| {
            self.runtime.block_on(async move {
                c.detach_tag(&project, &env, &path, &name, &tag).await
            })
        })
        .map_err(map_err)
    }
```

- [ ] **Step 3: Add `tag_dto_to_dict` + extend `secret_value_dto_to_dict`**

Find the existing `secret_value_dto_to_dict` function at module scope:

```rust
fn secret_value_dto_to_dict(
    py: Python<'_>,
    s: &cryptal_proto::SecretWithValueDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &s.id)?;
    dict.set_item("folder_id", &s.folder_id)?;
    dict.set_item("path", &s.path)?;
    dict.set_item("name", &s.name)?;
    dict.set_item("value", &s.value)?;
    dict.set_item("current_version", s.current_version)?;
    dict.set_item("created_at", s.created_at)?;
    dict.set_item("updated_at", s.updated_at)?;
    Ok(dict.into())
}
```

Add `tags` key at the end of the dict (before `Ok(dict.into())`):

```rust
    let tags: Vec<Py<PyDict>> = s
        .tags
        .iter()
        .map(|t| tag_dto_to_dict(py, t))
        .collect::<PyResult<Vec<_>>>()?;
    dict.set_item("tags", tags)?;
```

Append the new converter at module scope:

```rust
fn tag_dto_to_dict(py: Python<'_>, t: &cryptal_proto::TagDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &t.id)?;
    dict.set_item("project_id", &t.project_id)?;
    dict.set_item("slug", &t.slug)?;
    dict.set_item("color", &t.color)?;
    Ok(dict.into())
}
```

- [ ] **Step 4: Update `python/cryptal/__init__.py`**

Add `TagsAPI` class. Find `SecretsAPI` class. Before or after it, add:

```python
class TagsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        slug: str,
        *,
        color: str | None = None,
    ) -> dict[str, Any]:
        return self.native.create_tag(project, slug, color)

    def get(self, project: str, slug: str) -> dict[str, Any]:
        return self.native.get_tag(project, slug)

    def list(self, project: str) -> list[dict[str, Any]]:
        return self.native.list_tags(project)

    def update(
        self,
        project: str,
        slug: str,
        *,
        new_slug: str | None = None,
        new_color: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_tag(project, slug, new_slug, new_color)

    def delete(self, project: str, slug: str) -> None:
        self.native.delete_tag(project, slug)

    def attach(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        tag: str,
    ) -> None:
        self.native.attach_tag(project, env, path, name, tag)

    def detach(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        tag: str,
    ) -> None:
        self.native.detach_tag(project, env, path, name, tag)
```

Update `SecretsAPI.get` and `SecretsAPI.list`:

```python
    def get(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        include_tags: bool = False,
    ) -> dict[str, Any]:
        return self.native.get_secret(project, env, path, name, include_tags)

    def list(
        self,
        project: str,
        env: str,
        *,
        path: str = "/",
        recursive: bool = False,
        include_tags: bool = False,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        return self.native.list_secrets(project, env, path, recursive, include_tags, tags)
```

Update `Client.__init__` to attach `TagsAPI`:

```python
class Client:
    def __init__(self, *, socket: str | Path | None = None, auto_spawn: bool = True) -> None:
        # ...existing socket resolution unchanged...
        self.native = NativeClient(socket_path)
        self.projects = ProjectsAPI(self.native)
        self.environments = EnvironmentsAPI(self.native)
        self.folders = FoldersAPI(self.native)
        self.secrets = SecretsAPI(self.native)
        self.tags = TagsAPI(self.native)
```

- [ ] **Step 5: Create Python E2E tests**

Create `tests/python/test_tags_e2e.py`:

```python
import pytest


def test_tag_crud_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    t = c.tags.create("myapp", "db", color="#3aa")
    assert t["slug"] == "db"
    assert t["color"] == "#3aa"

    listed = c.tags.list("myapp")
    assert len(listed) == 1

    renamed = c.tags.update("myapp", "db", new_slug="database", new_color="#ffffff")
    assert renamed["slug"] == "database"
    assert renamed["color"] == "#ffffff"

    c.tags.delete("myapp", "database")
    with pytest.raises(KeyError):
        c.tags.get("myapp", "database")


def test_attach_get_with_include_tags(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")

    with_tags = c.secrets.get(
        "myapp", "dev", path="/db", name="host", include_tags=True
    )
    assert len(with_tags["tags"]) == 1
    assert with_tags["tags"][0]["slug"] == "db"

    plain = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert plain["tags"] == []


def test_detach_then_get_tags_empty(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.detach("myapp", "dev", path="/db", name="host", tag="db")
    s = c.secrets.get("myapp", "dev", path="/db", name="host", include_tags=True)
    assert s["tags"] == []


def test_list_filter_by_tag_and_match(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="h")
    c.secrets.put("myapp", "dev", path="/db", name="user", value="u")
    c.tags.create("myapp", "db")
    c.tags.create("myapp", "prod")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.attach("myapp", "dev", path="/db", name="user", tag="db")
    c.tags.attach("myapp", "dev", path="/db", name="user", tag="prod")

    only_user = c.secrets.list(
        "myapp", "dev", path="/", recursive=True, tags=["db", "prod"]
    )
    names = [s["name"] for s in only_user]
    assert names == ["user"]


def test_delete_tag_cascades(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="h")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.delete("myapp", "db")
    s = c.secrets.get("myapp", "dev", path="/db", name="host", include_tags=True)
    assert s["tags"] == []


def test_duplicate_tag_value_error(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.tags.create("myapp", "db")
    with pytest.raises(ValueError):
        c.tags.create("myapp", "db")


def test_invalid_color_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.tags.create("myapp", "db", color="red")
```

- [ ] **Step 6: Bundle + rebuild + pytest**

```bash
cd /Users/wassim/My_Projects/cryptal
. .venv/bin/activate
export PATH="$HOME/.cargo/bin:$PATH"
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v 2>&1 | tail -30
```

Expected: 24 (1.C) + 7 new tag tests = **31 passed**.

Cleanup any stray daemon:
```bash
pkill -f "cryptal-daemon" || true
rm -f /tmp/cryptal-$(id -u).sock
```

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-py/src/lib.rs \
        python/cryptal/__init__.py \
        tests/python/test_tags_e2e.py
git commit -m "feat(py): add Tag bindings + TagsAPI + Python E2E"
```

---

## Task 12: Final verify + full PR review pass + tag

- [ ] **Step 1: Cargo full suite**

```bash
~/.cargo/bin/cargo test --workspace --exclude cryptal-py 2>&1 | grep "test result:"
```
Expected: every line `ok.`. New cumulative: 1.C's ~67 + ~14 tag tests + 1 e2e_tags = ~82.

- [ ] **Step 2: Clippy strict**

```bash
~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings 2>&1 | tail -10
```
Expected: Finished. If warnings, fix them inline before continuing.

- [ ] **Step 3: Rustfmt**

```bash
~/.cargo/bin/cargo fmt --check
```
Expected: no diff. If diff: `cargo fmt --all`, commit the result as `chore: apply rustfmt for phase-1c2`.

- [ ] **Step 4: Python E2E**

```bash
. .venv/bin/activate
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```
Expected: 31 passed.

- [ ] **Step 5: Full PR commit-by-commit review pass**

Walk every commit in `main..phase-1c2`. For each:
- Read `git show <sha>`.
- Verify: correctness, security (AAD binding unchanged in this phase, but tag SQL is new — check for LIKE wildcards / injection / unparameterized values), Debug-redaction on plaintext-bearing structs (`SecretWithValue` and `SecretWithValueDto` both got `tags` field added — confirm their manual Debug impls render `tags` safely), transaction boundaries on attach/detach, error message disclosure on tag NotFound paths.
- Tier findings: must-fix / should-fix / note.
- Fix must-fix items before opening the PR.

(Project rule: `memory/feedback_phase_review_before_pr.md`.)

- [ ] **Step 6: Tag**

```bash
git tag phase-1c2-done
```

- [ ] **Step 7: Push + open PR**

```bash
git push -u origin phase-1c2
git push origin phase-1c2-done
gh pr create --base main --head phase-1c2 --title "Phase 1.C2: tags" --body "..."
```

(Body summarizes the work and lists the test plan, same shape as 1.B / 1.C PR descriptions.)

---

## Self-review notes (internal)

- **Spec coverage:**
  - Tag CRUD → T3
  - Attach/detach idempotency → T4
  - Color validation → T3 (`valid_colors_accepted` + `invalid_colors_rejected` tests)
  - FK cascade → T4 (`delete_tag_cascades_secret_tag`)
  - `include_tags=true` on get/list → T5
  - AND filter → T5 (`list_secrets_filter_tags_and_match`)
  - 404 contracts → T3 + T4
  - 409 on duplicate → T3
  - Daemon routes → T7+T8
  - `axum-extra` dep → T7
  - Client API → T9
  - Rust E2E → T10
  - PyO3 + Python SDK + Python E2E → T11
  - Final verification + review pass → T12

- **Placeholder scan:** no TBD/TODO. T5 has a "simplify if you can" implementer note on the query builder — acceptable, the test contract is precise.

- **Type consistency:**
  - `Tag { id, project_id, slug, color: Option<String> }` matches across domain, proto, dict converter.
  - `include_tags: bool` consistent in storage / daemon / client / pyo3 / python signatures.
  - `filter_tags: &[String]` in storage, `tags: &[String]` in client, `tags: list[str] | None` in python — all map to the same wire-level repeated `?tag=` query.
  - `attach_tag(project, env, path, secret_name, tag_slug)` consistent across layers.

- **Branching:** assumes you start on `phase-1c2` (already cut from `main`).
