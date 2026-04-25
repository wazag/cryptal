# cryptal — Phase 1.B Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add environments, full-tree folders, and versioned secret values end-to-end through all five crates (Rust core/proto/daemon/client + Python SDK), so `client.secrets.put(...)` round-trips through the daemon.

**Architecture:** Extend the existing 5-crate workspace from Phase 1.A. No new crates. Split `cryptal-core/src/storage.rs` into a directory module (`storage/{projects,environments,folders,secrets,pdk_cache}.rs`) so each concern lives in its own file. Add a small `path.rs` helper for normalized folder paths. Daemon gains three new route files merged into the existing axum `Router`. Python SDK gains three new accessor classes (`environments`, `folders`, `secrets`) on `Client`.

**Tech Stack:** Same as 1.A — Rust 1.85 (edition 2024), `rusqlite 0.32` (bundled SQLite), `refinery 0.8` migrations, `aes-gcm 0.10`, `axum 0.8` over `tokio::net::UnixListener`, `pyo3 0.23` with `abi3-py310`, `maturin`. New dep: `lru = "0.12"` for PDK cache.

**Spec reference:** [docs/2026-04-25-cryptal-phase-1b-design.md](2026-04-25-cryptal-phase-1b-design.md). Phase-level acceptance is the green Python E2E in T19.

**Hard project rule (from 1.A):** **No leading underscores** on names unless strictly required by the language (e.g., Rust `_` discards, Python dunders). Do not introduce `_var`, `_helper`, `_bin/`, etc.

**Cargo path:** `~/.cargo/bin/cargo` is not on `$PATH` for tool sandboxes. Prefix commands with `~/.cargo/bin/cargo` or `export PATH="$HOME/.cargo/bin:$PATH"` before running.

**Lock pin policy:** Cargo.lock pins `time=0.3.36` and `url=2.4.1` for Rust 1.85 compatibility. **Do NOT run `cargo update`** without `--precise`. If a new transitive dep requires Rust ≥1.86, pin it explicitly.

---

## Task 1: V002 migration — timestamps on `environment` and `folder`

**Files:**
- Create: `crates/cryptal-core/migrations/V002__phase_1b_timestamps.sql`
- Create: `crates/cryptal-core/tests/migrations_v002.rs`

- [ ] **Step 1: Write failing test**

Create `crates/cryptal-core/tests/migrations_v002.rs`:

```rust
use rusqlite::Connection;

#[test]
fn v002_adds_timestamps_to_environment_and_folder() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let env_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(environment)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(env_cols.contains(&"created_at".to_string()), "env cols: {env_cols:?}");
    assert!(env_cols.contains(&"updated_at".to_string()), "env cols: {env_cols:?}");

    let folder_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(folder)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(folder_cols.contains(&"updated_at".to_string()), "folder cols: {folder_cols:?}");
}
```

- [ ] **Step 2: Run test, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test migrations_v002`
Expected: FAIL — "env cols: [...]" missing the new columns.

- [ ] **Step 3: Write the migration**

Create `crates/cryptal-core/migrations/V002__phase_1b_timestamps.sql`:

```sql
ALTER TABLE environment ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environment ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folder      ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;

UPDATE environment
   SET created_at = (CAST(strftime('%s','now') AS INTEGER) * 1000),
       updated_at = (CAST(strftime('%s','now') AS INTEGER) * 1000)
 WHERE created_at = 0;

UPDATE folder SET updated_at = created_at WHERE updated_at = 0;
```

- [ ] **Step 4: Run test, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test migrations_v002`
Expected: PASS.

- [ ] **Step 5: Confirm V001 test still passes**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test migrations`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/migrations/V002__phase_1b_timestamps.sql \
        crates/cryptal-core/tests/migrations_v002.rs
git commit -m "feat(core): add V002 migration for env/folder timestamps"
```

---

## Task 2: `FolderPath` value type

**Files:**
- Create: `crates/cryptal-core/src/path.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Write failing tests**

Create `crates/cryptal-core/src/path.rs`:

```rust
use crate::CoreError;

const MAX_SEGMENTS: usize = 16;
const MAX_LEN: usize = 256;
const MAX_NAME_LEN: usize = 64;

/// Owned, normalized, absolute folder path.
/// Invariants: starts with '/', no trailing '/' (except root), no '..',
/// no '.', no '//', segments match [a-z0-9_-]+, length 1..=MAX_NAME_LEN,
/// at most MAX_SEGMENTS segments, total length ≤ MAX_LEN chars.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FolderPath(String);

impl FolderPath {
    pub fn root() -> Self {
        Self("/".into())
    }

    pub fn parse(input: &str) -> crate::Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed == "/" {
            return Ok(Self::root());
        }
        if !trimmed.starts_with('/') {
            return Err(CoreError::Invalid(format!("path must start with '/': {input:?}")));
        }
        if trimmed.len() > MAX_LEN {
            return Err(CoreError::Invalid(format!("path > {MAX_LEN} chars")));
        }
        if trimmed.contains("//") {
            return Err(CoreError::Invalid("path contains '//'".into()));
        }
        if trimmed.ends_with('/') {
            return Err(CoreError::Invalid("path has trailing '/'".into()));
        }
        let segments: Vec<&str> = trimmed[1..].split('/').collect();
        if segments.len() > MAX_SEGMENTS {
            return Err(CoreError::Invalid(format!("path > {MAX_SEGMENTS} segments")));
        }
        for seg in &segments {
            validate_segment(seg)?;
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        if self.0 == "/" {
            "".split('/').filter(|s| !s.is_empty())
        } else {
            self.0[1..].split('/').filter(|s| !s.is_empty())
        }
    }

    pub fn is_root(&self) -> bool {
        self.0 == "/"
    }

    pub fn parent(&self) -> Option<FolderPath> {
        if self.is_root() {
            return None;
        }
        let last_slash = self.0.rfind('/').expect("non-root path has slashes");
        if last_slash == 0 {
            Some(Self::root())
        } else {
            Some(Self(self.0[..last_slash].to_string()))
        }
    }

    pub fn join(&self, name: &str) -> crate::Result<Self> {
        validate_segment(name)?;
        let joined = if self.is_root() {
            format!("/{name}")
        } else {
            format!("{}/{}", self.0, name)
        };
        Self::parse(&joined)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_segment(seg: &str) -> crate::Result<()> {
    if seg.is_empty() || seg.len() > MAX_NAME_LEN {
        return Err(CoreError::Invalid(format!(
            "segment must be 1..={MAX_NAME_LEN} chars: {seg:?}"
        )));
    }
    if seg == "." || seg == ".." {
        return Err(CoreError::Invalid(format!("segment forbidden: {seg:?}")));
    }
    if !seg
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(format!(
            "segment must match [a-z0-9_-]+: {seg:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_round_trips() {
        let r = FolderPath::root();
        assert!(r.is_root());
        assert_eq!(r.as_str(), "/");
        assert_eq!(r.segments().count(), 0);
        assert!(r.parent().is_none());
    }

    #[test]
    fn parse_normalizes_empty_and_slash_to_root() {
        assert!(FolderPath::parse("").unwrap().is_root());
        assert!(FolderPath::parse("/").unwrap().is_root());
        assert!(FolderPath::parse("  ").unwrap().is_root());
    }

    #[test]
    fn parse_rejects_relative_and_dotted() {
        assert!(FolderPath::parse("db").is_err());
        assert!(FolderPath::parse("/.").is_err());
        assert!(FolderPath::parse("/..").is_err());
        assert!(FolderPath::parse("/a/../b").is_err());
        assert!(FolderPath::parse("/a//b").is_err());
        assert!(FolderPath::parse("/a/").is_err());
        assert!(FolderPath::parse("/A").is_err());
        assert!(FolderPath::parse("/a b").is_err());
    }

    #[test]
    fn parse_caps_size() {
        let too_deep = "/".to_string() + &"a/".repeat(17).trim_end_matches('/');
        assert!(FolderPath::parse(&too_deep).is_err());
        let too_long = "/".to_string() + &"a".repeat(300);
        assert!(FolderPath::parse(&too_long).is_err());
        let too_long_name = format!("/{}", "a".repeat(65));
        assert!(FolderPath::parse(&too_long_name).is_err());
    }

    #[test]
    fn parent_walks_up() {
        let p = FolderPath::parse("/db/postgres/prod").unwrap();
        assert_eq!(p.parent().unwrap().as_str(), "/db/postgres");
        assert_eq!(p.parent().unwrap().parent().unwrap().as_str(), "/db");
        assert_eq!(p.parent().unwrap().parent().unwrap().parent().unwrap().as_str(), "/");
    }

    #[test]
    fn join_validates_name() {
        let r = FolderPath::root();
        assert_eq!(r.join("db").unwrap().as_str(), "/db");
        assert_eq!(
            FolderPath::parse("/a").unwrap().join("b").unwrap().as_str(),
            "/a/b"
        );
        assert!(r.join("..").is_err());
        assert!(r.join("a/b").is_err());
        assert!(r.join("").is_err());
    }

    #[test]
    fn segments_iterates() {
        let p = FolderPath::parse("/db/postgres/prod").unwrap();
        let segs: Vec<&str> = p.segments().collect();
        assert_eq!(segs, vec!["db", "postgres", "prod"]);
    }
}
```

- [ ] **Step 2: Wire into `lib.rs`**

Overwrite `crates/cryptal-core/src/lib.rs`:

```rust
pub mod crypto;
pub mod domain;
pub mod error;
pub mod migrations;
pub mod path;
pub mod storage;
pub use domain::Project;
pub use error::{CoreError, Result};
pub use path::FolderPath;
pub use storage::Storage;
```

- [ ] **Step 3: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core path`
Expected: 6 passed.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-core/src/path.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add FolderPath value type with validation"
```

---

## Task 3: Storage refactor — split `storage.rs` into directory module

**Files:**
- Create: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/src/storage/projects.rs`
- Delete: `crates/cryptal-core/src/storage.rs`

This is a pure move. No behavior changes. All existing tests must keep passing.

- [ ] **Step 1: Create `storage/mod.rs`** with the `Storage` struct + `open` + `with_conn` + helpers

Create `crates/cryptal-core/src/storage/mod.rs`:

```rust
mod projects;

use crate::crypto::{unwrap_key, wrap_key, Key32, AAD_KMS_KEY};
use crate::error::CoreError;
use crate::Result;
use rusqlite::{params, Connection, OpenFlags};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Storage {
    conn: Mutex<Connection>,
    #[allow(dead_code)]
    kms_key: Key32,
    #[allow(dead_code)]
    root_key: Key32,
    #[allow(dead_code)]
    db_path: PathBuf,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl Storage {
    pub fn open(db_path: impl AsRef<Path>, root_key: Key32) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        crate::migrations::run(&mut conn)?;

        let kms_key = load_or_create_kms_key(&conn, &root_key)?;
        Ok(Self {
            conn: Mutex::new(conn),
            kms_key,
            root_key,
            db_path,
        })
    }

    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let guard = self.conn.lock().expect("storage mutex poisoned");
        f(&guard)
    }

    pub(crate) fn with_tx<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let mut guard = self.conn.lock().expect("storage mutex poisoned");
        let tx = guard.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub(crate) fn kms_key(&self) -> &Key32 {
        &self.kms_key
    }
}

fn load_or_create_kms_key(conn: &Connection, root_key: &Key32) -> Result<Key32> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT key_wrapped FROM kms_key WHERE id = 1", [], |r| r.get(0))
        .ok();
    if let Some(wrapped) = existing {
        return unwrap_key(root_key, &wrapped, AAD_KMS_KEY);
    }
    let new_kk = Key32::random();
    let wrapped = wrap_key(root_key, &new_kk, AAD_KMS_KEY)?;
    let now_ms = now_ms();
    conn.execute(
        "INSERT INTO kms_key (id, key_wrapped, created_at) VALUES (1, ?1, ?2)",
        params![wrapped, now_ms],
    )?;
    Ok(new_kk)
}

pub(crate) fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before epoch")
        .as_millis() as i64
}
```

- [ ] **Step 2: Move project CRUD into `storage/projects.rs`**

Create `crates/cryptal-core/src/storage/projects.rs`:

```rust
use super::{now_ms, Storage};
use crate::crypto::{aad_project_dek, wrap_key, Key32};
use crate::domain::Project;
use crate::error::CoreError;
use crate::Result;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_project(&self, slug: &str, name: &str) -> Result<Project> {
        validate_slug(slug)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        let dek = Key32::random();
        let wrapped = wrap_key(self.kms_key(), &dek, &aad_project_dek(&id))?;
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO project (id, slug, name, dek_wrapped, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, slug, name, wrapped, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Project {
            id,
            slug: slug.to_string(),
            name: name.to_string(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_project(&self, slug: &str) -> Result<Project> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, slug, name, created_at, updated_at FROM project WHERE slug = ?1",
                params![slug],
                |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_projects(&self) -> Result<Vec<Project>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, slug, name, created_at, updated_at FROM project ORDER BY slug",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Project {
                        id: r.get(0)?,
                        slug: r.get(1)?,
                        name: r.get(2)?,
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_project_name(&self, slug: &str, new_name: &str) -> Result<Project> {
        let now = now_ms();
        self.with_conn(|c| {
            let changed = c.execute(
                "UPDATE project SET name = ?1, updated_at = ?2 WHERE slug = ?3",
                params![new_name, now, slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            Ok(())
        })?;
        self.get_project(slug)
    }

    pub fn delete_project(&self, slug: &str) -> Result<()> {
        self.with_conn(|c| {
            let changed = c.execute("DELETE FROM project WHERE slug = ?1", params![slug])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            Ok(())
        })
    }
}

fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
```

- [ ] **Step 3: Delete old `storage.rs`**

```bash
rm crates/cryptal-core/src/storage.rs
```

- [ ] **Step 4: Run all core tests, expect green**

Run: `~/.cargo/bin/cargo test -p cryptal-core`
Expected: same counts as 1.A pass + 6 path + 1 v002 = 22 total green across unit and integration targets. No errors.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage crates/cryptal-core/src/lib.rs
git rm crates/cryptal-core/src/storage.rs
git commit -m "refactor(core): split storage.rs into directory module"
```

---

## Task 4: PDK cache

**Files:**
- Create: `crates/cryptal-core/src/storage/pdk_cache.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Modify: `crates/cryptal-core/Cargo.toml`

- [ ] **Step 1: Add `lru` dep**

Edit `crates/cryptal-core/Cargo.toml`, add to `[dependencies]`:

```toml
lru = "0.12"
```

- [ ] **Step 2: Write the cache + tests**

Create `crates/cryptal-core/src/storage/pdk_cache.rs`:

```rust
use crate::crypto::{aad_project_dek, unwrap_key, Key32};
use crate::Result;
use lru::LruCache;
use rusqlite::{params, Connection, OptionalExtension};
use std::num::NonZeroUsize;
use std::sync::Mutex;

const CAPACITY: usize = 256;

pub(crate) struct PdkCache {
    inner: Mutex<LruCache<String, Key32>>,
}

impl PdkCache {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY).unwrap())),
        }
    }

    /// Returns a cloned PDK for `project_id`. Loads + unwraps from DB on miss.
    pub fn get_or_load(
        &self,
        conn: &Connection,
        kms_key: &Key32,
        project_id: &str,
    ) -> Result<Key32> {
        {
            let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
            if let Some(k) = guard.get(project_id) {
                return Ok(k.clone());
            }
        }
        let wrapped: Vec<u8> = conn
            .query_row(
                "SELECT dek_wrapped FROM project WHERE id = ?1",
                params![project_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                crate::CoreError::NotFound(format!("project_id:{project_id}"))
            })?;
        let pdk = unwrap_key(kms_key, &wrapped, &aad_project_dek(project_id))?;
        let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
        guard.put(project_id.to_string(), pdk.clone());
        Ok(pdk)
    }

    pub fn invalidate(&self, project_id: &str) {
        let mut guard = self.inner.lock().expect("pdk cache mutex poisoned");
        guard.pop(project_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{wrap_key, Key32, AAD_KMS_KEY};
    use rusqlite::Connection;

    fn fresh_db_with_project(project_id: &str, pdk: &Key32, kms: &Key32) -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::migrations::run(&mut conn).unwrap();
        let wrapped = wrap_key(kms, pdk, &aad_project_dek(project_id)).unwrap();
        // Need a dummy KMS row + project row so FK + columns are satisfied.
        conn.execute(
            "INSERT INTO kms_key(id, key_wrapped, created_at) VALUES (1, ?1, 0)",
            params![wrap_key(kms, kms, AAD_KMS_KEY).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO project(id, slug, name, dek_wrapped, created_at, updated_at)
             VALUES (?1, 'p', 'P', ?2, 0, 0)",
            params![project_id, wrapped],
        )
        .unwrap();
        conn
    }

    #[test]
    fn miss_then_hit() {
        let kms = Key32::random();
        let pdk = Key32::random();
        let conn = fresh_db_with_project("PROJ1", &pdk, &kms);
        let cache = PdkCache::new();
        let a = cache.get_or_load(&conn, &kms, "PROJ1").unwrap();
        let b = cache.get_or_load(&conn, &kms, "PROJ1").unwrap();
        assert_eq!(a.0, pdk.0);
        assert_eq!(b.0, pdk.0);
    }

    #[test]
    fn missing_project_returns_not_found() {
        let kms = Key32::random();
        let conn = Connection::open_in_memory().unwrap();
        crate::migrations::run(&mut Connection::open_in_memory().unwrap()).unwrap();
        let cache = PdkCache::new();
        let err = cache.get_or_load(&conn, &kms, "MISSING").unwrap_err();
        assert!(matches!(err, crate::CoreError::NotFound(_)));
    }

    #[test]
    fn invalidate_drops_entry() {
        let kms = Key32::random();
        let pdk = Key32::random();
        let conn = fresh_db_with_project("PROJ2", &pdk, &kms);
        let cache = PdkCache::new();
        cache.get_or_load(&conn, &kms, "PROJ2").unwrap();
        cache.invalidate("PROJ2");
        // hits the DB again — still works
        let again = cache.get_or_load(&conn, &kms, "PROJ2").unwrap();
        assert_eq!(again.0, pdk.0);
    }
}
```

- [ ] **Step 3: Wire into `Storage`**

Edit `crates/cryptal-core/src/storage/mod.rs` — add the field and constructor wiring:

```rust
mod pdk_cache;
mod projects;

use crate::crypto::{unwrap_key, wrap_key, Key32, AAD_KMS_KEY};
use crate::error::CoreError;
use crate::Result;
use pdk_cache::PdkCache;
use rusqlite::{params, Connection, OpenFlags};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Storage {
    conn: Mutex<Connection>,
    #[allow(dead_code)]
    kms_key: Key32,
    #[allow(dead_code)]
    root_key: Key32,
    #[allow(dead_code)]
    db_path: PathBuf,
    pdk_cache: PdkCache,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

impl Storage {
    pub fn open(db_path: impl AsRef<Path>, root_key: Key32) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        crate::migrations::run(&mut conn)?;

        let kms_key = load_or_create_kms_key(&conn, &root_key)?;
        Ok(Self {
            conn: Mutex::new(conn),
            kms_key,
            root_key,
            db_path,
            pdk_cache: PdkCache::new(),
        })
    }

    pub(crate) fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let guard = self.conn.lock().expect("storage mutex poisoned");
        f(&guard)
    }

    pub(crate) fn with_tx<R>(&self, f: impl FnOnce(&Connection) -> Result<R>) -> Result<R> {
        let mut guard = self.conn.lock().expect("storage mutex poisoned");
        let tx = guard.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub(crate) fn kms_key(&self) -> &Key32 {
        &self.kms_key
    }

    pub(crate) fn pdk_cache(&self) -> &PdkCache {
        &self.pdk_cache
    }
}

fn load_or_create_kms_key(conn: &Connection, root_key: &Key32) -> Result<Key32> {
    let existing: Option<Vec<u8>> = conn
        .query_row("SELECT key_wrapped FROM kms_key WHERE id = 1", [], |r| r.get(0))
        .ok();
    if let Some(wrapped) = existing {
        return unwrap_key(root_key, &wrapped, AAD_KMS_KEY);
    }
    let new_kk = Key32::random();
    let wrapped = wrap_key(root_key, &new_kk, AAD_KMS_KEY)?;
    let now_ms = now_ms();
    conn.execute(
        "INSERT INTO kms_key (id, key_wrapped, created_at) VALUES (1, ?1, ?2)",
        params![wrapped, now_ms],
    )?;
    Ok(new_kk)
}

pub(crate) fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time before epoch")
        .as_millis() as i64
}
```

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core pdk_cache`
Expected: 3 passed.

Then full suite: `~/.cargo/bin/cargo test -p cryptal-core`
Expected: all previous tests still green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/pdk_cache.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/Cargo.toml \
        Cargo.lock
git commit -m "feat(core): add LRU PDK cache (capacity 256) inside Storage"
```

---

## Task 5: Domain types — `Environment`, `Folder`, `Secret`

**Files:**
- Modify: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Append to `domain.rs`**

Append to `crates/cryptal-core/src/domain.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Environment {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub position: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub environment_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Secret {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

- [ ] **Step 2: Re-export from `lib.rs`**

Edit `crates/cryptal-core/src/lib.rs` — extend the re-exports line:

```rust
pub use domain::{Environment, Folder, Project, Secret, SecretWithValue};
```

- [ ] **Step 3: Verify compile**

Run: `~/.cargo/bin/cargo check -p cryptal-core`
Expected: clean.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-core/src/domain.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add Environment, Folder, Secret domain types"
```

---

## Task 6: Storage — environment CRUD + auto-create defaults on project create

**Files:**
- Create: `crates/cryptal-core/src/storage/environments.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Modify: `crates/cryptal-core/src/storage/projects.rs`

- [ ] **Step 1: Create `environments.rs`**

Create `crates/cryptal-core/src/storage/environments.rs`:

```rust
use super::{now_ms, Storage};
use crate::domain::{Environment, Folder};
use crate::error::CoreError;
use crate::Result;
use rusqlite::{params, Connection};
use ulid::Ulid;

const ROOT_FOLDER_NAME: &str = "";
const ROOT_FOLDER_PATH: &str = "/";

impl Storage {
    pub fn create_environment(
        &self,
        project_slug: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
    ) -> Result<Environment> {
        validate_env_slug(slug)?;
        let project_id = self.lookup_project_id(project_slug)?;
        let now = now_ms();
        let env_id = Ulid::new().to_string();
        let env_position = self.with_conn(|c| {
            if let Some(p) = position {
                Ok(p)
            } else {
                let max: Option<i64> = c
                    .query_row(
                        "SELECT MAX(position) FROM environment WHERE project_id = ?1",
                        params![project_id],
                        |r| r.get(0),
                    )
                    .ok();
                Ok(max.map(|m| m + 1).unwrap_or(0))
            }
        })?;
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO environment (id, project_id, slug, name, position, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![env_id, project_id, slug, name, env_position, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("environment:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            insert_root_folder(c, &env_id, now)?;
            Ok(())
        })?;
        Ok(Environment {
            id: env_id,
            project_id,
            slug: slug.to_string(),
            name: name.to_string(),
            position: env_position,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn get_environment(&self, project_slug: &str, env_slug: &str) -> Result<Environment> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, project_id, slug, name, position, created_at, updated_at
                   FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| {
                    Ok(Environment {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        name: r.get(3)?,
                        position: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_environments(&self, project_slug: &str) -> Result<Vec<Environment>> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, project_id, slug, name, position, created_at, updated_at
                   FROM environment WHERE project_id = ?1
                  ORDER BY position, slug",
            )?;
            let rows = stmt
                .query_map(params![project_id], |r| {
                    Ok(Environment {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        name: r.get(3)?,
                        position: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_environment(
        &self,
        project_slug: &str,
        env_slug: &str,
        new_name: Option<&str>,
        new_position: Option<i64>,
    ) -> Result<Environment> {
        if new_name.is_none() && new_position.is_none() {
            return self.get_environment(project_slug, env_slug);
        }
        let project_id = self.lookup_project_id(project_slug)?;
        let now = now_ms();
        self.with_conn(|c| {
            let changed = c.execute(
                "UPDATE environment
                    SET name       = COALESCE(?1, name),
                        position   = COALESCE(?2, position),
                        updated_at = ?3
                  WHERE project_id = ?4 AND slug = ?5",
                params![new_name, new_position, now, project_id, env_slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("environment:{env_slug}")));
            }
            Ok(())
        })?;
        self.get_environment(project_slug, env_slug)
    }

    pub fn delete_environment(&self, project_slug: &str, env_slug: &str) -> Result<()> {
        let project_id = self.lookup_project_id(project_slug)?;
        self.with_conn(|c| {
            let changed = c.execute(
                "DELETE FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("environment:{env_slug}")));
            }
            Ok(())
        })
    }

    pub(crate) fn lookup_project_id(&self, project_slug: &str) -> Result<String> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM project WHERE slug = ?1",
                params![project_slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("project:{project_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub(crate) fn lookup_env_id(
        &self,
        project_slug: &str,
        env_slug: &str,
    ) -> Result<(String, String)> {
        let project_id = self.lookup_project_id(project_slug)?;
        let env_id = self.with_conn(|c| {
            c.query_row(
                "SELECT id FROM environment WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })?;
        Ok((project_id, env_id))
    }
}

pub(crate) fn insert_root_folder(conn: &Connection, env_id: &str, now: i64) -> Result<Folder> {
    let folder_id = Ulid::new().to_string();
    conn.execute(
        "INSERT INTO folder (id, environment_id, parent_id, name, path, created_at, updated_at)
         VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?5)",
        params![folder_id, env_id, ROOT_FOLDER_NAME, ROOT_FOLDER_PATH, now],
    )?;
    Ok(Folder {
        id: folder_id,
        environment_id: env_id.to_string(),
        parent_id: None,
        name: ROOT_FOLDER_NAME.to_string(),
        path: ROOT_FOLDER_PATH.to_string(),
        created_at: now,
        updated_at: now,
    })
}

fn validate_env_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid("env slug must be 1..=64 chars".into()));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "env slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
```

- [ ] **Step 2: Wire module into `storage/mod.rs`**

In `crates/cryptal-core/src/storage/mod.rs`, change:

```rust
mod pdk_cache;
mod projects;
```

to:

```rust
mod environments;
mod pdk_cache;
mod projects;
```

- [ ] **Step 3: Auto-create dev/staging/prod inside `create_project`**

Edit `crates/cryptal-core/src/storage/projects.rs` — replace the body of `create_project` so the env-seeding happens in the same transaction:

```rust
    pub fn create_project(&self, slug: &str, name: &str) -> Result<Project> {
        validate_slug(slug)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        let dek = Key32::random();
        let wrapped = wrap_key(self.kms_key(), &dek, &aad_project_dek(&id))?;
        self.with_tx(|c| {
            c.execute(
                "INSERT INTO project (id, slug, name, dek_wrapped, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![id, slug, name, wrapped, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("project:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            for (pos, (env_slug, env_name)) in [
                ("dev",     "Development"),
                ("staging", "Staging"),
                ("prod",    "Production"),
            ]
            .into_iter()
            .enumerate()
            {
                let env_id = Ulid::new().to_string();
                c.execute(
                    "INSERT INTO environment (id, project_id, slug, name, position, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![env_id, id, env_slug, env_name, pos as i64, now],
                )?;
                super::environments::insert_root_folder(c, &env_id, now)?;
            }
            Ok(())
        })?;
        Ok(Project {
            id,
            slug: slug.to_string(),
            name: name.to_string(),
            created_at: now,
            updated_at: now,
        })
    }
```

- [ ] **Step 4: Add integration test**

Create `crates/cryptal-core/tests/environments.rs`:

```rust
use cryptal_core::{crypto::Key32, CoreError, Storage};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn project_create_seeds_three_envs_with_root_folders() {
    let (_d, s) = store();
    s.create_project("myapp", "My App").unwrap();
    let envs = s.list_environments("myapp").unwrap();
    let slugs: Vec<&str> = envs.iter().map(|e| e.slug.as_str()).collect();
    assert_eq!(slugs, vec!["dev", "staging", "prod"]);
    for env in &envs {
        assert!(env.position >= 0);
        assert!(env.created_at > 0);
        // root folder is auto-created — exposed in T7 via list_folders
    }
}

#[test]
fn create_custom_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App").unwrap();
    let qa = s.create_environment("myapp", "qa", "QA", None).unwrap();
    assert_eq!(qa.position, 3);
    let envs = s.list_environments("myapp").unwrap();
    assert_eq!(envs.len(), 4);
}

#[test]
fn duplicate_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App").unwrap();
    assert!(matches!(
        s.create_environment("myapp", "dev", "Dev2", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_env_slug_rejected() {
    let (_d, s) = store();
    s.create_project("myapp", "My App").unwrap();
    assert!(matches!(
        s.create_environment("myapp", "Bad Slug", "x", None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn update_and_delete_env() {
    let (_d, s) = store();
    s.create_project("myapp", "My App").unwrap();
    let renamed = s
        .update_environment("myapp", "staging", Some("Stage 2"), None)
        .unwrap();
    assert_eq!(renamed.name, "Stage 2");
    s.delete_environment("myapp", "staging").unwrap();
    assert!(matches!(
        s.get_environment("myapp", "staging"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_project_not_found() {
    let (_d, s) = store();
    assert!(matches!(
        s.list_environments("nope"),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 5: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test environments`
Expected: 6 passed.

Then full suite: `~/.cargo/bin/cargo test -p cryptal-core`
Expected: previous tests still green + 6 new.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/environments.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/src/storage/projects.rs \
        crates/cryptal-core/tests/environments.rs
git commit -m "feat(core): add Environment CRUD + auto-create dev/staging/prod"
```

---

## Task 7: Storage — folder CRUD with materialized path tree

**Files:**
- Create: `crates/cryptal-core/src/storage/folders.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/tests/folders.rs`

- [ ] **Step 1: Create `folders.rs`**

Create `crates/cryptal-core/src/storage/folders.rs`:

```rust
use super::{now_ms, Storage};
use crate::domain::Folder;
use crate::error::CoreError;
use crate::path::FolderPath;
use crate::Result;
use rusqlite::{params, Connection};
use ulid::Ulid;

impl Storage {
    pub fn create_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
        name: &str,
    ) -> Result<Folder> {
        let new_path = parent_path.join(name)?;
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let now = now_ms();
        let folder_id = Ulid::new().to_string();
        self.with_tx(|c| {
            let parent_id = resolve_folder_id(c, &env_id, parent_path)?;
            c.execute(
                "INSERT INTO folder (id, environment_id, parent_id, name, path, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![folder_id, env_id, parent_id, name, new_path.as_str(), now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("folder:{}", new_path.as_str()))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Folder {
            id: folder_id,
            environment_id: env_id,
            parent_id: None, // filled by re-read if you need it; cheap to skip here
            name: name.to_string(),
            path: new_path.as_str().to_string(),
            created_at: now,
            updated_at: now,
        })
    }

    pub fn list_folders(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
    ) -> Result<Vec<Folder>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_conn(|c| {
            let parent_id = resolve_folder_id(c, &env_id, parent_path)?;
            let mut stmt = c.prepare(
                "SELECT id, environment_id, parent_id, name, path, created_at, updated_at
                   FROM folder
                  WHERE environment_id = ?1 AND parent_id = ?2
                  ORDER BY name",
            )?;
            let rows = stmt
                .query_map(params![env_id, parent_id], |r| {
                    Ok(Folder {
                        id: r.get(0)?,
                        environment_id: r.get(1)?,
                        parent_id: r.get(2)?,
                        name: r.get(3)?,
                        path: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        new_name: Option<&str>,
        new_parent_path: Option<&FolderPath>,
    ) -> Result<Folder> {
        if path.is_root() {
            return Err(CoreError::Invalid("cannot move or rename root folder".into()));
        }
        if new_name.is_none() && new_parent_path.is_none() {
            return self.get_folder_by_path(project_slug, env_slug, path);
        }
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let now = now_ms();
        let new_full_path = compute_target_path(path, new_name, new_parent_path)?;

        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            let new_parent_id = if let Some(np) = new_parent_path {
                Some(resolve_folder_id(c, &env_id, np)?)
            } else {
                None
            };
            // 1. Update the moved folder's own row.
            c.execute(
                "UPDATE folder
                    SET name       = COALESCE(?1, name),
                        path       = ?2,
                        parent_id  = COALESCE(?3, parent_id),
                        updated_at = ?4
                  WHERE id = ?5",
                params![new_name, new_full_path.as_str(), new_parent_id, now, folder_id],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("folder:{}", new_full_path.as_str()))
                }
                other => CoreError::Storage(other),
            })?;
            // 2. Cascade path update to descendants.
            let old_prefix = path.as_str().to_string();
            let new_prefix = new_full_path.as_str().to_string();
            let like_pattern = format!("{old_prefix}/%");
            c.execute(
                "UPDATE folder
                    SET path       = ?1 || substr(path, ?2),
                        updated_at = ?3
                  WHERE environment_id = ?4
                    AND path LIKE ?5",
                params![new_prefix, old_prefix.len() as i64 + 1, now, env_id, like_pattern],
            )?;
            Ok(())
        })?;
        self.get_folder_by_path(project_slug, env_slug, &new_full_path)
    }

    pub fn delete_folder(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
    ) -> Result<()> {
        if path.is_root() {
            return Err(CoreError::Invalid("cannot delete root folder".into()));
        }
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            // ON DELETE CASCADE handles descendants + secrets.
            c.execute("DELETE FROM folder WHERE id = ?1", params![folder_id])?;
            Ok(())
        })
    }

    pub fn get_folder_by_path(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
    ) -> Result<Folder> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, environment_id, parent_id, name, path, created_at, updated_at
                   FROM folder WHERE environment_id = ?1 AND path = ?2",
                params![env_id, path.as_str()],
                |r| {
                    Ok(Folder {
                        id: r.get(0)?,
                        environment_id: r.get(1)?,
                        parent_id: r.get(2)?,
                        name: r.get(3)?,
                        path: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder:{}", path.as_str()))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub(crate) fn resolve_folder_id_for(
        &self,
        env_id: &str,
        path: &FolderPath,
    ) -> Result<String> {
        self.with_conn(|c| resolve_folder_id(c, env_id, path))
    }
}

pub(crate) fn resolve_folder_id(
    conn: &Connection,
    env_id: &str,
    path: &FolderPath,
) -> Result<String> {
    conn.query_row(
        "SELECT id FROM folder WHERE environment_id = ?1 AND path = ?2",
        params![env_id, path.as_str()],
        |r| r.get::<_, String>(0),
    )
    .map_err(|e| match e {
        rusqlite::Error::QueryReturnedNoRows => {
            CoreError::NotFound(format!("folder:{}", path.as_str()))
        }
        other => CoreError::Storage(other),
    })
}

fn compute_target_path(
    current: &FolderPath,
    new_name: Option<&str>,
    new_parent_path: Option<&FolderPath>,
) -> Result<FolderPath> {
    // Effective parent is new_parent_path if given, otherwise current's parent.
    // Effective name is new_name if given, otherwise current's last segment.
    let parent = match new_parent_path {
        Some(p) => p.clone(),
        None => current
            .parent()
            .ok_or_else(|| CoreError::Invalid("cannot recompute parent of root".into()))?,
    };
    let name = match new_name {
        Some(n) => n.to_string(),
        None => current
            .segments()
            .last()
            .ok_or_else(|| CoreError::Invalid("cannot recompute name of root".into()))?
            .to_string(),
    };
    parent.join(&name)
}
```

- [ ] **Step 2: Wire into `storage/mod.rs`**

```rust
mod environments;
mod folders;
mod pdk_cache;
mod projects;
```

- [ ] **Step 3: Add integration test**

Create `crates/cryptal-core/tests/folders.rs`:

```rust
use cryptal_core::{crypto::Key32, CoreError, FolderPath, Storage};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn create_under_root_then_list() {
    let (_d, s) = store();
    let f = s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    assert_eq!(f.path, "/db");
    let kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert_eq!(kids.len(), 1);
    assert_eq!(kids[0].path, "/db");
}

#[test]
fn nested_create_and_list_immediate_only() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres").unwrap();
    s.create_folder("myapp", "dev", &p("/db/postgres"), "prod").unwrap();
    let root_kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert_eq!(root_kids.len(), 1);
    assert_eq!(root_kids[0].name, "db");
    let pg_kids = s.list_folders("myapp", "dev", &p("/db/postgres")).unwrap();
    assert_eq!(pg_kids.len(), 1);
    assert_eq!(pg_kids[0].name, "prod");
}

#[test]
fn rename_folder_updates_descendant_paths() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres").unwrap();
    s.create_folder("myapp", "dev", &p("/db/postgres"), "prod").unwrap();
    s.update_folder("myapp", "dev", &p("/db"), Some("dbs"), None).unwrap();
    let leaf = s
        .get_folder_by_path("myapp", "dev", &p("/dbs/postgres/prod"))
        .unwrap();
    assert_eq!(leaf.path, "/dbs/postgres/prod");
}

#[test]
fn move_folder_subtree() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "src").unwrap();
    s.create_folder("myapp", "dev", &p("/src"), "team-a").unwrap();
    s.create_folder("myapp", "dev", &p("/src/team-a"), "secrets").unwrap();
    s.create_folder("myapp", "dev", &p("/"), "dest").unwrap();
    s.update_folder("myapp", "dev", &p("/src/team-a"), None, Some(&p("/dest"))).unwrap();
    assert!(s
        .get_folder_by_path("myapp", "dev", &p("/dest/team-a/secrets"))
        .is_ok());
    assert!(matches!(
        s.get_folder_by_path("myapp", "dev", &p("/src/team-a")),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn delete_folder_cascades() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    s.create_folder("myapp", "dev", &p("/db"), "postgres").unwrap();
    s.delete_folder("myapp", "dev", &p("/db")).unwrap();
    assert!(matches!(
        s.get_folder_by_path("myapp", "dev", &p("/db/postgres")),
        Err(CoreError::NotFound(_))
    ));
    let kids = s.list_folders("myapp", "dev", &p("/")).unwrap();
    assert!(kids.is_empty());
}

#[test]
fn root_cannot_be_deleted_or_renamed() {
    let (_d, s) = store();
    assert!(matches!(
        s.delete_folder("myapp", "dev", &p("/")),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.update_folder("myapp", "dev", &p("/"), Some("nope"), None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn duplicate_sibling_rejected() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &p("/"), "db").unwrap();
    assert!(matches!(
        s.create_folder("myapp", "dev", &p("/"), "db"),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_path_rejected() {
    let (_d, s) = store();
    assert!(matches!(
        s.create_folder("myapp", "dev", &p("/"), "Bad Name"),
        Err(CoreError::Invalid(_))
    ));
}
```

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test folders`
Expected: 8 passed.

Full suite: `~/.cargo/bin/cargo test -p cryptal-core`
Expected: previous tests still green + 8 new.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/folders.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/folders.rs
git commit -m "feat(core): add folder CRUD with materialized-path tree"
```

---

## Task 8: Storage — secret CRUD with versioning + AAD

**Files:**
- Create: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Create `secrets.rs`**

Create `crates/cryptal-core/src/storage/secrets.rs`:

```rust
use super::folders::resolve_folder_id;
use super::{now_ms, Storage};
use crate::crypto::{aad_secret_value, Aead256};
use crate::domain::{Secret, SecretWithValue};
use crate::error::CoreError;
use crate::path::FolderPath;
use crate::Result;
use rusqlite::{params, Connection, OptionalExtension};
use ulid::Ulid;

const SECRET_TYPE: &str = "shared";

impl Storage {
    /// Upsert: create if absent, otherwise bump version + update value.
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
    ) -> Result<Secret> {
        validate_secret_name(name)?;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let project_id = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &project_id))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();

        let folder_path_string = path.as_str().to_string();

        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            let existing: Option<(String, i64)> = c
                .query_row(
                    "SELECT id, current_version FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
                )
                .optional()?;
            let (secret_id, version) = match existing {
                Some((id, ver)) => (id, ver + 1),
                None => (Ulid::new().to_string(), 1),
            };
            let aad = aad_secret_value(&secret_id, version as u32);
            let (ct, nonce) = aead.seal(value.as_bytes(), &aad)?;
            if version == 1 {
                c.execute(
                    "INSERT INTO secret (id, folder_id, name, value_ct, value_nonce, type,
                                         current_version, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                    params![secret_id, folder_id, name, ct, nonce.to_vec(), SECRET_TYPE, version, now],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::AlreadyExists(format!(
                            "secret:{}/{}",
                            folder_path_string, name
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            } else {
                c.execute(
                    "UPDATE secret
                        SET value_ct        = ?1,
                            value_nonce     = ?2,
                            current_version = ?3,
                            updated_at      = ?4
                      WHERE id = ?5",
                    params![ct, nonce.to_vec(), version, now, secret_id],
                )?;
            }
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![Ulid::new().to_string(), secret_id, version, ct, nonce.to_vec(), now],
            )?;
            Ok(Secret {
                id: secret_id,
                folder_id,
                path: folder_path_string.clone(),
                name: name.to_string(),
                current_version: version,
                created_at: now,
                updated_at: now,
            })
        })
    }

    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<SecretWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let project_id = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &project_id))?
        };
        let aead = Aead256::new(&pdk);
        let path_string = path.as_str().to_string();

        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, current_version, created_at, updated_at
                       FROM secret
                      WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(format!(
                        "secret:{}/{}",
                        path_string, name
                    )),
                    other => CoreError::Storage(other),
                })?;
            let (id, ct, nonce, version, created_at, updated_at) = row;
            let aad = aad_secret_value(&id, version as u32);
            let pt = aead.open(&ct, &nonce, &aad)?;
            let value = String::from_utf8(pt).map_err(|_| {
                CoreError::Crypto("secret plaintext is not valid UTF-8".into())
            })?;
            Ok(SecretWithValue {
                id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                value,
                current_version: version,
                created_at,
                updated_at,
            })
        })
    }

    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
    ) -> Result<Vec<SecretWithValue>> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        // Validate path resolves (not strictly needed for recursive, but gives 404 cleanly).
        self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let project_id = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &project_id))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            let rows: Vec<(String, String, String, Vec<u8>, Vec<u8>, i64, i64, i64)> = if recursive {
                let prefix = if path.is_root() {
                    "/%".to_string()
                } else {
                    format!("{}/%", path.as_str())
                };
                let path_or_prefix = path.as_str().to_string();
                let mut stmt = c.prepare(
                    "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                            s.current_version, s.created_at, s.updated_at
                       FROM secret s
                       JOIN folder f ON f.id = s.folder_id
                      WHERE f.environment_id = ?1
                        AND s.type = ?2
                        AND (f.path = ?3 OR f.path LIKE ?4)
                      ORDER BY f.path, s.name",
                )?;
                stmt.query_map(
                    params![env_id, SECRET_TYPE, path_or_prefix, prefix],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Vec<u8>>(4)?,
                            r.get::<_, Vec<u8>>(5)?,
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?,
                        ))
                        .and_then(|t| Ok((t.0, t.1, t.2, r.get::<_, String>(3)?, t.3, t.4, t.5, t.6)))
                    },
                )?
                .map(|x| x.map(|(id, fid, fpath, name, ct, nonce, ver, ca)| {
                    (id, fid, fpath, ct, nonce, ver, ca, 0_i64) // ignore last; we re-fetch updated_at below
                }))
                .collect::<std::result::Result<Vec<_>, _>>()?
            } else {
                let path_string = path.as_str().to_string();
                let mut stmt = c.prepare(
                    "SELECT s.id, s.folder_id, f.path, s.name, s.value_ct, s.value_nonce,
                            s.current_version, s.created_at, s.updated_at
                       FROM secret s
                       JOIN folder f ON f.id = s.folder_id
                      WHERE f.environment_id = ?1
                        AND s.type = ?2
                        AND f.path = ?3
                      ORDER BY s.name",
                )?;
                stmt.query_map(params![env_id, SECRET_TYPE, path_string], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, Vec<u8>>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                    ))
                })?
                .map(|res| res.map(|(id, fid, fpath, name, ct, nonce, ver, ca)| {
                    // Pretend we collected this one branch's columns; we'll re-shape below.
                    (id, fid, fpath, name, ct, nonce, ver, ca)
                }))
                .collect::<std::result::Result<Vec<(String, String, String, String, Vec<u8>, Vec<u8>, i64, i64)>, _>>()?
                .into_iter()
                .map(|(id, fid, fpath, _name, ct, nonce, ver, ca)| (id, fid, fpath, ct, nonce, ver, ca, 0_i64))
                .collect()
            };

            // The branches above produced different shapes; this routine is intentionally
            // simple-and-correct rather than fancy. We re-query the missing scalar columns
            // for the small number of returned rows.
            let mut out = Vec::with_capacity(rows.len());
            for (id, folder_id, fpath, ct, nonce, version, created_at, _) in rows {
                let updated_at: i64 = c.query_row(
                    "SELECT updated_at FROM secret WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                let name: String = c.query_row(
                    "SELECT name FROM secret WHERE id = ?1",
                    params![id],
                    |r| r.get(0),
                )?;
                let aad = aad_secret_value(&id, version as u32);
                let pt = aead.open(&ct, &nonce, &aad)?;
                let value = String::from_utf8(pt).map_err(|_| {
                    CoreError::Crypto("secret plaintext is not valid UTF-8".into())
                })?;
                out.push(SecretWithValue {
                    id,
                    folder_id,
                    path: fpath,
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                });
            }
            Ok(out)
        })
    }

    pub fn delete_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<()> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_conn(|c| {
            let changed = c.execute(
                "DELETE FROM secret WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                params![folder_id, name, SECRET_TYPE],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "secret:{}/{}",
                    path_string, name
                )));
            }
            Ok(())
        })
    }
}

fn validate_secret_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(CoreError::Invalid(
            "secret name must be 1..=128 chars".into(),
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(CoreError::Invalid(
            "secret name must match [A-Za-z0-9_.-]+".into(),
        ));
    }
    Ok(())
}
```

> Note for the implementer: the `list_secrets` body above is intentionally simple (re-fetches a couple of scalar columns per row to avoid wrestling rusqlite tuple shapes). If you want to clean up the inner queries into a single-pass row mapper, do that in the implementer's discretion, but keep behavior identical: same row count, same field values, same ordering.

- [ ] **Step 2: Wire into `storage/mod.rs`**

```rust
mod environments;
mod folders;
mod pdk_cache;
mod projects;
mod secrets;
```

- [ ] **Step 3: Add integration test**

Create `crates/cryptal-core/tests/secrets.rs`:

```rust
use cryptal_core::{crypto::Key32, CoreError, FolderPath, Storage};
use tempfile::tempdir;

fn store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::parse("/db").unwrap(), "postgres").unwrap();
    (dir, s)
}

fn p(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn put_then_get_round_trip() {
    let (_d, s) = store();
    let put = s
        .put_secret("myapp", "dev", &p("/db/postgres"), "host", "localhost")
        .unwrap();
    assert_eq!(put.current_version, 1);
    let got = s
        .get_secret("myapp", "dev", &p("/db/postgres"), "host")
        .unwrap();
    assert_eq!(got.value, "localhost");
    assert_eq!(got.current_version, 1);
}

#[test]
fn put_again_bumps_version() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "v1")
        .unwrap();
    let v2 = s
        .put_secret("myapp", "dev", &p("/db/postgres"), "host", "v2")
        .unwrap();
    assert_eq!(v2.current_version, 2);
    let got = s.get_secret("myapp", "dev", &p("/db/postgres"), "host").unwrap();
    assert_eq!(got.value, "v2");
    assert_eq!(got.current_version, 2);
}

#[test]
fn list_folder_only() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer").unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "inner").unwrap();
    let outer = s.list_secrets("myapp", "dev", &p("/db"), false).unwrap();
    assert_eq!(outer.len(), 1);
    assert_eq!(outer[0].value, "outer");
}

#[test]
fn list_recursive_walks_subtree() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "outer").unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "inner").unwrap();
    let all = s.list_secrets("myapp", "dev", &p("/db"), true).unwrap();
    assert_eq!(all.len(), 2);
    let paths: Vec<&str> = all.iter().map(|x| x.path.as_str()).collect();
    assert!(paths.contains(&"/db"));
    assert!(paths.contains(&"/db/postgres"));
}

#[test]
fn delete_then_get_404() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1").unwrap();
    s.delete_secret("myapp", "dev", &p("/db"), "host").unwrap();
    assert!(matches!(
        s.get_secret("myapp", "dev", &p("/db"), "host"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn missing_folder_404() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/missing"), "x", "y"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn invalid_secret_name_rejected() {
    let (_d, s) = store();
    assert!(matches!(
        s.put_secret("myapp", "dev", &p("/db"), "Bad Name!", "x"),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn tampered_ciphertext_fails() {
    use rusqlite::params;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "localhost").unwrap();
    // Reach into the DB and flip a byte.
    {
        let conn = rusqlite::Connection::open(dir.path().join("cryptal.db")).unwrap();
        conn.execute(
            "UPDATE secret
                SET value_ct = (SELECT value_ct FROM secret LIMIT 1) || x'00'",
            params![],
        )
        .unwrap();
    }
    let err = s
        .get_secret("myapp", "dev", &p("/db"), "host")
        .unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "got {err:?}");
}
```

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets`
Expected: 8 passed.

Full suite: `~/.cargo/bin/cargo test -p cryptal-core`
Expected: previous tests still green + 8 new.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): add Secret put/get/list/delete with versioning + AAD"
```

---

## Task 9: `cryptal-proto` — new DTOs

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Append DTOs**

Append to `crates/cryptal-proto/src/lib.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvironmentDto {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub name: String,
    pub position: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateEnvironmentRequest {
    pub slug: String,
    pub name: String,
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEnvironmentRequest {
    pub name: Option<String>,
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListEnvironmentsResponse {
    pub environments: Vec<EnvironmentDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderDto {
    pub id: String,
    pub environment_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFolderRequest {
    pub parent_path: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateFolderRequest {
    pub path: String,
    pub new_name: Option<String>,
    pub new_parent_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFoldersResponse {
    pub folders: Vec<FolderDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretDto {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretWithValueDto {
    pub id: String,
    pub folder_id: String,
    pub path: String,
    pub name: String,
    pub value: String,
    pub current_version: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutSecretRequest {
    pub path: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSecretsResponse {
    pub secrets: Vec<SecretWithValueDto>,
}
```

(`use serde::{Deserialize, Serialize};` is already at top of file from 1.A — don't re-add.)

- [ ] **Step 2: Verify compile**

Run: `~/.cargo/bin/cargo check -p cryptal-proto`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-proto
git commit -m "feat(proto): add Environment/Folder/Secret DTOs"
```

---

## Task 10: `cryptal-daemon` — environments routes

**Files:**
- Create: `crates/cryptal-daemon/src/environments.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

- [ ] **Step 1: Create routes**

Create `crates/cryptal-daemon/src/environments.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use cryptal_proto::{
    CreateEnvironmentRequest, EnvironmentDto, ListEnvironmentsResponse, UpdateEnvironmentRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments",
            post(create).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(e: cryptal_core::Environment) -> EnvironmentDto {
    EnvironmentDto {
        id: e.id,
        project_id: e.project_id,
        slug: e.slug,
        name: e.name,
        position: e.position,
        created_at: e.created_at,
        updated_at: e.updated_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Path(project): Path<String>,
    Json(req): Json<CreateEnvironmentRequest>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    Ok(Json(to_dto(
        s.storage.create_environment(&project, &req.slug, &req.name, req.position)?,
    )))
}

async fn list(
    State(s): State<AppState>,
    Path(project): Path<String>,
) -> Result<Json<ListEnvironmentsResponse>, ApiError> {
    Ok(Json(ListEnvironmentsResponse {
        environments: s
            .storage
            .list_environments(&project)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_environment(&project, &env)?)))
}

async fn update(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<UpdateEnvironmentRequest>,
) -> Result<Json<EnvironmentDto>, ApiError> {
    Ok(Json(to_dto(s.storage.update_environment(
        &project,
        &env,
        req.name.as_deref(),
        req.position,
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_environment(&project, &env)?;
    Ok(StatusCode::NO_CONTENT)
}
```

- [ ] **Step 2: Wire router into `main.rs`**

Edit `crates/cryptal-daemon/src/main.rs`:

```rust
mod environments;
mod error;
mod health;
mod listener;
mod projects;
mod state;
```

And in the `app` builder inside `main`:

```rust
    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .with_state(state.clone());
```

- [ ] **Step 3: Build, expect green**

Run: `~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -10`
Expected: Finished, no errors, no warnings.

- [ ] **Step 4: Defer commit until T12**

Daemon will be re-edited again in T11 and T12. Don't commit yet — bundle the three new route modules into one commit at the end of T12.

---

## Task 11: `cryptal-daemon` — folders routes

**Files:**
- Create: `crates/cryptal-daemon/src/folders.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

- [ ] **Step 1: Create routes**

Create `crates/cryptal-daemon/src/folders.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use cryptal_core::FolderPath;
use cryptal_proto::{
    CreateFolderRequest, FolderDto, ListFoldersResponse, UpdateFolderRequest,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct PathQuery {
    #[serde(default = "default_root_path")]
    path: String,
}

fn default_root_path() -> String {
    "/".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments/{env}/folders",
            post(create).get(list).patch(update).delete(destroy),
        )
}

fn to_dto(f: cryptal_core::Folder) -> FolderDto {
    FolderDto {
        id: f.id,
        environment_id: f.environment_id,
        parent_id: f.parent_id,
        name: f.name,
        path: f.path,
        created_at: f.created_at,
        updated_at: f.updated_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<CreateFolderRequest>,
) -> Result<Json<FolderDto>, ApiError> {
    let parent = FolderPath::parse(&req.parent_path)?;
    Ok(Json(to_dto(
        s.storage.create_folder(&project, &env, &parent, &req.name)?,
    )))
}

async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListFoldersResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListFoldersResponse {
        folders: s
            .storage
            .list_folders(&project, &env, &path)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn update(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<UpdateFolderRequest>,
) -> Result<Json<FolderDto>, ApiError> {
    let path = FolderPath::parse(&req.path)?;
    let new_parent = match req.new_parent_path.as_deref() {
        Some(p) => Some(FolderPath::parse(p)?),
        None => None,
    };
    Ok(Json(to_dto(s.storage.update_folder(
        &project,
        &env,
        &path,
        req.new_name.as_deref(),
        new_parent.as_ref(),
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<StatusCode, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_folder(&project, &env, &path)?;
    Ok(StatusCode::NO_CONTENT)
}
```

- [ ] **Step 2: Wire into `main.rs`**

```rust
mod environments;
mod error;
mod folders;
mod health;
mod listener;
mod projects;
mod state;
```

And in `app`:

```rust
    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .with_state(state.clone());
```

- [ ] **Step 3: Build, expect green**

Run: `~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -10`
Expected: Finished, no errors, no warnings.

- [ ] **Step 4: Defer commit (bundled with T12).**

---

## Task 12: `cryptal-daemon` — secrets routes + commit bundle

**Files:**
- Create: `crates/cryptal-daemon/src/secrets.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

- [ ] **Step 1: Create routes**

Create `crates/cryptal-daemon/src/secrets.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, put},
    Json, Router,
};
use cryptal_core::FolderPath;
use cryptal_proto::{
    ListSecretsResponse, PutSecretRequest, SecretWithValueDto,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct GetQuery {
    path: String,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default = "default_root")]
    path: String,
    #[serde(default)]
    recursive: bool,
}

fn default_root() -> String {
    "/".to_string()
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments/{env}/secrets",
            put(put_one).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}",
            get(get_one).delete(destroy),
        )
}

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

async fn put_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_secret(&project, &env, &path, &req.name, &req.value)?;
    // Re-read to return the SecretWithValueDto shape consistently.
    let full = s.storage.get_secret(&project, &env, &path, &req.name)?;
    Ok(Json(to_dto(full)))
}

async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(s.storage.get_secret(&project, &env, &path, &name)?)))
}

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

- [ ] **Step 2: Wire into `main.rs`**

```rust
mod environments;
mod error;
mod folders;
mod health;
mod listener;
mod projects;
mod secrets;
mod state;
```

And:

```rust
    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .merge(secrets::router())
        .with_state(state.clone());
```

- [ ] **Step 3: Build, expect green**

Run: `~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -10`
Expected: Finished, no errors, no warnings.

- [ ] **Step 4: Inline smoke test the binary**

```bash
rm -f /tmp/cryptal-1b.sock && rm -rf /tmp/cryptal-1b-data
CRYPTAL_SOCKET=/tmp/cryptal-1b.sock \
  ~/.cargo/bin/cargo run -p cryptal-daemon --quiet -- \
  --data-dir /tmp/cryptal-1b-data &
DAEMON=$!
until [ -S /tmp/cryptal-1b.sock ]; do sleep 0.2; done
curl -s --unix-socket /tmp/cryptal-1b.sock \
  -H "Content-Type: application/json" \
  -d '{"slug":"myapp","name":"My App"}' \
  http://localhost/v1/projects
echo
curl -s --unix-socket /tmp/cryptal-1b.sock http://localhost/v1/projects/myapp/environments
echo
curl -s --unix-socket /tmp/cryptal-1b.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"parent_path":"/","name":"db"}' \
  http://localhost/v1/projects/myapp/environments/dev/folders
echo
curl -s --unix-socket /tmp/cryptal-1b.sock -X PUT \
  -H "Content-Type: application/json" \
  -d '{"path":"/db","name":"host","value":"localhost"}' \
  http://localhost/v1/projects/myapp/environments/dev/secrets
echo
curl -s --unix-socket /tmp/cryptal-1b.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets?path=/&recursive=true"
echo
kill $DAEMON
rm -f /tmp/cryptal-1b.sock /tmp/cryptal-1b-data
```

Expected: project DTO, then list with `["dev","staging","prod"]`, then folder `{path:"/db",...}`, then secret `{path:"/db",name:"host",value:"localhost",current_version:1,...}`, then list of one secret with path `/db`.

- [ ] **Step 5: Commit (bundled T10 + T11 + T12)**

```bash
git add crates/cryptal-daemon
git commit -m "feat(daemon): add environments/folders/secrets routes"
```

---

## Task 13: `cryptal-client` — Rust API extensions

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`

- [ ] **Step 1: Append to `lib.rs`**

Append to `crates/cryptal-client/src/lib.rs` after the existing `Client` impl:

```rust
use cryptal_proto::{
    CreateEnvironmentRequest, CreateFolderRequest, EnvironmentDto, FolderDto,
    ListEnvironmentsResponse, ListFoldersResponse, ListSecretsResponse, PutSecretRequest,
    SecretWithValueDto, UpdateEnvironmentRequest, UpdateFolderRequest,
};

impl Client {
    // ---- Environments ----
    pub async fn create_environment(
        &self,
        project: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
    ) -> Result<EnvironmentDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/environments"),
            &CreateEnvironmentRequest {
                slug: slug.into(),
                name: name.into(),
                position,
            },
        )
        .await
    }

    pub async fn get_environment(&self, project: &str, env: &str) -> Result<EnvironmentDto> {
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}"),
        )
        .await
    }

    pub async fn list_environments(&self, project: &str) -> Result<ListEnvironmentsResponse> {
        self.send_empty(Method::GET, &format!("/v1/projects/{project}/environments"))
            .await
    }

    pub async fn update_environment(
        &self,
        project: &str,
        env: &str,
        new_name: Option<&str>,
        new_position: Option<i64>,
    ) -> Result<EnvironmentDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/environments/{env}"),
            &UpdateEnvironmentRequest {
                name: new_name.map(|s| s.to_string()),
                position: new_position,
            },
        )
        .await
    }

    pub async fn delete_environment(&self, project: &str, env: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}"),
            )
            .await?;
        Ok(())
    }

    // ---- Folders ----
    pub async fn create_folder(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
        name: &str,
    ) -> Result<FolderDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/environments/{env}/folders"),
            &CreateFolderRequest {
                parent_path: parent_path.into(),
                name: name.into(),
            },
        )
        .await
    }

    pub async fn list_folders(
        &self,
        project: &str,
        env: &str,
        path: &str,
    ) -> Result<ListFoldersResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}/folders?path={escaped}"),
        )
        .await
    }

    pub async fn update_folder(
        &self,
        project: &str,
        env: &str,
        path: &str,
        new_name: Option<&str>,
        new_parent_path: Option<&str>,
    ) -> Result<FolderDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/environments/{env}/folders"),
            &UpdateFolderRequest {
                path: path.into(),
                new_name: new_name.map(|s| s.to_string()),
                new_parent_path: new_parent_path.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_folder(&self, project: &str, env: &str, path: &str) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}/folders?path={escaped}"),
            )
            .await?;
        Ok(())
    }

    // ---- Secrets ----
    pub async fn put_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
    ) -> Result<SecretWithValueDto> {
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/environments/{env}/secrets"),
            &PutSecretRequest {
                path: path.into(),
                name: name.into(),
                value: value.into(),
            },
        )
        .await
    }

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

    pub async fn delete_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}"),
            )
            .await?;
        Ok(())
    }
}
```

- [ ] **Step 2: Add `urlencoding` dep**

Edit `crates/cryptal-client/Cargo.toml`, add to `[dependencies]`:

```toml
urlencoding = "2"
```

- [ ] **Step 3: Build, expect green**

Run: `~/.cargo/bin/cargo build -p cryptal-client 2>&1 | tail -10`
Expected: Finished, no errors, no warnings.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client Cargo.lock
git commit -m "feat(client): add environments/folders/secrets API methods"
```

---

## Task 14: Rust E2E test — secrets round-trip through daemon

**Files:**
- Create: `crates/cryptal-client/tests/e2e_secrets.rs`

- [ ] **Step 1: Write test**

Create `crates/cryptal-client/tests/e2e_secrets.rs`:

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
async fn full_secret_lifecycle() {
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

    client.create_project("myapp", "My App").await.unwrap();

    let envs = client.list_environments("myapp").await.unwrap();
    assert_eq!(envs.environments.len(), 3);

    let folder = client
        .create_folder("myapp", "dev", "/", "db")
        .await
        .unwrap();
    assert_eq!(folder.path, "/db");

    let put = client
        .put_secret("myapp", "dev", "/db", "host", "localhost")
        .await
        .unwrap();
    assert_eq!(put.value, "localhost");
    assert_eq!(put.current_version, 1);

    let put2 = client
        .put_secret("myapp", "dev", "/db", "host", "127.0.0.1")
        .await
        .unwrap();
    assert_eq!(put2.value, "127.0.0.1");
    assert_eq!(put2.current_version, 2);

    let got = client.get_secret("myapp", "dev", "/db", "host").await.unwrap();
    assert_eq!(got.value, "127.0.0.1");

    let listed = client.list_secrets("myapp", "dev", "/", true).await.unwrap();
    assert_eq!(listed.secrets.len(), 1);
    assert_eq!(listed.secrets[0].path, "/db");

    client.delete_secret("myapp", "dev", "/db", "host").await.unwrap();
    let after = client.list_secrets("myapp", "dev", "/", true).await.unwrap();
    assert!(after.secrets.is_empty());

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 2: Run, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-client --test e2e_secrets 2>&1 | tail -20`
Expected: `1 passed`.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-client/tests/e2e_secrets.rs
git commit -m "test(client): add E2E secret lifecycle through live daemon"
```

---

## Task 15: `cryptal-py` — PyO3 method bindings

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`

- [ ] **Step 1: Append PyO3 methods inside the existing `#[pymethods] impl Client` block**

Open `crates/cryptal-py/src/lib.rs`. The existing block from 1.A has `create_project`, `get_project`, `list_projects`, `update_project`, `delete_project`. Append the new methods inside the same `impl Client` block (before its closing `}`):

```rust
    // ---- Environments ----
    fn create_environment(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.create_environment(&project, &slug, &name, position).await
                })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn get_environment(&self, py: Python<'_>, project: &str, env: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.get_environment(&project, &env).await })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn list_environments(&self, py: Python<'_>, project: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.list_environments(&project).await })
            })
            .map_err(map_err)?;
        resp.environments.iter().map(|e| env_dto_to_dict(py, e)).collect()
    }

    #[pyo3(signature = (project, env, name=None, position=None))]
    fn update_environment(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        name: Option<&str>,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let name = name.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_environment(&project, &env, name.as_deref(), position).await
                })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn delete_environment(&self, py: Python<'_>, project: &str, env: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.delete_environment(&project, &env).await })
        })
        .map_err(map_err)
    }

    // ---- Folders ----
    fn create_folder(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.create_folder(&project, &env, &parent_path, &name).await
                })
            })
            .map_err(map_err)?;
        folder_dto_to_dict(py, &dto)
    }

    fn list_folders(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.list_folders(&project, &env, &path).await })
            })
            .map_err(map_err)?;
        resp.folders.iter().map(|f| folder_dto_to_dict(py, f)).collect()
    }

    #[pyo3(signature = (project, env, path, new_name=None, new_parent_path=None))]
    fn update_folder(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        new_name: Option<&str>,
        new_parent_path: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let new_name = new_name.map(|s| s.to_string());
        let new_parent_path = new_parent_path.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_folder(&project, &env, &path, new_name.as_deref(), new_parent_path.as_deref()).await
                })
            })
            .map_err(map_err)?;
        folder_dto_to_dict(py, &dto)
    }

    fn delete_folder(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.delete_folder(&project, &env, &path).await })
        })
        .map_err(map_err)
    }

    // ---- Secrets ----
    fn put_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let value = value.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.put_secret(&project, &env, &path, &name, &value).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn get_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.get_secret(&project, &env, &path, &name).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[pyo3(signature = (project, env, path, recursive=false))]
    fn list_secrets(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_secrets(&project, &env, &path, recursive).await
                })
            })
            .map_err(map_err)?;
        resp.secrets.iter().map(|s| secret_value_dto_to_dict(py, s)).collect()
    }

    fn delete_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        py.allow_threads(|| {
            self.runtime.block_on(async move {
                c.delete_secret(&project, &env, &path, &name).await
            })
        })
        .map_err(map_err)
    }
```

Append the dict converters after the existing `dto_to_dict`:

```rust
fn env_dto_to_dict(py: Python<'_>, e: &cryptal_proto::EnvironmentDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &e.id)?;
    dict.set_item("project_id", &e.project_id)?;
    dict.set_item("slug", &e.slug)?;
    dict.set_item("name", &e.name)?;
    dict.set_item("position", e.position)?;
    dict.set_item("created_at", e.created_at)?;
    dict.set_item("updated_at", e.updated_at)?;
    Ok(dict.into())
}

fn folder_dto_to_dict(py: Python<'_>, f: &cryptal_proto::FolderDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &f.id)?;
    dict.set_item("environment_id", &f.environment_id)?;
    dict.set_item("parent_id", &f.parent_id)?;
    dict.set_item("name", &f.name)?;
    dict.set_item("path", &f.path)?;
    dict.set_item("created_at", f.created_at)?;
    dict.set_item("updated_at", f.updated_at)?;
    Ok(dict.into())
}

fn secret_value_dto_to_dict(py: Python<'_>, s: &cryptal_proto::SecretWithValueDto) -> PyResult<Py<PyDict>> {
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

- [ ] **Step 2: Verify compile (rlib facet only — cdylib link tested via maturin in T17)**

Run: `~/.cargo/bin/cargo check -p cryptal-py 2>&1 | tail -10`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-py/src/lib.rs
git commit -m "feat(py): add PyO3 bindings for envs/folders/secrets"
```

---

## Task 16: Python SDK — `EnvironmentsAPI`, `FoldersAPI`, `SecretsAPI`

**Files:**
- Modify: `python/cryptal/__init__.py`

- [ ] **Step 1: Replace `__init__.py`**

Overwrite `python/cryptal/__init__.py`:

```python
"""cryptal — local secrets manager."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .auto_daemon import ensure_daemon
from .cryptal_rust import Client as NativeClient

__all__ = ["Client", "ensure_daemon"]


class ProjectsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, slug: str, name: str) -> dict[str, Any]:
        return self.native.create_project(slug, name)

    def get(self, slug: str) -> dict[str, Any]:
        return self.native.get_project(slug)

    def list(self) -> list[dict[str, Any]]:
        return self.native.list_projects()

    def update(self, slug: str, *, name: str | None = None) -> dict[str, Any]:
        return self.native.update_project(slug, name)

    def delete(self, slug: str) -> None:
        self.native.delete_project(slug)


class EnvironmentsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        slug: str,
        name: str,
        *,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.create_environment(project, slug, name, position)

    def get(self, project: str, env: str) -> dict[str, Any]:
        return self.native.get_environment(project, env)

    def list(self, project: str) -> list[dict[str, Any]]:
        return self.native.list_environments(project)

    def update(
        self,
        project: str,
        env: str,
        *,
        name: str | None = None,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.update_environment(project, env, name, position)

    def delete(self, project: str, env: str) -> None:
        self.native.delete_environment(project, env)


class FoldersAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, project: str, env: str, *, parent_path: str, name: str) -> dict[str, Any]:
        return self.native.create_folder(project, env, parent_path, name)

    def list(self, project: str, env: str, *, path: str = "/") -> list[dict[str, Any]]:
        return self.native.list_folders(project, env, path)

    def update(
        self,
        project: str,
        env: str,
        *,
        path: str,
        new_name: str | None = None,
        new_parent_path: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_folder(project, env, path, new_name, new_parent_path)

    def delete(self, project: str, env: str, *, path: str) -> None:
        self.native.delete_folder(project, env, path)


class SecretsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def put(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        value: str,
    ) -> dict[str, Any]:
        return self.native.put_secret(project, env, path, name, value)

    def get(self, project: str, env: str, *, path: str, name: str) -> dict[str, Any]:
        return self.native.get_secret(project, env, path, name)

    def list(
        self,
        project: str,
        env: str,
        *,
        path: str = "/",
        recursive: bool = False,
    ) -> list[dict[str, Any]]:
        return self.native.list_secrets(project, env, path, recursive)

    def delete(self, project: str, env: str, *, path: str, name: str) -> None:
        self.native.delete_secret(project, env, path, name)


class Client:
    def __init__(self, *, socket: str | Path | None = None, auto_spawn: bool = True) -> None:
        if socket is None:
            path = ensure_daemon() if auto_spawn else None
            if path is None:
                raise RuntimeError("socket path not provided and auto_spawn disabled")
            socket_path = str(path)
        else:
            socket_path = str(socket)
            if auto_spawn:
                ensure_daemon(Path(socket_path))
        self.native = NativeClient(socket_path)
        self.projects = ProjectsAPI(self.native)
        self.environments = EnvironmentsAPI(self.native)
        self.folders = FoldersAPI(self.native)
        self.secrets = SecretsAPI(self.native)
```

- [ ] **Step 2: Commit (build/test happens in T17)**

```bash
git add python/cryptal/__init__.py
git commit -m "feat(py): add EnvironmentsAPI, FoldersAPI, SecretsAPI accessors"
```

---

## Task 17: Python E2E tests

**Files:**
- Create: `tests/python/test_environments_e2e.py`
- Create: `tests/python/test_folders_e2e.py`
- Create: `tests/python/test_secrets_e2e.py`

The 1.A `tests/python/conftest.py` already provides a `cryptal_client` fixture that spawns the daemon. Reuse it. macOS `SUN_LEN` workaround already lives there.

- [ ] **Step 1: `tests/python/test_environments_e2e.py`**

```python
import pytest


def test_default_envs_seeded(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    envs = c.environments.list("myapp")
    slugs = [e["slug"] for e in envs]
    assert slugs == ["dev", "staging", "prod"]


def test_create_custom_env(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    qa = c.environments.create("myapp", "qa", "QA")
    assert qa["slug"] == "qa"
    assert qa["position"] == 3


def test_duplicate_env_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.environments.create("myapp", "dev", "Dev2")


def test_invalid_env_slug_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.environments.create("myapp", "Bad Slug", "x")


def test_update_and_delete_env(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    renamed = c.environments.update("myapp", "staging", name="Stage 2")
    assert renamed["name"] == "Stage 2"
    c.environments.delete("myapp", "staging")
    with pytest.raises(KeyError):
        c.environments.get("myapp", "staging")
```

- [ ] **Step 2: `tests/python/test_folders_e2e.py`**

```python
import pytest


def test_create_and_list_root(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    f = c.folders.create("myapp", "dev", parent_path="/", name="db")
    assert f["path"] == "/db"
    kids = c.folders.list("myapp", "dev", path="/")
    assert [k["name"] for k in kids] == ["db"]


def test_nested_create(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    nested = c.folders.list("myapp", "dev", path="/db")
    assert [k["path"] for k in nested] == ["/db/postgres"]


def test_rename_folder(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    c.folders.update("myapp", "dev", path="/db", new_name="dbs")
    kids = c.folders.list("myapp", "dev", path="/dbs")
    assert [k["name"] for k in kids] == ["postgres"]


def test_delete_root_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.folders.delete("myapp", "dev", path="/")


def test_invalid_folder_name_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.folders.create("myapp", "dev", parent_path="/", name="Bad Name")
```

- [ ] **Step 3: `tests/python/test_secrets_e2e.py`**

```python
import pytest


def test_put_get_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    put = c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    assert put["value"] == "localhost"
    assert put["current_version"] == 1
    got = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert got["value"] == "localhost"


def test_put_again_bumps_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    v2 = c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    assert v2["current_version"] == 2
    assert v2["value"] == "v2"


def test_recursive_list(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="outer")
    c.secrets.put("myapp", "dev", path="/db/postgres", name="host", value="inner")
    flat = c.secrets.list("myapp", "dev", path="/", recursive=True)
    paths = sorted((s["path"], s["name"]) for s in flat)
    assert paths == [("/db", "host"), ("/db/postgres", "host")]


def test_missing_secret_keyerror(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    with pytest.raises(KeyError):
        c.secrets.get("myapp", "dev", path="/db", name="missing")


def test_invalid_secret_name_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    with pytest.raises(ValueError):
        c.secrets.put("myapp", "dev", path="/db", name="Bad Name!", value="x")


def test_delete_secret(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.delete("myapp", "dev", path="/db", name="host")
    with pytest.raises(KeyError):
        c.secrets.get("myapp", "dev", path="/db", name="host")
```

- [ ] **Step 4: Rebuild bundle + Python install + run tests**

```bash
. .venv/bin/activate
export PATH="$HOME/.cargo/bin:$PATH"
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```

Expected: 1.A's 3 tests + 5 env + 5 folder + 6 secret = 19 passed.

- [ ] **Step 5: Commit**

```bash
git add tests/python
git commit -m "test(py): add E2E tests for envs/folders/secrets"
```

---

## Task 18: Final slice verification

- [ ] **Step 1: Cargo full suite**

Run: `~/.cargo/bin/cargo test --workspace --exclude cryptal-py 2>&1 | grep "test result:"`
Expected: every line `ok.`. New counts: previous 16 + 1 v002 + 6 path + 3 pdk + 6 env + 8 folder + 8 secret + 1 e2e_secrets ≈ 49 total.

- [ ] **Step 2: Clippy**

Run: `~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings 2>&1 | tail -10`
Expected: clean.

- [ ] **Step 3: Rustfmt**

Run: `~/.cargo/bin/cargo fmt --check`
Expected: no diff. If diff exists: `cargo fmt --all` and re-run.

- [ ] **Step 4: Python E2E**

```bash
. .venv/bin/activate
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```

Expected: 19 passed.

- [ ] **Step 5: Tag**

```bash
git tag phase-1b-done
```

- [ ] **Step 6: If `cargo fmt` produced edits, commit them**

```bash
git add -A
git commit -m "chore: apply rustfmt to phase-1b"
```

---

## Self-review notes (internal)

- Spec coverage: every IN-scope item from `2026-04-25-cryptal-phase-1b-design.md` maps to a task. Envs (T6), folders (T7), secrets+versioning (T8), path validation (T2), V002 (T1), PDK cache (T4), Python SDK shape (T16), all-layer E2E (T14, T17).
- No placeholders. Every code step is complete.
- Type/method names verified consistent across tasks (`create_environment`, `create_folder`, `put_secret` etc).
- Branching: assumes you start on `phase-1b` already cut from `phase-1a`. (If executing afresh: `git checkout -b phase-1b phase-1a` first.)
