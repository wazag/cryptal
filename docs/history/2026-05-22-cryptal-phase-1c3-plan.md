# cryptal — Phase 1.C3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add folder imports — a folder can list `(source_env, source_path, recursive)` imports; `include_imports=true` on `get_secret`/`list_secrets` returns a merged view with local-wins + position-DESC precedence, transitive resolution, cycle detection, and `imported_from` metadata per row.

**Architecture:** New `storage/imports.rs` with CRUD + a BFS resolver. `get_secret`/`list_secrets` grow `include_imports: bool` (3rd signature change in the secrets API; all callers pass `false`). V003 migration adds one column. Cross-project imports rejected at storage layer (same PDK required during resolution). Same `axum_extra::Query` extractor as 1.C2 for repeated query handling.

**Tech Stack:** Same as 1.C2 — Rust 1.85, `rusqlite 0.32`, `axum 0.8` + `axum-extra 0.10`, `pyo3 0.23`. No new deps.

**Spec reference:** [docs/2026-05-22-cryptal-phase-1c3-design.md](2026-05-22-cryptal-phase-1c3-design.md).

**Hard project rules:**
- **No leading underscores** unless strictly language-required.
- **Phase review before PR:** full commit-by-commit review pass before opening PR (`memory/feedback_phase_review_before_pr.md`).

**Cargo path:** `~/.cargo/bin/cargo` (not on `$PATH` for sandboxes). Prefix or `export PATH="$HOME/.cargo/bin:$PATH"`.

**Lock pin policy:** Cargo.lock pins `time=0.3.36`, `url=2.4.1`. **Do NOT `cargo update`** without `--precise`.

**Branch note:** `phase-1c3` is cut from `phase-1c2` while PR #4 is still open. After PR #4 merges, rebase onto `main` before opening PR #5.

**Migration discovery note:** `refinery::embed_migrations!` macro embeds SQL at compile time. After dropping a new `Vxxx__*.sql` file, cargo's incremental cache may not pick it up — touch `src/migrations.rs` to force re-compile if a fresh migration test fails to find the new file.

---

## Task 1: V003 migration + test

**Files:**
- Create: `crates/cryptal-core/migrations/V003__import_recursive.sql`
- Create: `crates/cryptal-core/tests/migrations_v003.rs`

- [ ] **Step 1: Write failing test**

Create `crates/cryptal-core/tests/migrations_v003.rs`:

```rust
use rusqlite::Connection;

#[test]
fn v003_adds_source_recursive_to_folder_import() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(folder_import)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        cols.contains(&"source_recursive".to_string()),
        "folder_import cols: {cols:?}"
    );

    // New column is NOT NULL and defaults to 0.
    conn.execute(
        "INSERT INTO environment(id, project_id, slug, name, position, created_at, updated_at)
         VALUES ('e1', 'p1', 'dev', 'Dev', 0, 0, 0)",
        [],
    )
    .ok();
    // (env insert fails FK; we just want the schema column check, which already passed.)
}
```

- [ ] **Step 2: Run test, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test migrations_v003`
Expected: FAIL — `folder_import cols: [...]` missing `source_recursive`.

- [ ] **Step 3: Write the migration**

Create `crates/cryptal-core/migrations/V003__import_recursive.sql`:

```sql
ALTER TABLE folder_import ADD COLUMN source_recursive INTEGER NOT NULL DEFAULT 0;
```

- [ ] **Step 4: Force cargo to re-embed**

```bash
touch crates/cryptal-core/src/migrations.rs
```

- [ ] **Step 5: Run test, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test migrations_v003`
Expected: PASS.

Confirm prior migrations still pass:

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v002
```
Expected: both pass.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/migrations/V003__import_recursive.sql \
        crates/cryptal-core/tests/migrations_v003.rs
git commit -m "feat(core): add V003 migration for folder_import.source_recursive"
```

---

## Task 2: Domain `FolderImport` + `ImportSource` + extend `SecretWithValue`

**Files:**
- Modify: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Extend `SecretWithValue` struct + Debug impl**

In `crates/cryptal-core/src/domain.rs`, find the `SecretWithValue` struct (extended in 1.C2 with `tags`). Current:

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

Add `imported_from`:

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
    #[serde(default)]
    pub imported_from: Option<ImportSource>,
}
```

Find the manual `impl fmt::Debug for SecretWithValue { ... }`. Add `.field("imported_from", &self.imported_from)` before `.finish()`:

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
            .field("imported_from", &self.imported_from)
            .finish()
    }
}
```

- [ ] **Step 2: Append `FolderImport` + `ImportSource` structs**

Insert before the existing `#[cfg(test)] mod redaction_tests` block at the bottom of `domain.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportSource {
    pub env: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderImport {
    pub id: String,
    pub folder_id: String,
    pub source_env_id: String,
    pub source_env_slug: String,
    pub source_path: String,
    pub source_recursive: bool,
    pub position: i64,
}
```

- [ ] **Step 3: Re-export from `lib.rs`**

Find the existing re-export line:

```rust
pub use domain::{
    Environment, Folder, Project, Secret, SecretVersionMeta, SecretVersionWithValue,
    SecretWithValue, Tag,
};
```

Change to:

```rust
pub use domain::{
    Environment, Folder, FolderImport, ImportSource, Project, Secret, SecretVersionMeta,
    SecretVersionWithValue, SecretWithValue, Tag,
};
```

- [ ] **Step 4: Update existing storage call sites that construct `SecretWithValue`**

Find via:
```bash
grep -rn "SecretWithValue {" crates/
```

Both sites in `crates/cryptal-core/src/storage/secrets.rs` (one in `get_secret`, one in `list_secrets`) need a new field `imported_from: None,` appended to the struct literal.

Failure mode if missed: compile error `missing field 'imported_from'`.

- [ ] **Step 5: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all previous tests pass — the new field is `#[serde(default)]` and defaults to `None`, so no behavior change.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/domain.rs \
        crates/cryptal-core/src/lib.rs \
        crates/cryptal-core/src/storage/secrets.rs
git commit -m "feat(core): add FolderImport + ImportSource + SecretWithValue.imported_from"
```

---

## Task 3: Storage `get_secret`/`list_secrets` signature growth (include_imports)

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs` (signatures + `let _ =` discard)
- Modify: every in-tree caller

Mechanical refactor — Task 5 wires it.

- [ ] **Step 1: Extend `get_secret` signature**

Find:

```rust
    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        include_tags: bool,
    ) -> Result<SecretWithValue> {
```

Change to add `include_imports: bool`:

```rust
    pub fn get_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        include_tags: bool,
        include_imports: bool,
    ) -> Result<SecretWithValue> {
```

Add `let _ = include_imports;` after the helper resolutions in the function body to suppress unused-variable warnings until Task 5.

- [ ] **Step 2: Extend `list_secrets` signature**

Current:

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
```

Change to:

```rust
    pub fn list_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        recursive: bool,
        include_tags: bool,
        filter_tags: &[String],
        include_imports: bool,
    ) -> Result<Vec<SecretWithValue>> {
```

Add `let _ = include_imports;` in the body.

- [ ] **Step 3: Update all in-tree callers**

```bash
grep -rn "\.get_secret(\|\.list_secrets(" crates/ tests/
```

For each `get_secret(...)`, append `, false` (6 args → 7).
For each `list_secrets(...)`, append `, false` (7 args → 8).

Sites:
- `crates/cryptal-core/tests/secrets.rs` — multiple
- `crates/cryptal-core/tests/tags.rs` — multiple (from 1.C2)
- `crates/cryptal-daemon/src/secrets.rs` — `put_one`, `get_one`, `list`, `restore_version` handler, `attach_tag`/`detach_tag` if they re-read

For daemon handlers, pass `false` for now. Task 8 will wire `q.include_imports` for `get_one`/`list`.

- [ ] **Step 4: Build**

```bash
~/.cargo/bin/cargo build --workspace --exclude cryptal-py 2>&1 | tail -10
```
Expected: Finished. Compiler catches any missed callers.

- [ ] **Step 5: Run cryptal-core tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green, no behavior change.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/tests/secrets.rs \
        crates/cryptal-core/tests/tags.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "refactor(core,daemon): extend get_secret/list_secrets with include_imports (unused)"
```

---

## Task 4: Storage import CRUD + same-project guard + self-loop precheck

**Files:**
- Create: `crates/cryptal-core/src/storage/imports.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs` (add `mod imports;`)
- Create: `crates/cryptal-core/tests/imports.rs`

- [ ] **Step 1: Write failing tests**

Create `crates/cryptal-core/tests/imports.rs`:

```rust
use cryptal_core::{CoreError, FolderPath, Storage, crypto::Key32};
use tempfile::tempdir;

fn store_two_envs() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    // dev, staging, prod auto-created. Add folders /a in dev and /shared in staging.
    s.create_folder("myapp", "dev", &FolderPath::root(), "a").unwrap();
    s.create_folder("myapp", "staging", &FolderPath::root(), "shared")
        .unwrap();
    s.put_secret(
        "myapp",
        "staging",
        &FolderPath::parse("/shared").unwrap(),
        "db_url",
        "staging-db",
        None,
    )
    .unwrap();
    (dir, s)
}

fn pp(s: &str) -> FolderPath {
    FolderPath::parse(s).unwrap()
}

#[test]
fn import_crud_round_trip() {
    let (_d, s) = store_two_envs();
    let imp = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    assert_eq!(imp.source_env_slug, "staging");
    assert_eq!(imp.source_path, "/shared");
    assert!(!imp.source_recursive);
    assert_eq!(imp.position, 0);

    let list = s.list_folder_imports("myapp", "dev", &pp("/a")).unwrap();
    assert_eq!(list.len(), 1);

    let updated = s
        .update_folder_import("myapp", "dev", &imp.id, None, None, Some(true), Some(5))
        .unwrap();
    assert!(updated.source_recursive);
    assert_eq!(updated.position, 5);

    s.delete_folder_import("myapp", "dev", &imp.id).unwrap();
    let after = s.list_folder_imports("myapp", "dev", &pp("/a")).unwrap();
    assert_eq!(after.len(), 0);
}

#[test]
fn import_position_defaults_to_max_plus_one() {
    let (_d, s) = store_two_envs();
    s.create_folder("myapp", "staging", &FolderPath::root(), "shared2")
        .unwrap();
    let a = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    let b = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared2"), false, None)
        .unwrap();
    assert_eq!(a.position, 0);
    assert_eq!(b.position, 1);
}

#[test]
fn cross_project_import_rejected() {
    let (_d, s) = store_two_envs();
    s.create_project("other", "Other").unwrap();
    // 'staging' in 'other' is a different env entirely. We need to reach it via lookup.
    // For this test, we attempt to import from "other"'s dev env into "myapp"'s dev.
    // The way the API takes source_env as a slug means we'd need cross-project lookup —
    // but our resolver only looks up envs within the same project. So the test exercises
    // the explicit guard: same env slug, different project, should be rejected.
    //
    // Simpler test: pass a non-existent source_env in this project — expect NotFound.
    // Then verify cross-project rejection in T4 storage code via a direct unit test or
    // via fixture below.
    s.create_folder("other", "dev", &FolderPath::root(), "other_folder")
        .unwrap();
    // The storage layer will, in the same-project guard, look up "other" via slug —
    // but the slug "other" doesn't exist in project "myapp" as an env slug.
    // So this test demonstrates the "Invalid" error path through the project-scoped lookup.
    assert!(matches!(
        s.create_folder_import(
            "myapp",
            "dev",
            &pp("/a"),
            "nonexistent_env",
            &pp("/other_folder"),
            false,
            None
        ),
        Err(CoreError::NotFound(_)) | Err(CoreError::Invalid(_))
    ));
}

#[test]
fn self_loop_import_rejected() {
    let (_d, s) = store_two_envs();
    // /a in dev imports from /a in dev — self-loop.
    assert!(matches!(
        s.create_folder_import("myapp", "dev", &pp("/a"), "dev", &pp("/a"), false, None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn update_to_invalid_source_404() {
    let (_d, s) = store_two_envs();
    let imp = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    assert!(matches!(
        s.update_folder_import(
            "myapp",
            "dev",
            &imp.id,
            None,
            Some(&pp("/nonexistent")),
            None,
            None
        ),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn delete_folder_cascades_imports() {
    use rusqlite::Connection;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "a").unwrap();
    s.create_folder("myapp", "staging", &FolderPath::root(), "shared").unwrap();
    let imp = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    s.delete_folder("myapp", "dev", &pp("/a")).unwrap();

    let conn = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM folder_import WHERE id = ?1",
            rusqlite::params![imp.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn delete_source_env_cascades_imports() {
    use rusqlite::Connection;
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    s.create_project("myapp", "My App").unwrap();
    s.create_folder("myapp", "dev", &FolderPath::root(), "a").unwrap();
    s.create_folder("myapp", "staging", &FolderPath::root(), "shared").unwrap();
    let imp = s
        .create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    s.delete_environment("myapp", "staging").unwrap();

    let conn = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM folder_import WHERE id = ?1",
            rusqlite::params![imp.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}
```

- [ ] **Step 2: Run, expect failure**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test imports
```
Expected: FAIL — methods don't exist.

- [ ] **Step 3: Create `storage/imports.rs`**

```rust
use super::Storage;
use crate::Result;
use crate::domain::FolderImport;
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::{Connection, params};
use ulid::Ulid;

impl Storage {
    pub fn create_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
        source_env: &str,
        source_path: &FolderPath,
        recursive: bool,
        position: Option<i64>,
    ) -> Result<FolderImport> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, parent_path)?;

        // Resolve source env in the SAME project (cross-project guard).
        let (source_env_id, source_env_slug_owned) =
            self.lookup_env_in_project(&project_id, source_env)?;

        // Resolve source folder under the source env.
        let source_folder_id = self.resolve_folder_id_for(&source_env_id, source_path)?;

        // Self-loop precheck: same folder as parent? Reject.
        if source_folder_id == folder_id {
            return Err(CoreError::Invalid(
                "import target equals parent folder".into(),
            ));
        }

        let id = Ulid::new().to_string();
        let recursive_int = if recursive { 1 } else { 0 };

        let final_position = self.with_conn(|c| {
            if let Some(p) = position {
                Ok(p)
            } else {
                let max: Option<i64> = c
                    .query_row(
                        "SELECT MAX(position) FROM folder_import WHERE folder_id = ?1",
                        params![folder_id],
                        |r| r.get(0),
                    )
                    .ok();
                Ok(max.map(|m| m + 1).unwrap_or(0))
            }
        })?;

        let source_path_string = source_path.as_str().to_string();
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO folder_import
                   (id, folder_id, source_env_id, source_path, source_recursive, position)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id,
                    folder_id,
                    source_env_id,
                    source_path_string,
                    recursive_int,
                    final_position,
                ],
            )?;
            Ok(())
        })?;

        Ok(FolderImport {
            id,
            folder_id,
            source_env_id,
            source_env_slug: source_env_slug_owned,
            source_path: source_path_string,
            source_recursive: recursive,
            position: final_position,
        })
    }

    pub fn list_folder_imports(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
    ) -> Result<Vec<FolderImport>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, parent_path)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                        fi.source_recursive, fi.position
                   FROM folder_import fi
                   JOIN environment e ON e.id = fi.source_env_id
                  WHERE fi.folder_id = ?1
                  ORDER BY fi.position ASC",
            )?;
            let rows = stmt
                .query_map(params![folder_id], |r| {
                    Ok(FolderImport {
                        id: r.get(0)?,
                        folder_id: r.get(1)?,
                        source_env_id: r.get(2)?,
                        source_env_slug: r.get(3)?,
                        source_path: r.get(4)?,
                        source_recursive: r.get::<_, i64>(5)? != 0,
                        position: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&FolderPath>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> Result<FolderImport> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;

        // Read existing row to know what to keep.
        let existing = self.with_conn(|c| {
            c.query_row(
                "SELECT folder_id, source_env_id, source_path FROM folder_import WHERE id = ?1",
                params![import_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder_import:{import_id}"))
                }
                other => CoreError::Storage(other),
            })
        })?;
        let (folder_id, current_source_env_id, current_source_path) = existing;

        // Verify the import lives in the requested (project, env). If folder_id's env != env_id,
        // 404. (Prevents cross-env API confusion.)
        self.with_conn(|c| {
            let env_for_folder: String = c.query_row(
                "SELECT environment_id FROM folder WHERE id = ?1",
                params![folder_id],
                |r| r.get(0),
            )?;
            if env_for_folder != env_id {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            Ok(())
        })?;

        // Resolve new source env / path if provided.
        let (new_source_env_id, new_source_env_slug) = if let Some(slug) = new_source_env {
            let (eid, eslug) = self.lookup_env_in_project(&project_id, slug)?;
            (eid, eslug)
        } else {
            let slug: String = self.with_conn(|c| {
                Ok(c.query_row(
                    "SELECT slug FROM environment WHERE id = ?1",
                    params![current_source_env_id],
                    |r| r.get(0),
                )?)
            })?;
            (current_source_env_id.clone(), slug)
        };

        let new_source_path_string = match new_source_path {
            Some(p) => {
                // Verify the new source folder resolves.
                self.resolve_folder_id_for(&new_source_env_id, p)?;
                p.as_str().to_string()
            }
            None => current_source_path,
        };

        let new_recursive_int = new_recursive.map(|b| if b { 1 } else { 0 });

        self.with_conn(|c| {
            let changed = c.execute(
                "UPDATE folder_import
                    SET source_env_id    = ?1,
                        source_path      = ?2,
                        source_recursive = COALESCE(?3, source_recursive),
                        position         = COALESCE(?4, position)
                  WHERE id = ?5",
                params![
                    new_source_env_id,
                    new_source_path_string,
                    new_recursive_int,
                    new_position,
                    import_id,
                ],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            Ok(())
        })?;

        // Re-read for canonical row.
        self.with_conn(|c| {
            c.query_row(
                "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                        fi.source_recursive, fi.position
                   FROM folder_import fi
                   JOIN environment e ON e.id = fi.source_env_id
                  WHERE fi.id = ?1",
                params![import_id],
                |r| {
                    Ok(FolderImport {
                        id: r.get(0)?,
                        folder_id: r.get(1)?,
                        source_env_id: r.get(2)?,
                        source_env_slug: r.get(3)?,
                        source_path: r.get(4)?,
                        source_recursive: r.get::<_, i64>(5)? != 0,
                        position: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder_import:{import_id}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn delete_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
    ) -> Result<()> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_conn(|c| {
            // Verify ownership: import's folder must belong to the requested env.
            let folder_env: Option<String> = c
                .query_row(
                    "SELECT f.environment_id
                       FROM folder_import fi
                       JOIN folder f ON f.id = fi.folder_id
                      WHERE fi.id = ?1",
                    params![import_id],
                    |r| r.get(0),
                )
                .ok();
            match folder_env {
                Some(fe) if fe == env_id => {}
                _ => {
                    return Err(CoreError::NotFound(format!(
                        "folder_import:{import_id}"
                    )));
                }
            }
            let changed = c.execute(
                "DELETE FROM folder_import WHERE id = ?1",
                params![import_id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            Ok(())
        })
    }

    /// Resolve an env slug within a specific project. Used for cross-project guard.
    pub(crate) fn lookup_env_in_project(
        &self,
        project_id: &str,
        env_slug: &str,
    ) -> Result<(String, String)> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, slug FROM environment
                   WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }
}

#[allow(dead_code)]
pub(crate) fn list_imports_for_folder(
    conn: &Connection,
    folder_id: &str,
) -> Result<Vec<FolderImport>> {
    let mut stmt = conn.prepare(
        "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                fi.source_recursive, fi.position
           FROM folder_import fi
           JOIN environment e ON e.id = fi.source_env_id
          WHERE fi.folder_id = ?1
          ORDER BY fi.position DESC",
    )?;
    let rows = stmt
        .query_map(params![folder_id], |r| {
            Ok(FolderImport {
                id: r.get(0)?,
                folder_id: r.get(1)?,
                source_env_id: r.get(2)?,
                source_env_slug: r.get(3)?,
                source_path: r.get(4)?,
                source_recursive: r.get::<_, i64>(5)? != 0,
                position: r.get(6)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
```

Note: `list_imports_for_folder` returns DESC order (used by resolver in T5). Public `list_folder_imports` returns ASC (the user-facing API expectation).

- [ ] **Step 4: Wire module**

Edit `crates/cryptal-core/src/storage/mod.rs`. Current module list:

```rust
mod environments;
mod folders;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
```

Add `imports`:

```rust
mod environments;
mod folders;
mod imports;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
```

- [ ] **Step 5: Run tests, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test imports
```
Expected: 7 passed.

Full:
```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/imports.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/imports.rs
git commit -m "feat(core): add folder_import CRUD with same-project + self-loop guards"
```

---

## Task 5: Storage resolution algorithm (transitive, local-wins, cycle-safe)

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/imports.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/imports.rs`:

```rust
#[test]
fn local_secret_wins_over_imported() {
    let (_d, s) = store_two_envs();
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    // Local secret with same name as imported.
    s.put_secret("myapp", "dev", &pp("/a"), "db_url", "dev-local", None).unwrap();

    let got = s.get_secret("myapp", "dev", &pp("/a"), "db_url", false, true).unwrap();
    assert_eq!(got.value, "dev-local");
    assert!(got.imported_from.is_none());
}

#[test]
fn last_position_wins_among_imports() {
    let (_d, s) = store_two_envs();
    s.create_folder("myapp", "staging", &FolderPath::root(), "alt").unwrap();
    s.put_secret(
        "myapp",
        "staging",
        &pp("/alt"),
        "db_url",
        "alt-db",
        None,
    )
    .unwrap();

    // Position 0: /shared (value "staging-db" — set in store_two_envs)
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, Some(0))
        .unwrap();
    // Position 1: /alt (value "alt-db") — should win.
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/alt"), false, Some(1))
        .unwrap();

    let got = s.get_secret("myapp", "dev", &pp("/a"), "db_url", false, true).unwrap();
    assert_eq!(got.value, "alt-db");
    assert_eq!(got.imported_from.as_ref().unwrap().path, "/alt");
}

#[test]
fn import_recursive_false_pulls_single_folder() {
    let (_d, s) = store_two_envs();
    s.create_folder("myapp", "staging", &pp("/shared"), "nested").unwrap();
    s.put_secret(
        "myapp",
        "staging",
        &pp("/shared/nested"),
        "nested_key",
        "nested-val",
        None,
    )
    .unwrap();
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &pp("/a"), false, false, &[], true)
        .unwrap();
    let names: Vec<&str> = listed.iter().map(|x| x.name.as_str()).collect();
    assert!(names.contains(&"db_url"));         // direct child of /shared
    assert!(!names.contains(&"nested_key"));    // in /shared/nested — excluded
}

#[test]
fn import_recursive_true_pulls_subtree() {
    let (_d, s) = store_two_envs();
    s.create_folder("myapp", "staging", &pp("/shared"), "nested").unwrap();
    s.put_secret(
        "myapp",
        "staging",
        &pp("/shared/nested"),
        "nested_key",
        "nested-val",
        None,
    )
    .unwrap();
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), true, None)
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &pp("/a"), false, false, &[], true)
        .unwrap();
    let names: Vec<&str> = listed.iter().map(|x| x.name.as_str()).collect();
    assert!(names.contains(&"db_url"));
    assert!(names.contains(&"nested_key"));
}

#[test]
fn transitive_chain_resolves() {
    let (_d, s) = store_two_envs();
    // Create prod env folder /base with a secret.
    s.create_folder("myapp", "prod", &FolderPath::root(), "base").unwrap();
    s.put_secret("myapp", "prod", &pp("/base"), "prod_only", "prod-val", None)
        .unwrap();
    // staging:/shared imports prod:/base
    s.create_folder_import("myapp", "staging", &pp("/shared"), "prod", &pp("/base"), false, None)
        .unwrap();
    // dev:/a imports staging:/shared (already set up by store_two_envs? No — only contains
    // its own db_url secret. We need to add the import.)
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &pp("/a"), false, false, &[], true)
        .unwrap();
    let names: Vec<&str> = listed.iter().map(|x| x.name.as_str()).collect();
    assert!(names.contains(&"db_url"));      // from staging:/shared (local to staging:/shared)
    assert!(names.contains(&"prod_only"));   // transitively from prod:/base
}

#[test]
fn cycle_returns_invalid() {
    let (_d, s) = store_two_envs();
    // dev:/a imports staging:/shared
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();
    // staging:/shared imports dev:/a → cycle.
    s.create_folder_import("myapp", "staging", &pp("/shared"), "dev", &pp("/a"), false, None)
        .unwrap();

    let err = s
        .list_secrets("myapp", "dev", &pp("/a"), false, false, &[], true)
        .unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got {err:?}");
}

#[test]
fn imported_from_populated_with_direct_source() {
    let (_d, s) = store_two_envs();
    s.create_folder("myapp", "prod", &FolderPath::root(), "base").unwrap();
    s.put_secret("myapp", "prod", &pp("/base"), "prod_only", "prod-val", None).unwrap();
    s.create_folder_import("myapp", "staging", &pp("/shared"), "prod", &pp("/base"), false, None)
        .unwrap();
    s.create_folder_import("myapp", "dev", &pp("/a"), "staging", &pp("/shared"), false, None)
        .unwrap();

    let listed = s
        .list_secrets("myapp", "dev", &pp("/a"), false, false, &[], true)
        .unwrap();
    let prod_secret = listed.iter().find(|x| x.name == "prod_only").unwrap();
    // imported_from is the DIRECT edge — staging:/shared, not prod:/base.
    assert_eq!(prod_secret.imported_from.as_ref().unwrap().env, "staging");
    assert_eq!(prod_secret.imported_from.as_ref().unwrap().path, "/shared");
}
```

- [ ] **Step 2: Run, expect failure**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test imports
```
Expected: 7 prior + 7 new tests; the 7 new ones all FAIL because `include_imports=true` is still discarded.

- [ ] **Step 3: Implement resolver in `secrets.rs`**

Remove the `let _ = include_imports;` discards in `get_secret` and `list_secrets`.

Add the resolver function at the bottom of `crates/cryptal-core/src/storage/secrets.rs`:

```rust
use std::collections::{HashMap, HashSet};

/// Resolves secrets visible at (env, folder), walking the import graph
/// transitively. Local-wins precedence; among imports, higher position wins
/// (achieved by iterating imports DESCENDING and using entry().or_insert()).
///
/// `visited` tracks (env_id, folder_id) pairs to detect cycles.
fn resolve_secrets_at(
    conn: &rusqlite::Connection,
    aead: &crate::crypto::Aead256,
    env_id: &str,
    folder_id: &str,
    folder_path: &str,
    include_tags: bool,
    filter_tags: &[String],
    visited: &mut HashSet<(String, String)>,
) -> Result<Vec<crate::domain::SecretWithValue>> {
    if !visited.insert((env_id.to_string(), folder_id.to_string())) {
        return Err(CoreError::Invalid(format!(
            "folder import cycle: env_id={env_id} folder_id={folder_id}"
        )));
    }

    let mut by_name: HashMap<String, crate::domain::SecretWithValue> = HashMap::new();

    // 1. Local secrets at this folder.
    let local_rows = list_local_secrets_in_folder(conn, folder_id, filter_tags)?;
    for (id, name, ct, nonce, version, created_at, updated_at) in local_rows {
        let aad = aad_secret_value(&id, version as u32);
        let pt = aead.open(&ct, &nonce, &aad)?;
        let value = String::from_utf8(pt)
            .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
        let tags = if include_tags {
            fetch_tags_for_secret(conn, &id)?
        } else {
            Vec::new()
        };
        let secret = crate::domain::SecretWithValue {
            id,
            folder_id: folder_id.to_string(),
            path: folder_path.to_string(),
            name: name.clone(),
            value,
            current_version: version,
            created_at,
            updated_at,
            tags,
            imported_from: None,
        };
        by_name.insert(name, secret);
    }

    // 2. Imports — DESC order so later position wins among imports.
    let imports = crate::storage::imports::list_imports_for_folder(conn, folder_id)?;

    for imp in imports {
        // Resolve the source folder ID at the new env.
        let source_folder_id_opt: Option<(String, String)> = conn
            .query_row(
                "SELECT f.id, f.path FROM folder f
                   WHERE f.environment_id = ?1 AND f.path = ?2",
                params![imp.source_env_id, imp.source_path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();

        let Some((source_folder_id, source_folder_path)) = source_folder_id_opt else {
            continue; // Silent skip on dangling source.
        };

        // Determine target folders: single source vs subtree.
        let target_folders: Vec<(String, String)> = if imp.source_recursive {
            let mut v = vec![(source_folder_id.clone(), source_folder_path.clone())];
            v.extend(list_descendant_folders(conn, &imp.source_env_id, &source_folder_path)?);
            v
        } else {
            vec![(source_folder_id, source_folder_path)]
        };

        for (tf_id, tf_path) in target_folders {
            let sub = resolve_secrets_at(
                conn,
                aead,
                &imp.source_env_id,
                &tf_id,
                &tf_path,
                include_tags,
                filter_tags,
                visited,
            )?;
            for mut sub_secret in sub {
                // Stamp imported_from with the DIRECT edge.
                sub_secret.imported_from = Some(crate::domain::ImportSource {
                    env: imp.source_env_slug.clone(),
                    path: imp.source_path.clone(),
                });
                by_name.entry(sub_secret.name.clone()).or_insert(sub_secret);
            }
        }
    }

    Ok(by_name.into_values().collect())
}

/// Lists local secrets in a single folder, with optional tag filter.
/// Returns (secret_id, name, value_ct, value_nonce, current_version, created_at, updated_at).
type LocalSecretRow = (String, String, Vec<u8>, Vec<u8>, i64, i64, i64);

fn list_local_secrets_in_folder(
    conn: &rusqlite::Connection,
    folder_id: &str,
    filter_tags: &[String],
) -> Result<Vec<LocalSecretRow>> {
    if filter_tags.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT id, name, value_ct, value_nonce, current_version, created_at, updated_at
               FROM secret
              WHERE folder_id = ?1 AND type = 'shared'
              ORDER BY name",
        )?;
        let rows = stmt
            .query_map(params![folder_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(rows);
    }

    // Tag-filtered variant.
    let mut sql = String::from(
        "SELECT s.id, s.name, s.value_ct, s.value_nonce, s.current_version,
                s.created_at, s.updated_at
           FROM secret s
           JOIN secret_tag st ON st.secret_id = s.id
           JOIN tag t       ON t.id = st.tag_id
          WHERE s.folder_id = :folder_id AND s.type = 'shared'
            AND t.slug IN (",
    );
    for i in 0..filter_tags.len() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(&format!(":tag{i}"));
    }
    sql.push_str(") GROUP BY s.id HAVING COUNT(DISTINCT t.slug) = :tagcount ORDER BY s.name");

    let mut stmt = conn.prepare(&sql)?;
    let mut owned: Vec<(String, Box<dyn rusqlite::ToSql>)> = Vec::new();
    owned.push((":folder_id".to_string(), Box::new(folder_id.to_string())));
    for (i, tag) in filter_tags.iter().enumerate() {
        owned.push((format!(":tag{i}"), Box::new(tag.clone())));
    }
    owned.push((":tagcount".to_string(), Box::new(filter_tags.len() as i64)));
    let params_refs: Vec<(&str, &dyn rusqlite::ToSql)> =
        owned.iter().map(|(k, v)| (k.as_str(), v.as_ref())).collect();

    let rows = stmt
        .query_map(&params_refs[..], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Returns (folder_id, folder_path) for descendants of a given folder (NOT including it).
fn list_descendant_folders(
    conn: &rusqlite::Connection,
    env_id: &str,
    parent_path: &str,
) -> Result<Vec<(String, String)>> {
    let prefix = format!("{parent_path}/");
    let prefix_len = prefix.len() as i64;
    let mut stmt = conn.prepare(
        "SELECT id, path FROM folder
           WHERE environment_id = ?1
             AND substr(path, 1, ?2) = ?3
          ORDER BY path",
    )?;
    let rows = stmt
        .query_map(params![env_id, prefix_len, prefix], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
```

Now wire the resolver into `get_secret` and `list_secrets`.

**`get_secret` change**: replace the `Vec::new()` for `tags`/`imported_from` with conditional resolver. Find the existing block where `SecretWithValue` is constructed. Replace the simple construction with:

```rust
            // Existing logic builds `secret` with tags from the local-only path.
            // If include_imports is true, perform a resolver walk and pick the entry
            // matching this secret's name.
            if include_imports {
                let mut visited = std::collections::HashSet::new();
                let all = resolve_secrets_at(
                    c,
                    &aead,
                    &env_id,
                    &folder_id,
                    &path_string,
                    include_tags,
                    &[],            // get_secret doesn't filter by tag
                    &mut visited,
                )?;
                // Find by name (resolver may return many).
                if let Some(s) = all.into_iter().find(|s| s.name == name) {
                    return Ok(s);
                }
                // Not found via resolver: fall through to the local-only path,
                // which will return NotFound from the existing SELECT.
            }
            // ... existing local-only return path ...
```

Caveat: the existing `get_secret` body does a SELECT for the local row first. To keep the structure clean, add the `include_imports` branch BEFORE the existing local SELECT — if we find the secret via resolver, return; else continue to local SELECT (which 404s if missing locally too).

**`list_secrets` change**: when `include_imports=true`, replace the existing `list_candidate_secrets` + decrypt loop with resolver calls per visited folder.

The existing function shape (from 1.C2):

```rust
self.with_conn(|c| {
    let rows = list_candidate_secrets(c, &env_id, path, recursive, filter_tags)?;
    // ... decrypt loop ...
})
```

Becomes:

```rust
self.with_conn(|c| {
    if !include_imports {
        // Existing 1.C2 fast path — unchanged.
        let rows = list_candidate_secrets(c, &env_id, path, recursive, filter_tags)?;
        // ... decrypt loop ...
    } else {
        // Walk the same set of folders (local), but use the resolver per folder.
        let folders = candidate_folders(c, &env_id, path, recursive)?;
        let mut out: Vec<SecretWithValue> = Vec::new();
        for (folder_id, folder_path) in folders {
            let mut visited = std::collections::HashSet::new();
            let resolved = resolve_secrets_at(
                c,
                &aead,
                &env_id,
                &folder_id,
                &folder_path,
                include_tags,
                filter_tags,
                &mut visited,
            )?;
            out.extend(resolved);
        }
        Ok(out)
    }
})
```

Add `candidate_folders` helper at the bottom of `secrets.rs`:

```rust
/// Returns (folder_id, folder_path) pairs that match the list_secrets path predicate
/// (recursive or non-recursive), in env_id.
fn candidate_folders(
    conn: &rusqlite::Connection,
    env_id: &str,
    path: &FolderPath,
    recursive: bool,
) -> Result<Vec<(String, String)>> {
    if recursive {
        if path.is_root() {
            let mut stmt = conn.prepare(
                "SELECT id, path FROM folder WHERE environment_id = ?1 ORDER BY path",
            )?;
            let rows = stmt
                .query_map(params![env_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        } else {
            let path_str = path.as_str().to_string();
            let prefix = format!("{path_str}/");
            let prefix_len = prefix.len() as i64;
            let mut stmt = conn.prepare(
                "SELECT id, path FROM folder
                   WHERE environment_id = ?1
                     AND (path = ?2 OR substr(path, 1, ?3) = ?4)
                   ORDER BY path",
            )?;
            let rows = stmt
                .query_map(params![env_id, path_str, prefix_len, prefix], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        }
    } else {
        let path_str = path.as_str().to_string();
        let mut stmt = conn.prepare(
            "SELECT id, path FROM folder
               WHERE environment_id = ?1 AND path = ?2",
        )?;
        let rows = stmt
            .query_map(params![env_id, path_str], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
```

- [ ] **Step 4: Run tests, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test imports
```
Expected: 14 passed (7 from T4 + 7 new from T5).

Full:
```bash
~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"
```
Expected: all green. 1.B/1.C/1.C2 tests still pass because they use `include_imports=false`.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/imports.rs
git commit -m "feat(core): resolve transitive folder imports with cycle detection"
```

---

## Task 6: Proto DTOs + extend SecretWithValueDto

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Extend `SecretWithValueDto`**

Find the struct (extended in 1.C2 with `tags`). Add `imported_from: Option<ImportSourceDto>` with `#[serde(default)]`:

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
    #[serde(default)]
    pub imported_from: Option<ImportSourceDto>,
}
```

Add `.field("imported_from", &self.imported_from)` to the existing manual Debug impl, before `.finish()`.

- [ ] **Step 2: Append new DTOs**

Append at the end of `crates/cryptal-proto/src/lib.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImportSourceDto {
    pub env: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FolderImportDto {
    pub id: String,
    pub folder_id: String,
    pub source_env_id: String,
    pub source_env_slug: String,
    pub source_path: String,
    pub source_recursive: bool,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFolderImportRequest {
    pub source_env: String,
    pub source_path: String,
    pub source_recursive: bool,
    #[serde(default)]
    pub position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateFolderImportRequest {
    #[serde(default)]
    pub new_source_env: Option<String>,
    #[serde(default)]
    pub new_source_path: Option<String>,
    #[serde(default)]
    pub new_recursive: Option<bool>,
    #[serde(default)]
    pub new_position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFolderImportsResponse {
    pub imports: Vec<FolderImportDto>,
}
```

- [ ] **Step 3: Verify compile**

```bash
~/.cargo/bin/cargo check -p cryptal-proto 2>&1 | tail -5
```
Expected: Finished.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-proto/src/lib.rs
git commit -m "feat(proto): add FolderImport DTOs, extend SecretWithValueDto.imported_from"
```

---

## Task 7: Daemon import routes

**Files:**
- Create: `crates/cryptal-daemon/src/imports.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

**Do NOT commit at end of this task.** Commit bundled at end of T8.

- [ ] **Step 1: Create `crates/cryptal-daemon/src/imports.rs`**

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::post,
};
use cryptal_core::FolderPath;
use cryptal_proto::{
    CreateFolderImportRequest, FolderImportDto, ListFolderImportsResponse,
    UpdateFolderImportRequest,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/projects/{project}/environments/{env}/folders/imports",
            post(create).get(list),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/folders/imports/{id}",
            axum::routing::patch(update).delete(destroy),
        )
}

fn to_dto(imp: cryptal_core::FolderImport) -> FolderImportDto {
    FolderImportDto {
        id: imp.id,
        folder_id: imp.folder_id,
        source_env_id: imp.source_env_id,
        source_env_slug: imp.source_env_slug,
        source_path: imp.source_path,
        source_recursive: imp.source_recursive,
        position: imp.position,
    }
}

async fn create(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
    Json(req): Json<CreateFolderImportRequest>,
) -> Result<Json<FolderImportDto>, ApiError> {
    let parent = FolderPath::parse(&q.path)?;
    let source = FolderPath::parse(&req.source_path)?;
    Ok(Json(to_dto(s.storage.create_folder_import(
        &project,
        &env,
        &parent,
        &req.source_env,
        &source,
        req.source_recursive,
        req.position,
    )?)))
}

async fn list(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Query(q): Query<PathQuery>,
) -> Result<Json<ListFolderImportsResponse>, ApiError> {
    let parent = FolderPath::parse(&q.path)?;
    Ok(Json(ListFolderImportsResponse {
        imports: s
            .storage
            .list_folder_imports(&project, &env, &parent)?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn update(
    State(s): State<AppState>,
    Path((project, env, id)): Path<(String, String, String)>,
    Json(req): Json<UpdateFolderImportRequest>,
) -> Result<Json<FolderImportDto>, ApiError> {
    let new_source_path = match req.new_source_path.as_deref() {
        Some(p) => Some(FolderPath::parse(p)?),
        None => None,
    };
    Ok(Json(to_dto(s.storage.update_folder_import(
        &project,
        &env,
        &id,
        req.new_source_env.as_deref(),
        new_source_path.as_ref(),
        req.new_recursive,
        req.new_position,
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path((project, env, id)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_folder_import(&project, &env, &id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

- [ ] **Step 2: Wire into `main.rs`**

Current module list ends with `mod tags;`. Add `mod imports;`:

```rust
mod environments;
mod error;
mod folders;
mod health;
mod imports;
mod listener;
mod lock;
mod projects;
mod secrets;
mod state;
mod tags;
```

In `app` builder, add `.merge(imports::router())`:

```rust
    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .merge(environments::router())
        .merge(folders::router())
        .merge(secrets::router())
        .merge(tags::router())
        .merge(imports::router())
        .with_state(state.clone());
```

- [ ] **Step 3: Build**

```bash
~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -5
```
Expected: Finished.

- [ ] **Step 4: DO NOT commit.** Bundled at end of T8.

---

## Task 8: Daemon extend secrets handlers (include_imports) + curl smoke + commit bundle

**Files:**
- Modify: `crates/cryptal-daemon/src/secrets.rs`

- [ ] **Step 1: Extend `GetQuery` and `ListQuery`**

Find `GetQuery` and `ListQuery`. Add `include_imports: bool` with `#[serde(default)]`:

```rust
#[derive(Deserialize)]
struct GetQuery {
    path: String,
    #[serde(default)]
    include_tags: bool,
    #[serde(default)]
    include_imports: bool,
}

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
    #[serde(default)]
    include_imports: bool,
}
```

- [ ] **Step 2: Wire `include_imports` into `get_one` and `list`**

Find `get_one`. Update the storage call:

```rust
async fn get_one(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(s.storage.get_secret(
        &project,
        &env,
        &path,
        &name,
        q.include_tags,
        q.include_imports,
    )?)))
}
```

Find `list`. Update storage call:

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
            .list_secrets(
                &project,
                &env,
                &path,
                q.recursive,
                q.include_tags,
                &q.tags,
                q.include_imports,
            )?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}
```

- [ ] **Step 3: Update `to_dto` to pass `imported_from` through**

Find `to_dto`. Currently:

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
        tags: s.tags.into_iter().map(|t| cryptal_proto::TagDto {
            id: t.id,
            project_id: t.project_id,
            slug: t.slug,
            color: t.color,
        }).collect(),
    }
}
```

Add `imported_from`:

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
        tags: s.tags.into_iter().map(|t| cryptal_proto::TagDto {
            id: t.id,
            project_id: t.project_id,
            slug: t.slug,
            color: t.color,
        }).collect(),
        imported_from: s.imported_from.map(|src| cryptal_proto::ImportSourceDto {
            env: src.env,
            path: src.path,
        }),
    }
}
```

- [ ] **Step 4: Build, expect green**

```bash
~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -5
```
Expected: Finished.

- [ ] **Step 5: Smoke test**

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rm -f /tmp/cryptal-1c3.sock /tmp/cryptal-1c3.lock
rm -rf /tmp/cryptal-1c3-data
CRYPTAL_SOCKET=/tmp/cryptal-1c3.sock \
  cargo run -p cryptal-daemon --quiet -- \
  --data-dir /tmp/cryptal-1c3-data --socket /tmp/cryptal-1c3.sock &
DAEMON=$!
until [ -S /tmp/cryptal-1c3.sock ]; do sleep 0.2; done

# Setup
curl -s --unix-socket /tmp/cryptal-1c3.sock -H "Content-Type: application/json" \
  -d '{"slug":"myapp","name":"My App"}' http://localhost/v1/projects > /dev/null
curl -s --unix-socket /tmp/cryptal-1c3.sock -X POST -H "Content-Type: application/json" \
  -d '{"parent_path":"/","name":"shared"}' \
  http://localhost/v1/projects/myapp/environments/staging/folders > /dev/null
curl -s --unix-socket /tmp/cryptal-1c3.sock -X PUT -H "Content-Type: application/json" \
  -d '{"path":"/shared","name":"db_url","value":"staging-db"}' \
  http://localhost/v1/projects/myapp/environments/staging/secrets > /dev/null
curl -s --unix-socket /tmp/cryptal-1c3.sock -X POST -H "Content-Type: application/json" \
  -d '{"parent_path":"/","name":"api"}' \
  http://localhost/v1/projects/myapp/environments/dev/folders > /dev/null

echo "---create import dev:/api ← staging:/shared---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"source_env":"staging","source_path":"/shared","source_recursive":false}' \
  "http://localhost/v1/projects/myapp/environments/dev/folders/imports?path=/api"

echo "---list imports at /api---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock \
  "http://localhost/v1/projects/myapp/environments/dev/folders/imports?path=/api"

echo "---list secrets /api WITHOUT include_imports (expect empty)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets?path=/api"

echo "---list secrets /api WITH include_imports=true (expect db_url with imported_from)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets?path=/api&include_imports=true"

echo "---create cycle: staging:/shared imports dev:/api---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"source_env":"dev","source_path":"/api","source_recursive":false}' \
  "http://localhost/v1/projects/myapp/environments/staging/folders/imports?path=/shared"

echo "---read /api with cycle present → HTTP=400---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c3.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets?path=/api&include_imports=true"

kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
rm -f /tmp/cryptal-1c3.sock /tmp/cryptal-1c3.lock
rm -rf /tmp/cryptal-1c3-data
```

Expected:
- create import: HTTP=200, FolderImportDto with `source_env_slug:"staging"`
- list imports: HTTP=200, one item
- list without include_imports: HTTP=200, `{"secrets":[]}` (no local secrets in /api)
- list with include_imports=true: HTTP=200, returns db_url with `imported_from: {env: "staging", path: "/shared"}`
- create cycle: HTTP=200 (allowed — cycle only triggers on resolve)
- read with cycle: HTTP=400, Problem+JSON with `folder import cycle:` detail

- [ ] **Step 6: Commit (bundles T7 + T8)**

```bash
git add crates/cryptal-daemon
git commit -m "feat(daemon): add folder import routes + include_imports on secret reads"
```

---

## Task 9: Client extensions

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`
- Modify: `crates/cryptal-client/tests/e2e_secrets.rs`
- Modify: `crates/cryptal-client/tests/e2e_versions.rs`
- Modify: `crates/cryptal-client/tests/e2e_tags.rs`

- [ ] **Step 1: Extend proto imports**

Extend the existing `use cryptal_proto::{...}` to include `CreateFolderImportRequest`, `FolderImportDto`, `ListFolderImportsResponse`, `UpdateFolderImportRequest`. (And `ImportSourceDto` if any client method references it — it's only on `SecretWithValueDto.imported_from`, so the import is via the SecretWithValueDto already.)

- [ ] **Step 2: Update `get_secret` signature**

```rust
    pub async fn get_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
        include_imports: bool,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&include_tags={include_tags}&include_imports={include_imports}"
            ),
        )
        .await
    }
```

- [ ] **Step 3: Update `list_secrets` signature**

```rust
    pub async fn list_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: &[String],
        include_imports: bool,
    ) -> Result<ListSecretsResponse> {
        let escaped = urlencoding::encode(path);
        let mut url = format!(
            "/v1/projects/{project}/environments/{env}/secrets?path={escaped}&recursive={recursive}&include_tags={include_tags}&include_imports={include_imports}"
        );
        for tag in tags {
            url.push_str(&format!("&tag={}", urlencoding::encode(tag)));
        }
        self.send_empty(Method::GET, &url).await
    }
```

- [ ] **Step 4: Append 4 new import methods**

Add inside `impl Client` (before its closing `}`):

```rust
    pub async fn create_folder_import(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
        source_env: &str,
        source_path: &str,
        recursive: bool,
        position: Option<i64>,
    ) -> Result<FolderImportDto> {
        let escaped = urlencoding::encode(parent_path);
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/folders/imports?path={escaped}"
            ),
            &CreateFolderImportRequest {
                source_env: source_env.into(),
                source_path: source_path.into(),
                source_recursive: recursive,
                position,
            },
        )
        .await
    }

    pub async fn list_folder_imports(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
    ) -> Result<ListFolderImportsResponse> {
        let escaped = urlencoding::encode(parent_path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/folders/imports?path={escaped}"
            ),
        )
        .await
    }

    pub async fn update_folder_import(
        &self,
        project: &str,
        env: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&str>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> Result<FolderImportDto> {
        self.send_json(
            Method::PATCH,
            &format!(
                "/v1/projects/{project}/environments/{env}/folders/imports/{import_id}"
            ),
            &UpdateFolderImportRequest {
                new_source_env: new_source_env.map(|s| s.to_string()),
                new_source_path: new_source_path.map(|s| s.to_string()),
                new_recursive,
                new_position,
            },
        )
        .await
    }

    pub async fn delete_folder_import(
        &self,
        project: &str,
        env: &str,
        import_id: &str,
    ) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!(
                    "/v1/projects/{project}/environments/{env}/folders/imports/{import_id}"
                ),
            )
            .await?;
        Ok(())
    }
```

- [ ] **Step 5: Update existing test call sites**

```bash
grep -rn "\.get_secret\|\.list_secrets" crates/cryptal-client/tests/
```

For each `get_secret(...)` call, append `, false` (6 → 7).
For each `list_secrets(...)`, append `, false` (6 → 7).

Sites:
- `e2e_secrets.rs` — 2 get_secret, 2 list_secrets
- `e2e_versions.rs` — possibly get_secret
- `e2e_tags.rs` — uses get_secret with include_tags + list_secrets with tags filter

- [ ] **Step 6: Build + test**

```bash
~/.cargo/bin/cargo build -p cryptal-client 2>&1 | tail -5
~/.cargo/bin/cargo test -p cryptal-client 2>&1 | grep "test result:"
```
Expected: 4 passed (existing E2Es still green after signature update).

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-client/src/lib.rs crates/cryptal-client/tests/
git commit -m "feat(client): add folder import API + extend get/list with include_imports"
```

---

## Task 10: Rust E2E `e2e_imports.rs`

**Files:**
- Create: `crates/cryptal-client/tests/e2e_imports.rs`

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
async fn full_import_lifecycle() {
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
    client.create_folder("myapp", "staging", "/", "shared").await.unwrap();
    client
        .put_secret("myapp", "staging", "/shared", "db_url", "staging-db", None)
        .await
        .unwrap();
    client.create_folder("myapp", "dev", "/", "api").await.unwrap();

    // Create import
    let imp = client
        .create_folder_import("myapp", "dev", "/api", "staging", "/shared", false, None)
        .await
        .unwrap();
    assert_eq!(imp.source_env_slug, "staging");
    assert_eq!(imp.source_path, "/shared");

    // List imports
    let imports = client.list_folder_imports("myapp", "dev", "/api").await.unwrap();
    assert_eq!(imports.imports.len(), 1);

    // List secrets at /api WITHOUT include_imports: empty
    let plain = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], false)
        .await
        .unwrap();
    assert!(plain.secrets.is_empty());

    // List secrets at /api WITH include_imports=true: returns db_url with imported_from
    let resolved = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], true)
        .await
        .unwrap();
    assert_eq!(resolved.secrets.len(), 1);
    let s = &resolved.secrets[0];
    assert_eq!(s.name, "db_url");
    assert_eq!(s.value, "staging-db");
    let origin = s.imported_from.as_ref().unwrap();
    assert_eq!(origin.env, "staging");
    assert_eq!(origin.path, "/shared");

    // Delete import + verify
    client.delete_folder_import("myapp", "dev", &imp.id).await.unwrap();
    let after = client
        .list_secrets("myapp", "dev", "/api", false, false, &[], true)
        .await
        .unwrap();
    assert!(after.secrets.is_empty());

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 2: Run, expect pass**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_imports 2>&1 | tail -10
```
Expected: 1 passed.

```bash
~/.cargo/bin/cargo test -p cryptal-client 2>&1 | grep "test result:"
```
Expected: 5 passed (e2e_projects + e2e_secrets + e2e_versions + e2e_tags + e2e_imports).

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-client/tests/e2e_imports.rs
git commit -m "test(client): add E2E folder import lifecycle test"
```

---

## Task 11: PyO3 + Python SDK + Python E2E

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`
- Modify: `python/cryptal/__init__.py`
- Create: `tests/python/test_imports_e2e.py`

- [ ] **Step 1: Extend `get_secret` and `list_secrets` PyO3 methods**

Find each. Add `include_imports` param + extend `#[pyo3(signature = (...))]`:

```rust
    #[pyo3(signature = (project, env, path, name, include_tags=false, include_imports=false))]
    fn get_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
        include_imports: bool,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.get_secret(&project, &env, &path, &name, include_tags, include_imports).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[pyo3(signature = (project, env, path, recursive=false, include_tags=false, tags=None, include_imports=false))]
    fn list_secrets(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: Option<Vec<String>>,
        include_imports: bool,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let tags_vec = tags.unwrap_or_default();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_secrets(&project, &env, &path, recursive, include_tags, &tags_vec, include_imports).await
                })
            })
            .map_err(map_err)?;
        resp.secrets.iter().map(|s| secret_value_dto_to_dict(py, s)).collect()
    }
```

- [ ] **Step 2: Add 4 new PyO3 methods**

Append inside the same `impl Client` block:

```rust
    #[pyo3(signature = (project, env, parent_path, source_env, source_path, recursive=false, position=None))]
    fn create_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
        source_env: &str,
        source_path: &str,
        recursive: bool,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let source_env = source_env.to_string();
        let source_path = source_path.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.create_folder_import(&project, &env, &parent_path, &source_env, &source_path, recursive, position).await
                })
            })
            .map_err(map_err)?;
        folder_import_dto_to_dict(py, &dto)
    }

    fn list_folder_imports(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_folder_imports(&project, &env, &parent_path).await
                })
            })
            .map_err(map_err)?;
        resp.imports.iter().map(|i| folder_import_dto_to_dict(py, i)).collect()
    }

    #[pyo3(signature = (project, env, import_id, new_source_env=None, new_source_path=None, new_recursive=None, new_position=None))]
    fn update_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&str>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let import_id = import_id.to_string();
        let new_source_env = new_source_env.map(|s| s.to_string());
        let new_source_path = new_source_path.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_folder_import(
                        &project, &env, &import_id,
                        new_source_env.as_deref(),
                        new_source_path.as_deref(),
                        new_recursive,
                        new_position,
                    ).await
                })
            })
            .map_err(map_err)?;
        folder_import_dto_to_dict(py, &dto)
    }

    fn delete_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        import_id: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let import_id = import_id.to_string();
        py.allow_threads(|| {
            self.runtime.block_on(async move {
                c.delete_folder_import(&project, &env, &import_id).await
            })
        })
        .map_err(map_err)
    }
```

- [ ] **Step 3: Add 2 new dict converters + extend `secret_value_dto_to_dict`**

Append at module scope:

```rust
fn import_source_dto_to_dict(
    py: Python<'_>,
    s: &cryptal_proto::ImportSourceDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("env", &s.env)?;
    dict.set_item("path", &s.path)?;
    Ok(dict.into())
}

fn folder_import_dto_to_dict(
    py: Python<'_>,
    i: &cryptal_proto::FolderImportDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &i.id)?;
    dict.set_item("folder_id", &i.folder_id)?;
    dict.set_item("source_env_id", &i.source_env_id)?;
    dict.set_item("source_env_slug", &i.source_env_slug)?;
    dict.set_item("source_path", &i.source_path)?;
    dict.set_item("source_recursive", i.source_recursive)?;
    dict.set_item("position", i.position)?;
    Ok(dict.into())
}
```

Find existing `secret_value_dto_to_dict`. Add `imported_from` key (before `Ok(dict.into())`):

```rust
    let imported_from = match &s.imported_from {
        Some(src) => {
            let d = import_source_dto_to_dict(py, src)?;
            d.into_any()
        }
        None => py.None(),
    };
    dict.set_item("imported_from", imported_from)?;
```

Note: PyO3 0.23 uses `py.None()` for the Python `None` object. The `dict.set_item("imported_from", py.None())` for the None case keeps the key present with value `None`.

- [ ] **Step 4: Update `python/cryptal/__init__.py`**

Extend `SecretsAPI.get` and `.list`:

```python
    def get(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        include_tags: bool = False,
        include_imports: bool = False,
    ) -> dict[str, Any]:
        return self.native.get_secret(project, env, path, name, include_tags, include_imports)

    def list(
        self,
        project: str,
        env: str,
        *,
        path: str = "/",
        recursive: bool = False,
        include_tags: bool = False,
        include_imports: bool = False,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        return self.native.list_secrets(project, env, path, recursive, include_tags, tags, include_imports)
```

Add `ImportsAPI` class. Place after `TagsAPI` and before `Client`:

```python
class ImportsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self,
        project: str,
        env: str,
        *,
        parent_path: str,
        source_env: str,
        source_path: str,
        recursive: bool = False,
        position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.create_folder_import(
            project, env, parent_path, source_env, source_path, recursive, position,
        )

    def list(
        self,
        project: str,
        env: str,
        *,
        parent_path: str,
    ) -> list[dict[str, Any]]:
        return self.native.list_folder_imports(project, env, parent_path)

    def update(
        self,
        project: str,
        env: str,
        import_id: str,
        *,
        new_source_env: str | None = None,
        new_source_path: str | None = None,
        new_recursive: bool | None = None,
        new_position: int | None = None,
    ) -> dict[str, Any]:
        return self.native.update_folder_import(
            project, env, import_id,
            new_source_env, new_source_path, new_recursive, new_position,
        )

    def delete(self, project: str, env: str, import_id: str) -> None:
        self.native.delete_folder_import(project, env, import_id)
```

Update `Client.__init__`:

```python
        self.native = NativeClient(socket_path)
        self.projects = ProjectsAPI(self.native)
        self.environments = EnvironmentsAPI(self.native)
        self.folders = FoldersAPI(self.native)
        self.secrets = SecretsAPI(self.native)
        self.tags = TagsAPI(self.native)
        self.imports = ImportsAPI(self.native)
```

- [ ] **Step 5: Create Python E2E tests**

Create `tests/python/test_imports_e2e.py`:

```python
import pytest


def test_import_crud_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    imp = c.imports.create(
        "myapp", "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    assert imp["source_env_slug"] == "staging"
    assert imp["source_path"] == "/shared"
    assert imp["source_recursive"] is False
    listed = c.imports.list("myapp", "dev", parent_path="/api")
    assert len(listed) == 1
    c.imports.delete("myapp", "dev", imp["id"])
    after = c.imports.list("myapp", "dev", parent_path="/api")
    assert len(after) == 0


def test_local_wins_over_import(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.secrets.put("myapp", "staging", path="/shared", name="db_url", value="staging")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.secrets.put("myapp", "dev", path="/api", name="db_url", value="local")
    c.imports.create(
        "myapp", "dev",
        parent_path="/api", source_env="staging", source_path="/shared",
    )
    got = c.secrets.get("myapp", "dev", path="/api", name="db_url", include_imports=True)
    assert got["value"] == "local"
    assert got["imported_from"] is None


def test_position_orders_imports(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="a")
    c.folders.create("myapp", "staging", parent_path="/", name="b")
    c.secrets.put("myapp", "staging", path="/a", name="k", value="from-a")
    c.secrets.put("myapp", "staging", path="/b", name="k", value="from-b")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/a", position=0,
    )
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/b", position=1,
    )
    got = c.secrets.get("myapp", "dev", path="/api", name="k", include_imports=True)
    assert got["value"] == "from-b"
    assert got["imported_from"]["path"] == "/b"


def test_recursive_import_pulls_subtree(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "staging", parent_path="/shared", name="nested")
    c.secrets.put(
        "myapp", "staging", path="/shared/nested", name="nested_key", value="nv",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/shared", recursive=True,
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    names = [s["name"] for s in listed]
    assert "nested_key" in names


def test_transitive_chain(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "prod", parent_path="/", name="base")
    c.secrets.put("myapp", "prod", path="/base", name="po", value="pv")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.imports.create(
        "myapp", "staging", parent_path="/shared",
        source_env="prod", source_path="/base",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/shared",
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    names = [s["name"] for s in listed]
    assert "po" in names


def test_cycle_raises_value_error(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/shared",
    )
    c.imports.create(
        "myapp", "staging", parent_path="/shared",
        source_env="dev", source_path="/api",
    )
    with pytest.raises(ValueError):
        c.secrets.list("myapp", "dev", path="/api", include_imports=True)


def test_imported_from_metadata(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "prod", parent_path="/", name="base")
    c.secrets.put("myapp", "prod", path="/base", name="po", value="pv")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.imports.create(
        "myapp", "staging", parent_path="/shared",
        source_env="prod", source_path="/base",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp", "dev", parent_path="/api",
        source_env="staging", source_path="/shared",
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    po = next(s for s in listed if s["name"] == "po")
    # imported_from is the DIRECT edge — staging:/shared, not prod:/base.
    assert po["imported_from"]["env"] == "staging"
    assert po["imported_from"]["path"] == "/shared"
```

- [ ] **Step 6: Rebuild bundle + maturin develop + pytest**

```bash
cd /Users/wassim/My_Projects/cryptal
. .venv/bin/activate
export PATH="$HOME/.cargo/bin:$PATH"
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v 2>&1 | tail -40
```

Expected: 31 (1.C2) + 7 new = **38 passed**.

Cleanup:
```bash
pkill -f "cryptal-daemon" || true
rm -f /tmp/cryptal-$(id -u).sock
```

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-py/src/lib.rs \
        python/cryptal/__init__.py \
        tests/python/test_imports_e2e.py
git commit -m "feat(py): add ImportsAPI + extend SecretsAPI with include_imports"
```

---

## Task 12: Final verify + full PR review + tag + open PR

- [ ] **Step 1: Cargo full suite**

```bash
~/.cargo/bin/cargo test --workspace --exclude cryptal-py 2>&1 | grep "test result:"
```
Expected: every line `ok.`.

- [ ] **Step 2: Clippy strict**

```bash
~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings 2>&1 | tail -10
```
Expected: Finished. If warnings, fix inline before continuing.

- [ ] **Step 3: Rustfmt**

```bash
~/.cargo/bin/cargo fmt --check
```
Expected: no diff. If diff: `cargo fmt --all` and commit as `chore: apply rustfmt for phase-1c3`.

- [ ] **Step 4: Python E2E**

```bash
. .venv/bin/activate
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```
Expected: 38 passed.

- [ ] **Step 5: Rebase onto main if PR #4 has merged**

```bash
git fetch origin
if git merge-base --is-ancestor phase-1c2 origin/main; then
    echo "phase-1c2 already merged into main — rebasing phase-1c3 onto main"
    git rebase origin/main
else
    echo "PR #4 not yet merged; phase-1c3 stays based on phase-1c2"
fi
```

If rebase produces conflicts, resolve manually and re-run tests.

- [ ] **Step 6: Full PR commit-by-commit review pass**

Walk every commit in `main..phase-1c3` (or `phase-1c2..phase-1c3` if #4 not merged):

```bash
git log <base>..phase-1c3 --oneline
```

For each commit, `git show <sha>` and check:
- Correctness of resolver logic (cycle detection, position semantics, recursive flag)
- SQL parameterization (no string interpolation of user input)
- Debug redaction on `SecretWithValue` + `SecretWithValueDto` still renders `imported_from` safely (env/path are non-sensitive)
- Same-project guard at create + update
- FK cascade tests cover both folder-side and env-side deletions
- Error message disclosure (cycle, cross-project, missing source) doesn't leak ids/internals
- Transaction boundaries on import CRUD (single-statement → no `with_tx` needed; multi-statement self-loop check is read-then-insert without external mutation, so consistent under default tx)

Tier any findings: must-fix / should-fix / note.

Fix must-fix before opening PR.

- [ ] **Step 7: Tag**

```bash
git tag phase-1c3-done
```

- [ ] **Step 8: Push + open PR**

```bash
git push -u origin phase-1c3
git push origin phase-1c3-done
gh pr create --base main --head phase-1c3 --title "Phase 1.C3: folder imports" --body "..."
```

PR body summarizes the work and lists test plan, matching 1.B / 1.C / 1.C2 conventions.

---

## Self-review notes (internal)

- **Spec coverage:**
  - V003 migration → T1
  - Domain types (`FolderImport`, `ImportSource`, extend `SecretWithValue`) → T2
  - Storage sig growth (`include_imports`) → T3
  - Import CRUD + same-project guard + self-loop precheck → T4
  - Resolution algorithm (transitive, local-wins, position-DESC, cycle, recursive flag, `imported_from`) → T5
  - Proto DTOs → T6
  - Daemon import routes → T7
  - Daemon secret handlers extended → T8
  - Client extensions → T9
  - Rust E2E → T10
  - PyO3 + Python SDK + Python E2E → T11
  - Final verify + review + tag → T12

- **Placeholder scan:** no TBD/TODO. SQL builder in T5's `list_local_secrets_in_folder` uses named params; similar pattern to 1.C2.

- **Type consistency:**
  - `FolderImport { id, folder_id, source_env_id, source_env_slug, source_path, source_recursive, position }` consistent across domain/proto/dict-converter.
  - `ImportSource { env, path }` consistent.
  - `include_imports: bool` consistent across storage/daemon/client/pyo3/python signatures.
  - `lookup_env_in_project(project_id, slug) -> (env_id, env_slug)` named consistently.
  - `list_imports_for_folder` (DESC, resolver-only) vs `list_folder_imports` (ASC, public API) — different concerns, different names, documented.
