# cryptal — Phase 1.C Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add secret version history (list, get specific version, restore) end-to-end through all five crates + Python SDK. Reuses the `secret_version` rows that 1.B already writes on every put. No schema migration.

**Architecture:** Pure additive — `put_secret` gains an optional `comment` parameter; three new storage methods (`list_versions`, `get_version`, `restore_version`); three new daemon routes nested under existing `/secrets/{name}/...`; three new client + Python methods. Restore decrypts the target version's ciphertext then re-seals under the new version's AAD so the live row stays AEAD-consistent.

**Tech Stack:** Same as 1.B — Rust 1.85 (edition 2024), `rusqlite 0.32`, `aes-gcm 0.10`, `axum 0.8` over UDS, `pyo3 0.23` abi3-py310. No new deps.

**Spec reference:** [docs/2026-05-21-cryptal-phase-1c-design.md](2026-05-21-cryptal-phase-1c-design.md).

**Hard project rules (from earlier phases):**
- **No leading underscores** on names unless strictly language-required.
- **Phase review before PR**: full commit-by-commit review pass after every phase before opening the PR.

**Cargo path:** `~/.cargo/bin/cargo` is not on `$PATH` for tool sandboxes. Prefix or `export PATH="$HOME/.cargo/bin:$PATH"`.

**Lock pin policy:** Cargo.lock pins `time=0.3.36`, `url=2.4.1` for Rust 1.85 compat. **Do NOT `cargo update`** without `--precise`.

---

## Task 1: Domain types — version meta + with-value (with redacted Debug)

**Files:**
- Modify: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Append two new structs to `domain.rs`**

Append (before any existing `#[cfg(test)]` block):

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionMeta {
    pub id: String,
    pub version: i64,
    pub created_at: i64,
    pub comment: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionWithValue {
    pub id: String,
    pub version: i64,
    pub value: String,
    pub comment: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for SecretVersionWithValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVersionWithValue")
            .field("id", &self.id)
            .field("version", &self.version)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("comment", &self.comment)
            .field("created_at", &self.created_at)
            .finish()
    }
}
```

(`use std::fmt;` is already at the top of `domain.rs` from 1.B's `SecretWithValue` Debug fix. Don't re-add.)

- [ ] **Step 2: Re-export from `lib.rs`**

Edit `crates/cryptal-core/src/lib.rs` — change the existing re-export line:

```rust
pub use domain::{Environment, Folder, Project, Secret, SecretWithValue};
```

to:

```rust
pub use domain::{
    Environment, Folder, Project, Secret, SecretVersionMeta, SecretVersionWithValue,
    SecretWithValue,
};
```

- [ ] **Step 3: Add redaction unit test in `domain.rs`**

Append (inside the existing `#[cfg(test)] mod redaction_tests` block — extend it):

```rust
    #[test]
    fn secret_version_with_value_debug_redacts_value() {
        let v = SecretVersionWithValue {
            id: "svid".into(),
            version: 5,
            value: "supersecret".into(),
            comment: Some("rotation".into()),
            created_at: 0,
        };
        let dbg = format!("{v:?}");
        assert!(!dbg.contains("supersecret"), "Debug leaked value: {dbg}");
        assert!(dbg.contains("redacted"), "Debug missing redaction marker: {dbg}");
        assert!(dbg.contains("11"), "Debug missing byte count: {dbg}");
    }
```

- [ ] **Step 4: Run tests**

Run: `~/.cargo/bin/cargo test -p cryptal-core redaction`
Expected: 2 passed (the existing `secret_with_value_debug_redacts_value` + the new one).

Then full: `~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"`
Expected: all previous tests still pass.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/domain.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add SecretVersionMeta + SecretVersionWithValue domain types"
```

---

## Task 2: Storage — `put_secret` add `comment` parameter

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`
- Modify: all in-tree callers of `put_secret` (tests pass `None`)

- [ ] **Step 1: Extend `put_secret` signature + INSERT**

Edit `crates/cryptal-core/src/storage/secrets.rs`. Find the existing `put_secret` signature:

```rust
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
    ) -> Result<Secret> {
```

Change to:

```rust
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<Secret> {
```

Find the `INSERT INTO secret_version` line inside `put_secret`:

```rust
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    version,
                    ct,
                    nonce.to_vec(),
                    now
                ],
            )?;
```

Replace with:

```rust
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    version,
                    ct,
                    nonce.to_vec(),
                    comment,
                    now
                ],
            )?;
```

- [ ] **Step 2: Update all in-tree callers**

The `put_secret` callers exist in:
- `crates/cryptal-core/tests/secrets.rs` — multiple test calls.
- `crates/cryptal-core/tests/folders.rs` — no calls; skip.

Use `grep -rn "\.put_secret(" crates/` to find every call. For 1.C-internal callers, the change is mechanical: append `, None` as the last positional argument.

Run: `grep -rn "\.put_secret(" crates/cryptal-core/tests/ crates/cryptal-core/src/` to enumerate.

For each call site like `s.put_secret("myapp", "dev", &p("/db"), "host", "v1")` change to `s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None)`.

The daemon's `crates/cryptal-daemon/src/secrets.rs` `put_one` handler also calls `put_secret`. Update that too — wire through `req.comment.as_deref()` from the request body (Task 6 adds `comment` to `PutSecretRequest`; for now, just pass `None` and Task 7 will rewire it).

Find in `crates/cryptal-daemon/src/secrets.rs`:
```rust
    s.storage
        .put_secret(&project, &env, &path, &req.name, &req.value)?;
```

Change to:
```rust
    s.storage
        .put_secret(&project, &env, &path, &req.name, &req.value, None)?;
```

(Task 7 will replace `None` with `req.comment.as_deref()` once the proto DTO has the field.)

- [ ] **Step 3: Add a test that verifies the comment lands on the version row**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn comment_on_put_persists_to_version_row() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    let put = s
        .put_secret(
            "myapp",
            "dev",
            &p("/db"),
            "host",
            "v1",
            Some("initial setup"),
        )
        .unwrap();
    assert_eq!(put.current_version, 1);

    // Reach into the DB to confirm the version row has the comment.
    let path = _d.path().join("cryptal.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let comment: Option<String> = conn
        .query_row(
            "SELECT comment FROM secret_version WHERE secret_id = ?1 AND version = 1",
            rusqlite::params![put.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(comment.as_deref(), Some("initial setup"));
}
```

Note: this test uses `_d.path()` to reopen the DB. The `store()` helper returns `(TempDir, Storage)` already and binds `_d`; we keep `_d` alive (no leading-underscore name issue — it's a Rust-idiomatic unused binding).

- [ ] **Step 4: Run tests**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets`
Expected: all previous secret tests still pass + 1 new = current count + 1.

Then full workspace: `~/.cargo/bin/cargo test --workspace --exclude cryptal-py 2>&1 | grep "test result:"`
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs \
        crates/cryptal-core/tests/secrets.rs \
        crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(core): put_secret accepts optional comment, stored on version row"
```

---

## Task 3: Storage — `list_versions`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn list_versions_returns_desc_order() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", Some("dns flip")).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v3", None).unwrap();

    let versions = s
        .list_versions("myapp", "dev", &p("/db"), "host")
        .unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(versions[0].version, 3);
    assert_eq!(versions[1].version, 2);
    assert_eq!(versions[2].version, 1);
    assert_eq!(versions[1].comment.as_deref(), Some("dns flip"));
    assert_eq!(versions[0].comment, None);
}

#[test]
fn list_versions_excludes_other_secrets() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "h1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "h2", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "port", "5432", None).unwrap();

    let host_versions = s.list_versions("myapp", "dev", &p("/db"), "host").unwrap();
    let port_versions = s.list_versions("myapp", "dev", &p("/db"), "port").unwrap();
    assert_eq!(host_versions.len(), 2);
    assert_eq!(port_versions.len(), 1);
}

#[test]
fn list_versions_missing_secret_404() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    assert!(matches!(
        s.list_versions("myapp", "dev", &p("/db"), "missing"),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run tests, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets list_versions`
Expected: FAIL — method doesn't exist yet (`no method named list_versions`).

- [ ] **Step 3: Implement `list_versions`**

Append to `crates/cryptal-core/src/storage/secrets.rs` (inside the existing `impl Storage` block, before its closing `}`):

```rust
    pub fn list_versions(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<Vec<SecretVersionMeta>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_conn(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let mut stmt = c.prepare(
                "SELECT id, version, created_at, comment
                   FROM secret_version
                  WHERE secret_id = ?1
                  ORDER BY version DESC",
            )?;
            let rows = stmt
                .query_map(params![secret_id], |r| {
                    Ok(SecretVersionMeta {
                        id: r.get(0)?,
                        version: r.get(1)?,
                        created_at: r.get(2)?,
                        comment: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }
```

Add `use crate::domain::SecretVersionMeta;` to the top-of-file import block (extend the existing `use crate::domain::{Secret, SecretWithValue};` line to include `SecretVersionMeta`).

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets list_versions`
Expected: 3 passed.

Full: `~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"`
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): add list_versions returning metadata desc by version"
```

---

## Task 4: Storage — `get_version`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn get_version_decrypts_old_value() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", Some("rotation")).unwrap();

    let v1 = s
        .get_version("myapp", "dev", &p("/db"), "host", 1)
        .unwrap();
    assert_eq!(v1.value, "v1");
    assert_eq!(v1.version, 1);
    assert_eq!(v1.comment, None);

    let v2 = s
        .get_version("myapp", "dev", &p("/db"), "host", 2)
        .unwrap();
    assert_eq!(v2.value, "v2");
    assert_eq!(v2.comment.as_deref(), Some("rotation"));
}

#[test]
fn get_version_missing_version_404() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    assert!(matches!(
        s.get_version("myapp", "dev", &p("/db"), "host", 99),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn get_version_missing_secret_404() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    assert!(matches!(
        s.get_version("myapp", "dev", &p("/db"), "missing", 1),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run tests, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets get_version`
Expected: FAIL — method doesn't exist.

- [ ] **Step 3: Implement `get_version`**

Append to `crates/cryptal-core/src/storage/secrets.rs` (inside `impl Storage`):

```rust
    pub fn get_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
    ) -> Result<SecretVersionWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();

        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);

        self.with_conn(|c| {
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let (sv_id, ct, nonce, comment, created_at): (
                String,
                Vec<u8>,
                Vec<u8>,
                Option<String>,
                i64,
            ) = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, comment, created_at
                       FROM secret_version
                      WHERE secret_id = ?1 AND version = ?2",
                    params![secret_id, version],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(format!(
                        "secret_version:{}:v{}",
                        name, version
                    )),
                    other => CoreError::Storage(other),
                })?;
            let aad = aad_secret_value(&secret_id, version as u32);
            let pt = aead.open(&ct, &nonce, &aad)?;
            let value = String::from_utf8(pt).map_err(|_| {
                CoreError::Crypto("secret plaintext is not valid UTF-8".into())
            })?;
            Ok(SecretVersionWithValue {
                id: sv_id,
                version,
                value,
                comment,
                created_at,
            })
        })
    }
```

Extend the `use crate::domain::{...}` import to include `SecretVersionWithValue`.

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets get_version`
Expected: 3 passed.

Full: `~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"`
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): add get_version returning decrypted historical value"
```

---

## Task 5: Storage — `restore_version`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn restore_version_creates_new_live_version() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v3", None).unwrap();

    let restored = s
        .restore_version("myapp", "dev", &p("/db"), "host", 1, None)
        .unwrap();
    assert_eq!(restored.current_version, 4);

    // The live row now has v1's value.
    let live = s.get_secret("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(live.value, "v1");
    assert_eq!(live.current_version, 4);

    // The new version row exists and is readable.
    let v4 = s.get_version("myapp", "dev", &p("/db"), "host", 4).unwrap();
    assert_eq!(v4.value, "v1");
}

#[test]
fn restore_version_default_comment() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None).unwrap();
    s.restore_version("myapp", "dev", &p("/db"), "host", 1, None).unwrap();

    let v3 = s.get_version("myapp", "dev", &p("/db"), "host", 3).unwrap();
    assert_eq!(v3.comment.as_deref(), Some("restored from v1"));
}

#[test]
fn restore_version_user_comment_overrides_default() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None).unwrap();
    s.restore_version("myapp", "dev", &p("/db"), "host", 1, Some("reverting bad push"))
        .unwrap();

    let v3 = s.get_version("myapp", "dev", &p("/db"), "host", 3).unwrap();
    assert_eq!(v3.comment.as_deref(), Some("reverting bad push"));
}

#[test]
fn restore_version_aad_binds_to_new_version_not_old() {
    // Proves the restore re-seals under the new version's AAD: if the
    // restore had naively copied the old ciphertext, get_secret on the
    // live row would fail AEAD verification (AAD says v3, ciphertext was
    // sealed for v1).
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v2", None).unwrap();
    s.restore_version("myapp", "dev", &p("/db"), "host", 1, None).unwrap();

    // If AAD were wrong, get_secret would return CoreError::Crypto.
    let live = s.get_secret("myapp", "dev", &p("/db"), "host").unwrap();
    assert_eq!(live.value, "v1");
    assert_eq!(live.current_version, 3);
}

#[test]
fn restore_version_missing_404() {
    let (_d, s) = store();
    s.create_folder("myapp", "dev", &FolderPath::root(), "db").unwrap();
    s.put_secret("myapp", "dev", &p("/db"), "host", "v1", None).unwrap();
    assert!(matches!(
        s.restore_version("myapp", "dev", &p("/db"), "host", 99, None),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run tests, expect failure**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets restore_version`
Expected: FAIL — method doesn't exist.

- [ ] **Step 3: Implement `restore_version`**

Append to `crates/cryptal-core/src/storage/secrets.rs` (inside `impl Storage`):

```rust
    pub fn restore_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<Secret> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();

        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();

        let default_comment = format!("restored from v{version}");
        let effective_comment: &str = comment.unwrap_or(&default_comment);

        self.with_tx(|c| {
            // 1. Resolve secret_id; 404 if missing.
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3",
                    params![folder_id, name, SECRET_TYPE],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;

            // 2. Load old version row; 404 if missing.
            let (old_ct, old_nonce): (Vec<u8>, Vec<u8>) = c
                .query_row(
                    "SELECT value_ct, value_nonce FROM secret_version
                       WHERE secret_id = ?1 AND version = ?2",
                    params![secret_id, version],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => CoreError::NotFound(format!(
                        "secret_version:{}:v{}",
                        name, version
                    )),
                    other => CoreError::Storage(other),
                })?;

            // 3. Decrypt old ciphertext with old AAD.
            let old_aad = aad_secret_value(&secret_id, version as u32);
            let plaintext = aead.open(&old_ct, &old_nonce, &old_aad)?;

            // 4. Compute new monotone version.
            let current_max: i64 = c.query_row(
                "SELECT MAX(version) FROM secret_version WHERE secret_id = ?1",
                params![secret_id],
                |r| r.get(0),
            )?;
            let new_version = current_max + 1;

            // 5. Re-seal under the new version's AAD so the live row is AEAD-consistent.
            let new_aad = aad_secret_value(&secret_id, new_version as u32);
            let (new_ct, new_nonce) = aead.seal(&plaintext, &new_aad)?;

            // 6. Insert new secret_version row.
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Ulid::new().to_string(),
                    secret_id,
                    new_version,
                    new_ct,
                    new_nonce.to_vec(),
                    effective_comment,
                    now
                ],
            )?;

            // 7. Update live secret row.
            c.execute(
                "UPDATE secret
                    SET value_ct        = ?1,
                        value_nonce     = ?2,
                        current_version = ?3,
                        updated_at      = ?4
                  WHERE id = ?5",
                params![new_ct, new_nonce.to_vec(), new_version, now, secret_id],
            )?;

            Ok(Secret {
                id: secret_id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                current_version: new_version,
                created_at: 0, // not exposed by Secret today; created_at on secret row unchanged
                updated_at: now,
            })
        })
    }
```

Note: the `Secret` struct's `created_at` field is the row's creation time, not the version's. We don't have that handy without an extra query, and 1.B's `put_secret` already returns `Secret { created_at: now, ... }` even on UPDATE — same shortcut for consistency. Acceptable; this field is not load-bearing for restore callers.

- [ ] **Step 4: Run tests, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-core --test secrets restore_version`
Expected: 5 passed.

Full: `~/.cargo/bin/cargo test -p cryptal-core 2>&1 | grep "test result:"`
Expected: all green.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): add restore_version with re-seal under new AAD"
```

---

## Task 6: Proto — new DTOs + extend PutSecretRequest

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Add `comment` field to `PutSecretRequest`**

Find the existing struct:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutSecretRequest {
    pub path: String,
    pub name: String,
    pub value: String,
}
```

Change to:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutSecretRequest {
    pub path: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub comment: Option<String>,
}
```

`#[serde(default)]` keeps old 1.B clients working — missing field deserializes as `None`.

- [ ] **Step 2: Append new DTOs**

Append to `crates/cryptal-proto/src/lib.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionMetaDto {
    pub id: String,
    pub version: i64,
    pub created_at: i64,
    pub comment: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretVersionWithValueDto {
    pub id: String,
    pub version: i64,
    pub value: String,
    pub comment: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for SecretVersionWithValueDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVersionWithValueDto")
            .field("id", &self.id)
            .field("version", &self.version)
            .field(
                "value",
                &format_args!("<{} bytes redacted>", self.value.len()),
            )
            .field("comment", &self.comment)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSecretVersionsResponse {
    pub versions: Vec<SecretVersionMetaDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreVersionRequest {
    pub version: i64,
    #[serde(default)]
    pub comment: Option<String>,
}
```

(`use std::fmt;` and `use serde::{Deserialize, Serialize};` are already at top of file from 1.B's `SecretWithValueDto` Debug fix.)

- [ ] **Step 3: Verify compile**

Run: `~/.cargo/bin/cargo check -p cryptal-proto 2>&1 | tail -5`
Expected: Finished, no errors.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-proto/src/lib.rs
git commit -m "feat(proto): add version DTOs, extend PutSecretRequest with comment"
```

---

## Task 7: Daemon — three new routes + wire comment through `put_one`

**Files:**
- Modify: `crates/cryptal-daemon/src/secrets.rs`

- [ ] **Step 1: Add new routes + handlers**

Edit `crates/cryptal-daemon/src/secrets.rs`. Extend imports at the top:

```rust
use cryptal_proto::{
    ListSecretVersionsResponse, ListSecretsResponse, PutSecretRequest, RestoreVersionRequest,
    SecretVersionMetaDto, SecretVersionWithValueDto, SecretWithValueDto,
};
```

Extend the `router()` function — currently registers two routes. Add the version routes:

```rust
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
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/versions",
            get(list_versions),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}",
            get(get_version),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/secrets/{name}/restore",
            post(restore_version),
        )
}
```

Add `post` to the existing `routing::{get, put}` import: change to `routing::{get, post, put}`.

Find the existing `put_one` handler — update it to forward `comment`:

```rust
async fn put_one(
    State(s): State<AppState>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&req.path)?;
    s.storage
        .put_secret(&project, &env, &path, &req.name, &req.value, req.comment.as_deref())?;
    let full = s.storage.get_secret(&project, &env, &path, &req.name)?;
    Ok(Json(to_dto(full)))
}
```

(Task 2 left this as `None`; here we wire through the real request field.)

Add the three new handlers and dto converters at the bottom of the file:

```rust
fn version_meta_to_dto(m: cryptal_core::SecretVersionMeta) -> SecretVersionMetaDto {
    SecretVersionMetaDto {
        id: m.id,
        version: m.version,
        created_at: m.created_at,
        comment: m.comment,
    }
}

fn version_value_to_dto(
    v: cryptal_core::SecretVersionWithValue,
) -> SecretVersionWithValueDto {
    SecretVersionWithValueDto {
        id: v.id,
        version: v.version,
        value: v.value,
        comment: v.comment,
        created_at: v.created_at,
    }
}

async fn list_versions(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<ListSecretVersionsResponse>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(ListSecretVersionsResponse {
        versions: s
            .storage
            .list_versions(&project, &env, &path, &name)?
            .into_iter()
            .map(version_meta_to_dto)
            .collect(),
    }))
}

async fn get_version(
    State(s): State<AppState>,
    Path((project, env, name, version)): Path<(String, String, String, i64)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretVersionWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(version_value_to_dto(
        s.storage.get_version(&project, &env, &path, &name, version)?,
    )))
}

async fn restore_version(
    State(s): State<AppState>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_version(
        &project,
        &env,
        &path,
        &name,
        req.version,
        req.comment.as_deref(),
    )?;
    // Re-read to return the SecretWithValueDto shape consistently.
    let full = s.storage.get_secret(&project, &env, &path, &name)?;
    Ok(Json(to_dto(full)))
}
```

- [ ] **Step 2: Build**

Run: `~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -5`
Expected: Finished, no new warnings.

- [ ] **Step 3: Smoke test**

```bash
export PATH="$HOME/.cargo/bin:$PATH"
rm -f /tmp/cryptal-1c.sock /tmp/cryptal-1c.lock
rm -rf /tmp/cryptal-1c-data
CRYPTAL_SOCKET=/tmp/cryptal-1c.sock \
  cargo run -p cryptal-daemon --quiet -- \
  --data-dir /tmp/cryptal-1c-data --socket /tmp/cryptal-1c.sock &
DAEMON=$!
until [ -S /tmp/cryptal-1c.sock ]; do sleep 0.2; done

curl -s --unix-socket /tmp/cryptal-1c.sock -H "Content-Type: application/json" \
  -d '{"slug":"myapp","name":"My App"}' http://localhost/v1/projects > /dev/null
curl -s --unix-socket /tmp/cryptal-1c.sock -X POST -H "Content-Type: application/json" \
  -d '{"parent_path":"/","name":"db"}' \
  http://localhost/v1/projects/myapp/environments/dev/folders > /dev/null

echo "---put v1 with comment---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock -X PUT \
  -H "Content-Type: application/json" \
  -d '{"path":"/db","name":"host","value":"v1","comment":"initial"}' \
  http://localhost/v1/projects/myapp/environments/dev/secrets

echo "---put v2---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock -X PUT \
  -H "Content-Type: application/json" \
  -d '{"path":"/db","name":"host","value":"v2"}' \
  http://localhost/v1/projects/myapp/environments/dev/secrets

echo "---list versions (expect v2 then v1)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/versions?path=/db"

echo "---get v1---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/versions/1?path=/db"

echo "---restore v1---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock -X POST \
  -H "Content-Type: application/json" \
  -d '{"version":1}' \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host/restore?path=/db"

echo "---live get (should be v1's value, current_version=3)---"
curl -s -w "\nHTTP=%{http_code}\n" --unix-socket /tmp/cryptal-1c.sock \
  "http://localhost/v1/projects/myapp/environments/dev/secrets/host?path=/db"

kill -TERM $DAEMON
wait $DAEMON 2>/dev/null
rm -f /tmp/cryptal-1c.sock /tmp/cryptal-1c.lock
rm -rf /tmp/cryptal-1c-data
```

Expected: all curls return HTTP=200. List shows two versions desc with comments. Get v1 returns value "v1". Restore returns SecretWithValueDto with `current_version: 3` and `value: "v1"`. Live get matches.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(daemon): add version list/get/restore routes, wire put comment"
```

---

## Task 8: Client — three new methods + extend `put_secret` signature

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`

- [ ] **Step 1: Extend imports**

Edit the existing `use cryptal_proto::{...}` line in `crates/cryptal-client/src/lib.rs` to include:

```rust
use cryptal_proto::{
    CreateEnvironmentRequest, CreateFolderRequest, EnvironmentDto, FolderDto,
    ListEnvironmentsResponse, ListFoldersResponse, ListSecretVersionsResponse,
    ListSecretsResponse, PutSecretRequest, RestoreVersionRequest, SecretVersionWithValueDto,
    SecretWithValueDto, UpdateEnvironmentRequest, UpdateFolderRequest,
};
```

- [ ] **Step 2: Update `put_secret` signature**

Find:

```rust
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
```

Change to:

```rust
    pub async fn put_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/environments/{env}/secrets"),
            &PutSecretRequest {
                path: path.into(),
                name: name.into(),
                value: value.into(),
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }
```

Update existing in-tree callers: `crates/cryptal-client/tests/e2e_secrets.rs` calls `put_secret` multiple times. Append `, None` to each.

Find:
```rust
    let put = client
        .put_secret("myapp", "dev", "/db", "host", "localhost")
        .await
        .unwrap();
```
And the second put. Append `, None` to each (5 args → 6 args).

- [ ] **Step 3: Append three new methods**

Append to the impl block:

```rust
    pub async fn list_versions_for_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<ListSecretVersionsResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/versions?path={escaped}"
            ),
        )
        .await
    }

    pub async fn get_secret_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
    ) -> Result<SecretVersionWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}?path={escaped}"
            ),
        )
        .await
    }

    pub async fn restore_secret_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/restore?path={escaped}"
            ),
            &RestoreVersionRequest {
                version,
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }
```

- [ ] **Step 4: Build, expect green**

Run: `~/.cargo/bin/cargo build -p cryptal-client 2>&1 | tail -5`
Expected: Finished, no warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-client/src/lib.rs crates/cryptal-client/tests/e2e_secrets.rs
git commit -m "feat(client): add version list/get/restore, extend put_secret with comment"
```

---

## Task 9: Rust E2E `tests/e2e_versions.rs`

**Files:**
- Create: `crates/cryptal-client/tests/e2e_versions.rs`

- [ ] **Step 1: Write the test**

Create `crates/cryptal-client/tests/e2e_versions.rs`:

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
async fn full_version_lifecycle() {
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
    client.create_folder("myapp", "dev", "/", "db").await.unwrap();

    client
        .put_secret("myapp", "dev", "/db", "host", "v1", Some("initial"))
        .await
        .unwrap();
    client
        .put_secret("myapp", "dev", "/db", "host", "v2", None)
        .await
        .unwrap();
    client
        .put_secret("myapp", "dev", "/db", "host", "v3", Some("typo fix"))
        .await
        .unwrap();

    let versions = client
        .list_versions_for_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    assert_eq!(versions.versions.len(), 3);
    assert_eq!(versions.versions[0].version, 3);
    assert_eq!(versions.versions[0].comment.as_deref(), Some("typo fix"));
    assert_eq!(versions.versions[2].version, 1);

    let v1 = client
        .get_secret_version("myapp", "dev", "/db", "host", 1)
        .await
        .unwrap();
    assert_eq!(v1.value, "v1");
    assert_eq!(v1.comment.as_deref(), Some("initial"));

    let restored = client
        .restore_secret_version("myapp", "dev", "/db", "host", 1, Some("revert"))
        .await
        .unwrap();
    assert_eq!(restored.current_version, 4);
    assert_eq!(restored.value, "v1");

    let listed = client
        .list_versions_for_secret("myapp", "dev", "/db", "host")
        .await
        .unwrap();
    assert_eq!(listed.versions.len(), 4);
    assert_eq!(listed.versions[0].comment.as_deref(), Some("revert"));

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 2: Run, expect pass**

Run: `~/.cargo/bin/cargo test -p cryptal-client --test e2e_versions 2>&1 | tail -15`
Expected: `1 passed`.

Also run full client suite: `~/.cargo/bin/cargo test -p cryptal-client 2>&1 | grep "test result:"`
Expected: 1.A's e2e_projects + 1.B's e2e_secrets + this new one = 3 passed.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-client/tests/e2e_versions.rs
git commit -m "test(client): add E2E version lifecycle test"
```

---

## Task 10: PyO3 bindings + Python SDK + Python E2E

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`
- Modify: `python/cryptal/__init__.py`
- Create: `tests/python/test_versions_e2e.py`

- [ ] **Step 1: Update `put_secret` PyO3 method**

Find in `crates/cryptal-py/src/lib.rs`:

```rust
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
```

Change to:

```rust
    #[pyo3(signature = (project, env, path, name, value, comment=None))]
    fn put_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let value = value.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.put_secret(&project, &env, &path, &name, &value, comment.as_deref()).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }
```

- [ ] **Step 2: Add three new PyO3 methods inside the existing `impl Client` block**

Append (before its closing `}`):

```rust
    fn list_versions_for_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.list_versions_for_secret(&project, &env, &path, &name).await
                })
            })
            .map_err(map_err)?;
        resp.versions
            .iter()
            .map(|m| version_meta_dto_to_dict(py, m))
            .collect()
    }

    fn get_secret_version(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.get_secret_version(&project, &env, &path, &name, version).await
                })
            })
            .map_err(map_err)?;
        version_with_value_dto_to_dict(py, &dto)
    }

    #[pyo3(signature = (project, env, path, name, version, comment=None))]
    fn restore_secret_version(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.restore_secret_version(&project, &env, &path, &name, version, comment.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }
```

- [ ] **Step 3: Add two new dict converters at module scope**

Append (after the existing `secret_value_dto_to_dict`):

```rust
fn version_meta_dto_to_dict(
    py: Python<'_>,
    m: &cryptal_proto::SecretVersionMetaDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &m.id)?;
    dict.set_item("version", m.version)?;
    dict.set_item("created_at", m.created_at)?;
    dict.set_item("comment", &m.comment)?;
    Ok(dict.into())
}

fn version_with_value_dto_to_dict(
    py: Python<'_>,
    v: &cryptal_proto::SecretVersionWithValueDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &v.id)?;
    dict.set_item("version", v.version)?;
    dict.set_item("value", &v.value)?;
    dict.set_item("comment", &v.comment)?;
    dict.set_item("created_at", v.created_at)?;
    Ok(dict.into())
}
```

- [ ] **Step 4: Update Python `SecretsAPI`**

Edit `python/cryptal/__init__.py`. Find the `SecretsAPI` class. Change `put` and append three methods:

```python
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
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.put_secret(project, env, path, name, value, comment)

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

    def list_versions(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
    ) -> list[dict[str, Any]]:
        return self.native.list_versions_for_secret(project, env, path, name)

    def get_version(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
    ) -> dict[str, Any]:
        return self.native.get_secret_version(project, env, path, name, version)

    def restore(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return self.native.restore_secret_version(project, env, path, name, version, comment)
```

- [ ] **Step 5: Create Python E2E tests**

Create `tests/python/test_versions_e2e.py`:

```python
import pytest


def test_put_with_comment_stored_on_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1", comment="initial")
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert len(versions) == 1
    assert versions[0]["version"] == 1
    assert versions[0]["comment"] == "initial"


def test_list_versions_desc_order(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2", comment="dns flip")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v3")
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert [v["version"] for v in versions] == [3, 2, 1]
    assert versions[1]["comment"] == "dns flip"


def test_get_old_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    v1 = c.secrets.get_version("myapp", "dev", path="/db", name="host", version=1)
    assert v1["value"] == "v1"
    assert v1["version"] == 1


def test_restore_old_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v3")
    restored = c.secrets.restore(
        "myapp", "dev", path="/db", name="host", version=1, comment="revert"
    )
    assert restored["current_version"] == 4
    assert restored["value"] == "v1"
    live = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert live["value"] == "v1"
    assert live["current_version"] == 4
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert versions[0]["comment"] == "revert"


def test_get_nonexistent_version_keyerror(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    with pytest.raises(KeyError):
        c.secrets.get_version("myapp", "dev", path="/db", name="host", version=99)
```

- [ ] **Step 6: Rebuild + run all Python tests**

```bash
. .venv/bin/activate
export PATH="$HOME/.cargo/bin:$PATH"
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```

Expected: 1.B's 19 tests + 5 new = **24 passed**.

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-py/src/lib.rs python/cryptal/__init__.py tests/python/test_versions_e2e.py
git commit -m "feat(py): add version list/get/restore bindings + Python E2E"
```

---

## Task 11: Final slice verification + tag

- [ ] **Step 1: Cargo full suite**

Run: `~/.cargo/bin/cargo test --workspace --exclude cryptal-py 2>&1 | grep "test result:"`
Expected: every line `ok.`. New totals: 1.B's 54 + ~13 new core tests + 1 new client e2e = ~68.

- [ ] **Step 2: Clippy strict**

Run: `~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings 2>&1 | tail -5`
Expected: Finished. If warnings, fix them.

- [ ] **Step 3: Rustfmt**

Run: `~/.cargo/bin/cargo fmt --check`
Expected: no diff. If diff: `cargo fmt --all` and commit the formatting fixes.

- [ ] **Step 4: Python E2E**

```bash
. .venv/bin/activate
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```

Expected: 24 passed.

- [ ] **Step 5: Full PR commit-by-commit review pass**

Before opening the PR, walk every commit in `main..phase-1c`. For each:
- Read `git show <sha>`.
- Verify: correctness, security (AAD binding, SQL injection / LIKE wildcards), Debug redaction on plaintext-bearing structs, transaction boundaries, dead code, error message disclosure.
- Tier any findings: must-fix, should-fix, note.
- Fix must-fix items before opening the PR.

(This is the project rule from the 1.B retrospective — `memory/feedback_phase_review_before_pr.md`.)

- [ ] **Step 6: Tag**

```bash
git tag phase-1c-done
```

- [ ] **Step 7: If `cargo fmt` produced edits or review fixes happened, commit them as a separate `chore:` or `fix:` commit and push.**

---

## Self-review notes (internal)

- **Spec coverage:**
  - § Storage layer → T1 (domain) + T2 (put comment) + T3 (list_versions) + T4 (get_version) + T5 (restore_version). ✓
  - § Cryptography path (re-seal under new AAD) → T5 step 3 explicitly + T5 step 1 `restore_version_aad_binds_to_new_version_not_old` test. ✓
  - § HTTP API → T7. ✓
  - § Python SDK → T10. ✓
  - § Testing → covered across T2/T3/T4/T5 unit + T9 Rust E2E + T10 Python E2E. Daemon curl smoke is T7 step 3. ✓
- **Placeholder scan:** no TBD/TODO/handwaves. All code blocks complete.
- **Type consistency:**
  - `SecretVersionMeta`, `SecretVersionWithValue` defined T1, used T3/T4.
  - `SecretVersionMetaDto`, `SecretVersionWithValueDto`, `ListSecretVersionsResponse`, `RestoreVersionRequest` defined T6, used T7/T8.
  - `put_secret(..., comment: Option<&str>)` signature consistent across T2 (storage), T8 (client), T10 (pyo3).
  - `restore_version(..., comment: Option<&str>)` and `restore` Python signature consistent.
  - PyO3 `version_meta_dto_to_dict` and `version_with_value_dto_to_dict` named consistently.
- **Branching:** assumes you start on `phase-1c` cut from `main`. Already done.
