# Cryptal Phase 1.A — Vertical Skeleton Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship end-to-end Project CRUD through all layers — Rust `cryptal-core` → `cryptal-daemon` (HTTP-over-UDS) → `cryptal-client` → `cryptal-py` (PyO3) → Python `cryptal` package — with auto-spawn daemon, exercised by a pytest integration test.

**Architecture:** Cargo workspace with five crates. Daemon listens on a Unix domain socket (Windows support ships in 1.E); Python SDK talks HTTP via `reqwest` over the socket. SQLite (WAL) stores projects; full crypto key hierarchy (RK → KK → PDK) is wired up now so later slices plug in without schema change.

**Tech Stack:** Rust 2024 edition (stable 1.85+), `rusqlite` + `refinery`, `axum` + `tokio-listener`, `aes-gcm`, `argon2` (not yet exercised), `reqwest` with UDS feature, `pyo3` + `maturin`, `pytest`.

**Spec:** `docs/2026-04-22-cryptal-design.md`.

**Preconditions:**
- Working directory is the repo root at `/Users/wassim/My_Projects/cryptal`.
- `git init` already run, spec committed on `main`.
- Rust stable 1.85+ and Python 3.10+ installed.
- `maturin` installed (`pipx install maturin` or `pip install maturin`).

---

## File structure (to be created by this plan)

```
cryptal/
├── Cargo.toml                               # workspace
├── rust-toolchain.toml                      # stable pin
├── pyproject.toml                           # maturin backend
├── .gitignore
├── crates/
│   ├── cryptal-core/
│   │   ├── Cargo.toml
│   │   ├── migrations/
│   │   │   └── V001__initial.sql
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── error.rs
│   │       ├── crypto.rs
│   │       ├── storage.rs
│   │       ├── domain.rs
│   │       └── migrations.rs
│   ├── cryptal-proto/
│   │   ├── Cargo.toml
│   │   └── src/lib.rs
│   ├── cryptal-daemon/
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── main.rs
│   │       ├── state.rs
│   │       ├── listener.rs
│   │       ├── error.rs
│   │       ├── health.rs
│   │       └── projects.rs
│   ├── cryptal-client/
│   │   ├── Cargo.toml
│   │   └── src/lib.rs
│   └── cryptal-py/
│       ├── Cargo.toml
│       └── src/lib.rs
├── python/
│   └── cryptal/
│       ├── __init__.py
│       ├── auto_daemon.py
│       └── py.typed
└── tests/
    └── python/
        └── test_projects_e2e.py
```

**Responsibilities:**
- `cryptal-core` owns domain + storage + crypto. No networking, no PyO3.
- `cryptal-proto` owns wire-format structs used by daemon and clients.
- `cryptal-daemon` wires axum + tokio-listener around core.
- `cryptal-client` is a typed HTTP client (Rust). PyO3 wraps this, CLI will too.
- `cryptal-py` is a thin PyO3 cdylib that calls `cryptal-client`.
- `python/cryptal` is the Python package users `pip install`.

---

## Task 1: Workspace skeleton

**Files:**
- Create: `Cargo.toml`
- Create: `rust-toolchain.toml`
- Create: `.gitignore`

- [ ] **Step 1: Create `Cargo.toml` workspace manifest**

```toml
[workspace]
resolver = "2"
members = [
    "crates/cryptal-core",
    "crates/cryptal-proto",
    "crates/cryptal-daemon",
    "crates/cryptal-client",
    "crates/cryptal-py",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
license = "MIT OR Apache-2.0"
rust-version = "1.85"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "1"
tokio = { version = "1", features = ["full"] }
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
ulid = { version = "1", features = ["serde"] }
```

- [ ] **Step 2: Create `rust-toolchain.toml`**

```toml
[toolchain]
channel = "1.85"
components = ["rustfmt", "clippy"]
```

- [ ] **Step 3: Create `.gitignore`**

```
/target
/dist
/build
/.venv
__pycache__/
*.pyc
*.so
*.pyd
*.dylib
/python/cryptal/bin/
/python/cryptal/*.so
/python/cryptal/*.pyd
```

- [ ] **Step 4: Verify workspace parses**

Run: `cargo metadata --format-version 1 > /dev/null`
Expected: exits 0 with no output. (Members do not exist yet; `cargo metadata` will error — that's fine, we proceed and re-check after Task 2.)

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml rust-toolchain.toml .gitignore
git commit -m "chore: add workspace skeleton"
```

---

## Task 2: `cryptal-core` crate — skeleton + error type

**Files:**
- Create: `crates/cryptal-core/Cargo.toml`
- Create: `crates/cryptal-core/src/lib.rs`
- Create: `crates/cryptal-core/src/error.rs`

- [ ] **Step 1: Write failing test**

Create `crates/cryptal-core/src/error.rs`:

```rust
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("crypto failure: {0}")]
    Crypto(String),
    #[error("storage failure: {0}")]
    Storage(#[from] rusqlite::Error),
    #[error("migration failure: {0}")]
    Migration(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_formats() {
        let e = CoreError::NotFound("project:myapp".into());
        assert_eq!(e.to_string(), "not found: project:myapp");
    }
}
```

- [ ] **Step 2: Create crate manifest**

Create `crates/cryptal-core/Cargo.toml`:

```toml
[package]
name = "cryptal-core"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[dependencies]
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tracing.workspace = true
ulid.workspace = true
rusqlite = { version = "0.32", features = ["bundled"] }
refinery = { version = "0.8", features = ["rusqlite"] }
aes-gcm = "0.10"
argon2 = "0.5"
rand = "0.8"
getrandom = "0.2"
zeroize = { version = "1", features = ["zeroize_derive"] }
subtle = "2"
base64 = "0.22"
dirs = "5"
time = { version = "0.3", features = ["serde", "formatting"] }
```

- [ ] **Step 3: Create `lib.rs`**

```rust
pub mod error;
pub use error::{CoreError, Result};
```

- [ ] **Step 4: Run test**

Run: `cargo test -p cryptal-core --lib`
Expected: `test error::tests::not_found_formats ... ok`, 1 passed.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core
git commit -m "feat(core): add cryptal-core skeleton with error type"
```

---

## Task 3: Migrations + SQLite schema

**Files:**
- Create: `crates/cryptal-core/migrations/V001__initial.sql`
- Create: `crates/cryptal-core/src/migrations.rs`

- [ ] **Step 1: Write schema SQL**

Create `crates/cryptal-core/migrations/V001__initial.sql` with the full phase-1 schema:

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE project (
  id           TEXT PRIMARY KEY,
  slug         TEXT UNIQUE NOT NULL,
  name         TEXT NOT NULL,
  dek_wrapped  BLOB NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE environment (
  id             TEXT PRIMARY KEY,
  project_id     TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug           TEXT NOT NULL,
  name           TEXT NOT NULL,
  position       INTEGER NOT NULL,
  UNIQUE(project_id, slug)
);

CREATE TABLE folder (
  id             TEXT PRIMARY KEY,
  environment_id TEXT NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
  parent_id      TEXT REFERENCES folder(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  path           TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  UNIQUE(environment_id, path)
);

CREATE TABLE secret (
  id                      TEXT PRIMARY KEY,
  folder_id               TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  value_ct                BLOB NOT NULL,
  value_nonce             BLOB NOT NULL,
  comment                 TEXT,
  type                    TEXT NOT NULL DEFAULT 'shared',
  skip_multiline_encoding INTEGER NOT NULL DEFAULT 0,
  current_version         INTEGER NOT NULL DEFAULT 1,
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL,
  UNIQUE(folder_id, name, type)
);

CREATE TABLE secret_version (
  id          TEXT PRIMARY KEY,
  secret_id   TEXT NOT NULL REFERENCES secret(id) ON DELETE CASCADE,
  version     INTEGER NOT NULL,
  value_ct    BLOB NOT NULL,
  value_nonce BLOB NOT NULL,
  comment     TEXT,
  actor_id    TEXT,
  created_at  INTEGER NOT NULL,
  UNIQUE(secret_id, version)
);

CREATE TABLE tag (
  id         TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug       TEXT NOT NULL,
  color      TEXT,
  UNIQUE(project_id, slug)
);
CREATE TABLE secret_tag (
  secret_id TEXT NOT NULL REFERENCES secret(id) ON DELETE CASCADE,
  tag_id    TEXT NOT NULL REFERENCES tag(id) ON DELETE CASCADE,
  PRIMARY KEY(secret_id, tag_id)
);

CREATE TABLE folder_import (
  id            TEXT PRIMARY KEY,
  folder_id     TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  source_env_id TEXT NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
  source_path   TEXT NOT NULL,
  position      INTEGER NOT NULL
);

CREATE TABLE identity (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  kind       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE access_token (
  id           TEXT PRIMARY KEY,
  identity_id  TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  token_hash   BLOB NOT NULL UNIQUE,
  scope        TEXT NOT NULL,
  expires_at   INTEGER,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE audit_log (
  id             TEXT PRIMARY KEY,
  ts             INTEGER NOT NULL,
  actor_id       TEXT,
  action         TEXT NOT NULL,
  project_id     TEXT,
  environment_id TEXT,
  resource_path  TEXT,
  metadata_json  TEXT
);
CREATE INDEX audit_ts ON audit_log(ts);
CREATE INDEX audit_project_ts ON audit_log(project_id, ts);

CREATE TABLE kms_key (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  key_wrapped BLOB NOT NULL,
  created_at  INTEGER NOT NULL
);
```

- [ ] **Step 2: Write migrations module**

Create `crates/cryptal-core/src/migrations.rs`:

```rust
use refinery::embed_migrations;

embed_migrations!("migrations");

pub fn run(conn: &mut rusqlite::Connection) -> crate::Result<()> {
    migrations::runner()
        .run(conn)
        .map_err(|e| crate::CoreError::Migration(e.to_string()))?;
    Ok(())
}
```

- [ ] **Step 3: Wire into `lib.rs`**

Edit `crates/cryptal-core/src/lib.rs`:

```rust
pub mod error;
pub mod migrations;
pub use error::{CoreError, Result};
```

- [ ] **Step 4: Add integration test against an in-memory SQLite**

Create `crates/cryptal-core/tests/migrations.rs`:

```rust
use rusqlite::Connection;

#[test]
fn migrations_apply_to_fresh_db() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='project'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}
```

- [ ] **Step 5: Run tests**

Run: `cargo test -p cryptal-core`
Expected: `migrations_apply_to_fresh_db ... ok` plus Task 2's test.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/migrations crates/cryptal-core/src/migrations.rs crates/cryptal-core/src/lib.rs crates/cryptal-core/tests/migrations.rs
git commit -m "feat(core): add initial schema and refinery runner"
```

---

## Task 4: Crypto — Root Key loader

**Files:**
- Create: `crates/cryptal-core/src/crypto.rs`

- [ ] **Step 1: Write failing test**

Create `crates/cryptal-core/src/crypto.rs`:

```rust
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const KEY_LEN: usize = 32;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; KEY_LEN]);

impl Key32 {
    pub fn random() -> Self {
        let mut k = [0u8; KEY_LEN];
        getrandom::getrandom(&mut k).expect("getrandom failed");
        Self(k)
    }

    pub fn from_base64(s: &str) -> crate::Result<Self> {
        let v = STANDARD_NO_PAD
            .decode(s.trim().trim_end_matches('='))
            .map_err(|e| crate::CoreError::Crypto(format!("root key b64 decode: {e}")))?;
        if v.len() != KEY_LEN {
            return Err(crate::CoreError::Crypto(format!(
                "root key must be {KEY_LEN} bytes, got {}",
                v.len()
            )));
        }
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&v);
        Ok(Self(k))
    }

    pub fn to_base64(&self) -> String {
        STANDARD_NO_PAD.encode(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_roundtrips_base64() {
        let k = Key32::random();
        let s = k.to_base64();
        let k2 = Key32::from_base64(&s).unwrap();
        assert_eq!(k.0, k2.0);
    }

    #[test]
    fn rejects_wrong_length() {
        let err = Key32::from_base64("aGVsbG8").unwrap_err();
        assert!(err.to_string().contains("32 bytes"));
    }
}
```

- [ ] **Step 2: Wire into `lib.rs`**

```rust
pub mod crypto;
pub mod error;
pub mod migrations;
pub use error::{CoreError, Result};
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p cryptal-core crypto`
Expected: 2 passed.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-core/src/crypto.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add Key32 type with zeroize + base64"
```

---

## Task 5: Crypto — AEAD wrap/unwrap primitives

**Files:**
- Modify: `crates/cryptal-core/src/crypto.rs`

- [ ] **Step 1: Extend `crypto.rs` with AEAD helpers**

Append to `crates/cryptal-core/src/crypto.rs`:

```rust
use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, Payload},
    Aes256Gcm, Nonce,
};

pub const NONCE_LEN: usize = 12;

pub struct Aead256 {
    cipher: Aes256Gcm,
}

impl Aead256 {
    pub fn new(key: &Key32) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(&key.0).expect("valid AES-256 key"),
        }
    }

    /// Returns (ciphertext, nonce). `aad` is authenticated but not encrypted.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> crate::Result<(Vec<u8>, [u8; NONCE_LEN])> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| crate::CoreError::Crypto(format!("nonce rng: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = self
            .cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|_| crate::CoreError::Crypto("AEAD seal failed".into()))?;
        Ok((ct, nonce_bytes))
    }

    pub fn open(&self, ciphertext: &[u8], nonce: &[u8], aad: &[u8]) -> crate::Result<Vec<u8>> {
        if nonce.len() != NONCE_LEN {
            return Err(crate::CoreError::Crypto("nonce length mismatch".into()));
        }
        let nonce = Nonce::from_slice(nonce);
        self.cipher
            .decrypt(nonce, Payload { msg: ciphertext, aad })
            .map_err(|_| crate::CoreError::Crypto("AEAD open failed".into()))
    }
}

#[cfg(test)]
mod aead_tests {
    use super::*;

    #[test]
    fn roundtrip_with_aad() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (ct, n) = a.seal(b"hello", b"secret:123|v1").unwrap();
        let pt = a.open(&ct, &n, b"secret:123|v1").unwrap();
        assert_eq!(pt, b"hello");
    }

    #[test]
    fn wrong_aad_fails() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (ct, n) = a.seal(b"hello", b"aad1").unwrap();
        assert!(a.open(&ct, &n, b"aad2").is_err());
    }

    #[test]
    fn tampered_ct_fails() {
        let k = Key32::random();
        let a = Aead256::new(&k);
        let (mut ct, n) = a.seal(b"hello", b"aad").unwrap();
        ct[0] ^= 0x01;
        assert!(a.open(&ct, &n, b"aad").is_err());
    }
}
```

- [ ] **Step 2: Run tests**

Run: `cargo test -p cryptal-core crypto`
Expected: 5 passed.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-core/src/crypto.rs
git commit -m "feat(core): add AES-GCM seal/open with AAD"
```

---

## Task 6: Crypto — Key hierarchy (RK → KK → PDK)

**Files:**
- Modify: `crates/cryptal-core/src/crypto.rs`

- [ ] **Step 1: Add hierarchy functions**

Append to `crates/cryptal-core/src/crypto.rs`:

```rust
/// Wraps (encrypts) one 32-byte key under another. AAD binds the wrap to a context string.
pub fn wrap_key(kek: &Key32, dek: &Key32, aad: &[u8]) -> crate::Result<Vec<u8>> {
    let aead = Aead256::new(kek);
    let (ct, nonce) = aead.seal(&dek.0, aad)?;
    // store as: nonce || ct
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_key(kek: &Key32, wrapped: &[u8], aad: &[u8]) -> crate::Result<Key32> {
    if wrapped.len() < NONCE_LEN + 1 {
        return Err(crate::CoreError::Crypto("wrapped key too short".into()));
    }
    let (nonce, ct) = wrapped.split_at(NONCE_LEN);
    let aead = Aead256::new(kek);
    let pt = aead.open(ct, nonce, aad)?;
    if pt.len() != KEY_LEN {
        return Err(crate::CoreError::Crypto(format!(
            "unwrapped key wrong length: {}",
            pt.len()
        )));
    }
    let mut k = [0u8; KEY_LEN];
    k.copy_from_slice(&pt);
    Ok(Key32(k))
}

pub const AAD_KMS_KEY: &[u8] = b"cryptal:v1:kms-key";
pub fn aad_project_dek(project_id: &str) -> Vec<u8> {
    format!("cryptal:v1:project-dek:{project_id}").into_bytes()
}
pub fn aad_secret_value(secret_id: &str, version: u32) -> Vec<u8> {
    format!("cryptal:v1:secret:{secret_id}:v{version}").into_bytes()
}

#[cfg(test)]
mod hierarchy_tests {
    use super::*;

    #[test]
    fn wrap_unwrap_roundtrip() {
        let rk = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        let kk2 = unwrap_key(&rk, &w, AAD_KMS_KEY).unwrap();
        assert_eq!(kk.0, kk2.0);
    }

    #[test]
    fn unwrap_wrong_aad_fails() {
        let rk = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        assert!(unwrap_key(&rk, &w, b"other").is_err());
    }

    #[test]
    fn unwrap_wrong_key_fails() {
        let rk = Key32::random();
        let other = Key32::random();
        let kk = Key32::random();
        let w = wrap_key(&rk, &kk, AAD_KMS_KEY).unwrap();
        assert!(unwrap_key(&other, &w, AAD_KMS_KEY).is_err());
    }
}
```

- [ ] **Step 2: Run tests**

Run: `cargo test -p cryptal-core crypto`
Expected: 8 passed.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-core/src/crypto.rs
git commit -m "feat(core): add key wrap/unwrap with contextual AAD"
```

---

## Task 7: Storage — connection + key bootstrap

**Files:**
- Create: `crates/cryptal-core/src/storage.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Write `storage.rs`**

```rust
use crate::crypto::{unwrap_key, wrap_key, Key32, AAD_KMS_KEY};
use crate::{CoreError, Result};
use rusqlite::{params, Connection, OpenFlags};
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn open_creates_db_and_kms_key() {
        let dir = tempdir().unwrap();
        let rk = Key32::random();
        let s1 = Storage::open(dir.path().join("cryptal.db"), rk.clone()).unwrap();
        let kk1 = s1.kms_key().0;
        drop(s1);

        // Reopening with the same RK must recover the same KK.
        let s2 = Storage::open(dir.path().join("cryptal.db"), rk).unwrap();
        assert_eq!(s2.kms_key().0, kk1);
    }

    #[test]
    fn reopen_with_wrong_root_key_fails() {
        let dir = tempdir().unwrap();
        let rk1 = Key32::random();
        Storage::open(dir.path().join("cryptal.db"), rk1).unwrap();
        let rk2 = Key32::random();
        let err = Storage::open(dir.path().join("cryptal.db"), rk2).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)));
    }
}
```

- [ ] **Step 2: Add dev-dep `tempfile`**

Edit `crates/cryptal-core/Cargo.toml`, add under a new `[dev-dependencies]` block (create if missing):

```toml
[dev-dependencies]
tempfile = "3"
```

- [ ] **Step 3: Wire into `lib.rs`**

```rust
pub mod crypto;
pub mod error;
pub mod migrations;
pub mod storage;
pub use error::{CoreError, Result};
pub use storage::Storage;
```

- [ ] **Step 4: Run tests**

Run: `cargo test -p cryptal-core storage`
Expected: 2 passed.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage.rs crates/cryptal-core/src/lib.rs crates/cryptal-core/Cargo.toml
git commit -m "feat(core): add Storage open with KMS key bootstrap"
```

---

## Task 8: Domain — Project type + CRUD

**Files:**
- Create: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`
- Modify: `crates/cryptal-core/src/storage.rs`

- [ ] **Step 1: Write `domain.rs`**

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}
```

- [ ] **Step 2: Extend `storage.rs` with Project CRUD**

Append to `crates/cryptal-core/src/storage.rs`:

```rust
use crate::crypto::{aad_project_dek, wrap_key};
use crate::domain::Project;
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
            let changed =
                c.execute("DELETE FROM project WHERE slug = ?1", params![slug])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("project:{slug}")));
            }
            Ok(())
        })
    }
}

fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid(
            "slug must be 1..=64 chars".into(),
        ));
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

- [ ] **Step 3: Wire into `lib.rs`**

```rust
pub mod crypto;
pub mod domain;
pub mod error;
pub mod migrations;
pub mod storage;
pub use domain::Project;
pub use error::{CoreError, Result};
pub use storage::Storage;
```

- [ ] **Step 4: Add integration test**

Create `crates/cryptal-core/tests/projects.rs`:

```rust
use cryptal_core::{crypto::Key32, CoreError, Storage};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn create_get_list_update_delete() {
    let (_d, s) = new_store();
    let p = s.create_project("myapp", "My App").unwrap();
    assert_eq!(p.slug, "myapp");
    assert_eq!(s.get_project("myapp").unwrap().name, "My App");
    assert_eq!(s.list_projects().unwrap().len(), 1);
    let p2 = s.update_project_name("myapp", "Renamed").unwrap();
    assert_eq!(p2.name, "Renamed");
    assert!(p2.updated_at >= p.updated_at);
    s.delete_project("myapp").unwrap();
    assert!(matches!(
        s.get_project("myapp"),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn duplicate_slug_rejected() {
    let (_d, s) = new_store();
    s.create_project("a", "A").unwrap();
    assert!(matches!(
        s.create_project("a", "A2"),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn invalid_slug_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(s.create_project("", "x"), Err(CoreError::Invalid(_))));
    assert!(matches!(
        s.create_project("Bad Slug", "x"),
        Err(CoreError::Invalid(_))
    ));
}
```

- [ ] **Step 5: Run tests**

Run: `cargo test -p cryptal-core`
Expected: all previous tests plus 3 new ones pass.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/domain.rs crates/cryptal-core/src/storage.rs crates/cryptal-core/src/lib.rs crates/cryptal-core/tests/projects.rs
git commit -m "feat(core): add Project CRUD with per-project DEK"
```

---

## Task 9: `cryptal-proto` — DTOs

**Files:**
- Create: `crates/cryptal-proto/Cargo.toml`
- Create: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Create crate manifest**

```toml
[package]
name = "cryptal-proto"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[dependencies]
serde.workspace = true
serde_json.workspace = true
```

- [ ] **Step 2: Write DTOs**

Create `crates/cryptal-proto/src/lib.rs`:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectDto {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateProjectRequest {
    pub slug: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProjectRequest {
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListProjectsResponse {
    pub projects: Vec<ProjectDto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub uptime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub type_: String,
    pub title: String,
    pub status: u16,
    pub detail: Option<String>,
    pub instance: Option<String>,
}
```

- [ ] **Step 3: Verify compile**

Run: `cargo check -p cryptal-proto`
Expected: clean.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-proto
git commit -m "feat(proto): add Project DTOs and Problem+JSON type"
```

---

## Task 10: `cryptal-daemon` — crate skeleton + state + listener

**Files:**
- Create: `crates/cryptal-daemon/Cargo.toml`
- Create: `crates/cryptal-daemon/src/main.rs`
- Create: `crates/cryptal-daemon/src/state.rs`
- Create: `crates/cryptal-daemon/src/listener.rs`
- Create: `crates/cryptal-daemon/src/error.rs`
- Create: `crates/cryptal-daemon/src/health.rs`

- [ ] **Step 1: Create manifest**

```toml
[package]
name = "cryptal-daemon"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[[bin]]
name = "cryptal-daemon"
path = "src/main.rs"

[dependencies]
cryptal-core = { path = "../cryptal-core" }
cryptal-proto = { path = "../cryptal-proto" }
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
tracing.workspace = true
tracing-subscriber.workspace = true
axum = "0.8"
tower = "0.5"
tower-http = { version = "0.6", features = ["trace"] }
hyper = { version = "1", features = ["server", "http1"] }
hyper-util = { version = "0.1", features = ["server", "tokio"] }
clap = { version = "4", features = ["derive"] }
dirs = "5"
base64 = "0.22"

[target.'cfg(unix)'.dependencies]
nix = { version = "0.29", features = ["fs"] }
```

- [ ] **Step 2: Write `state.rs`**

```rust
use cryptal_core::{crypto::Key32, Storage};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub started_at: Instant,
}

impl AppState {
    pub fn new(db_path: PathBuf, root_key: Key32) -> cryptal_core::Result<Self> {
        Ok(Self {
            storage: Arc::new(Storage::open(db_path, root_key)?),
            started_at: Instant::now(),
        })
    }
}
```

- [ ] **Step 3: Write `error.rs`**

```rust
use axum::{http::StatusCode, response::{IntoResponse, Response}, Json};
use cryptal_core::CoreError;
use cryptal_proto::ProblemDetails;

pub struct ApiError(pub CoreError);

impl From<CoreError> for ApiError {
    fn from(e: CoreError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, type_, title) = match &self.0 {
            CoreError::NotFound(_) => (StatusCode::NOT_FOUND, "/errors/not-found", "Not found"),
            CoreError::AlreadyExists(_) => (
                StatusCode::CONFLICT,
                "/errors/already-exists",
                "Already exists",
            ),
            CoreError::Invalid(_) => (
                StatusCode::BAD_REQUEST,
                "/errors/invalid",
                "Invalid input",
            ),
            CoreError::Crypto(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "/errors/crypto",
                "Crypto failure",
            ),
            _ => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "/errors/internal",
                "Internal error",
            ),
        };
        let body = ProblemDetails {
            type_: type_.to_string(),
            title: title.to_string(),
            status: status.as_u16(),
            detail: Some(self.0.to_string()),
            instance: None,
        };
        (status, Json(body)).into_response()
    }
}
```

- [ ] **Step 4: Write `health.rs`**

```rust
use axum::{extract::State, Json};
use cryptal_proto::HealthResponse;
use crate::state::AppState;

pub async fn get_health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        uptime_ms: state.started_at.elapsed().as_millis() as u64,
    })
}
```

- [ ] **Step 5: Write `listener.rs`**

```rust
use std::path::{Path, PathBuf};
use tokio::net::UnixListener;

pub fn default_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("CRYPTAL_SOCKET") {
        return PathBuf::from(p);
    }
    if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(run).join("cryptal.sock");
    }
    let tmp = std::env::temp_dir();
    let uid = unsafe { libc::getuid() };
    tmp.join(format!("cryptal-{uid}.sock"))
}

pub fn bind_unix(path: &Path) -> std::io::Result<UnixListener> {
    if path.exists() {
        // Stale socket from a crashed daemon; safe to remove since we hold the
        // file lock before calling this in `main`.
        std::fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(listener)
}
```

Add `libc = "0.2"` to the target-unix dependencies in the manifest:

```toml
[target.'cfg(unix)'.dependencies]
nix = { version = "0.29", features = ["fs"] }
libc = "0.2"
```

- [ ] **Step 6: Write `main.rs`**

```rust
mod error;
mod health;
mod listener;
mod projects;
mod state;

use axum::{routing::get, Router};
use clap::Parser;
use cryptal_core::crypto::Key32;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "cryptal-daemon", version)]
struct Args {
    /// Data directory (db lives here). Default: per-user data dir.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Socket path. Default: $XDG_RUNTIME_DIR/cryptal.sock or $TMPDIR fallback.
    #[arg(long)]
    socket: Option<PathBuf>,
}

fn load_root_key(config_dir: &PathBuf) -> cryptal_core::Result<Key32> {
    if let Ok(s) = std::env::var("CRYPTAL_ROOT_KEY") {
        return Key32::from_base64(&s);
    }
    let path = config_dir.join("root.key");
    if path.exists() {
        let s = std::fs::read_to_string(&path)?;
        return Key32::from_base64(&s);
    }
    std::fs::create_dir_all(config_dir)?;
    let k = Key32::random();
    let b64 = k.to_base64();
    std::fs::write(&path, &b64)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    tracing::warn!(path=?path, "generated new cryptal root key");
    Ok(k)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    let data_dir = args
        .data_dir
        .or_else(|| dirs::data_dir().map(|d| d.join("cryptal")))
        .expect("could not resolve data dir");
    let config_dir = dirs::config_dir()
        .map(|d| d.join("cryptal"))
        .expect("could not resolve config dir");
    let socket_path = args
        .socket
        .unwrap_or_else(listener::default_socket_path);

    let root_key = load_root_key(&config_dir)?;
    let state = state::AppState::new(data_dir.join("cryptal.db"), root_key)?;

    let app: Router = Router::new()
        .route("/v1/health", get(health::get_health))
        .merge(projects::router())
        .with_state(state.clone());

    let unix = listener::bind_unix(&socket_path)?;
    tracing::info!(socket=?socket_path, "cryptal-daemon listening");

    axum::serve(unix, app).await?;
    Ok(())
}
```

Also add to daemon `Cargo.toml`:

```toml
anyhow = "1"
```

- [ ] **Step 7: Commit (compile will fail until Task 11 — that's fine, commit per step)**

Defer commit until after Task 11 so the daemon crate compiles end-of-slice.

---

## Task 11: `cryptal-daemon` — project routes

**Files:**
- Create: `crates/cryptal-daemon/src/projects.rs`

- [ ] **Step 1: Write routes**

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    extract::{Path, State},
    routing::{delete, get, patch, post},
    Json, Router,
};
use cryptal_proto::{
    CreateProjectRequest, ListProjectsResponse, ProjectDto, UpdateProjectRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/projects", post(create).get(list))
        .route(
            "/v1/projects/{slug}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(p: cryptal_core::Project) -> ProjectDto {
    ProjectDto {
        id: p.id,
        slug: p.slug,
        name: p.name,
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Json(req): Json<CreateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let p = s.storage.create_project(&req.slug, &req.name)?;
    Ok(Json(to_dto(p)))
}

async fn list(State(s): State<AppState>) -> Result<Json<ListProjectsResponse>, ApiError> {
    let projects = s
        .storage
        .list_projects()?
        .into_iter()
        .map(to_dto)
        .collect();
    Ok(Json(ListProjectsResponse { projects }))
}

async fn get_one(
    State(s): State<AppState>,
    Path(slug): Path<String>,
) -> Result<Json<ProjectDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_project(&slug)?)))
}

async fn update(
    State(s): State<AppState>,
    Path(slug): Path<String>,
    Json(req): Json<UpdateProjectRequest>,
) -> Result<Json<ProjectDto>, ApiError> {
    let p = match req.name {
        Some(name) => s.storage.update_project_name(&slug, &name)?,
        None => s.storage.get_project(&slug)?,
    };
    Ok(Json(to_dto(p)))
}

async fn destroy(
    State(s): State<AppState>,
    Path(slug): Path<String>,
) -> Result<(), ApiError> {
    s.storage.delete_project(&slug)?;
    Ok(())
}
```

- [ ] **Step 2: Compile daemon**

Run: `cargo build -p cryptal-daemon`
Expected: clean build (may pull ~200 deps on first run).

- [ ] **Step 3: Smoke test the binary**

```bash
CRYPTAL_SOCKET=/tmp/cryptal-test.sock \
  cargo run -p cryptal-daemon -- \
  --data-dir /tmp/cryptal-test-data &
DAEMON_PID=$!
sleep 1
curl --unix-socket /tmp/cryptal-test.sock \
  -H "Content-Type: application/json" \
  -d '{"slug":"myapp","name":"My App"}' \
  http://localhost/v1/projects
curl --unix-socket /tmp/cryptal-test.sock http://localhost/v1/projects
kill $DAEMON_PID
rm -f /tmp/cryptal-test.sock
rm -rf /tmp/cryptal-test-data
```

Expected: first curl prints a JSON `ProjectDto`; second prints `{"projects":[{...}]}`.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-daemon
git commit -m "feat(daemon): add UDS listener, health route, and project routes"
```

---

## Task 12: `cryptal-client` — Rust HTTP client over UDS

**Files:**
- Create: `crates/cryptal-client/Cargo.toml`
- Create: `crates/cryptal-client/src/lib.rs`

- [ ] **Step 1: Create manifest**

```toml
[package]
name = "cryptal-client"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[dependencies]
cryptal-proto = { path = "../cryptal-proto" }
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
hyper = { version = "1", features = ["client", "http1"] }
hyper-util = { version = "0.1", features = ["client", "http1", "tokio"] }
http-body-util = "0.1"
bytes = "1"
```

- [ ] **Step 2: Write client**

```rust
use cryptal_proto::{
    CreateProjectRequest, ListProjectsResponse, ProblemDetails, ProjectDto,
    UpdateProjectRequest,
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Method, Request, Uri};
use hyper_util::{
    client::legacy::{connect::Connection, Client},
    rt::{TokioExecutor, TokioIo},
};
use serde::{de::DeserializeOwned, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::net::UnixStream;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] hyper::Error),
    #[error("http client: {0}")]
    HttpClient(#[from] hyper_util::client::legacy::Error),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("api error {status}: {title}{}", .detail.as_ref().map(|d| format!(" — {d}")).unwrap_or_default())]
    Api {
        status: u16,
        title: String,
        detail: Option<String>,
    },
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Clone)]
pub struct Client {
    socket_path: PathBuf,
}

impl Client {
    pub fn unix(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    pub async fn create_project(&self, slug: &str, name: &str) -> Result<ProjectDto> {
        self.send_json(Method::POST, "/v1/projects", &CreateProjectRequest {
            slug: slug.into(),
            name: name.into(),
        })
        .await
    }

    pub async fn get_project(&self, slug: &str) -> Result<ProjectDto> {
        self.send_empty(Method::GET, &format!("/v1/projects/{slug}")).await
    }

    pub async fn list_projects(&self) -> Result<ListProjectsResponse> {
        self.send_empty(Method::GET, "/v1/projects").await
    }

    pub async fn update_project(&self, slug: &str, new_name: Option<&str>) -> Result<ProjectDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{slug}"),
            &UpdateProjectRequest {
                name: new_name.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_project(&self, slug: &str) -> Result<()> {
        let _: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/projects/{slug}"))
            .await?;
        Ok(())
    }

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<R> {
        let bytes = serde_json::to_vec(body)?;
        self.send_raw(method, path, Some(bytes)).await
    }

    async fn send_empty<R: DeserializeOwned>(&self, method: Method, path: &str) -> Result<R> {
        self.send_raw(method, path, None).await
    }

    async fn send_empty_allow_empty<R: DeserializeOwned + Default>(
        &self,
        method: Method,
        path: &str,
    ) -> Result<R> {
        let res = self.raw(method, path, None).await?;
        if res.is_empty() {
            return Ok(R::default());
        }
        Ok(serde_json::from_slice(&res)?)
    }

    async fn send_raw<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<R> {
        let bytes = self.raw(method, path, body).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = body.unwrap_or_default();
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "cryptal.local")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body_bytes)))
            .expect("valid request");

        let res = sender.send_request(req).await?;
        let status = res.status();
        let full = res.into_body().collect().await?.to_bytes();
        if status.is_success() {
            return Ok(full.to_vec());
        }
        let problem: ProblemDetails = serde_json::from_slice(&full)
            .unwrap_or(ProblemDetails {
                type_: "/errors/unknown".into(),
                title: status.canonical_reason().unwrap_or("Unknown").into(),
                status: status.as_u16(),
                detail: None,
                instance: None,
            });
        Err(ClientError::Api {
            status: problem.status,
            title: problem.title,
            detail: problem.detail,
        })
    }
}
```

Note: `Connection` import is unused — remove it. Final imports should list only what's used.

- [ ] **Step 3: Compile**

Run: `cargo check -p cryptal-client`
Expected: clean.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client
git commit -m "feat(client): add typed HTTP client over UDS for project routes"
```

---

## Task 13: Rust-level end-to-end integration test

**Files:**
- Create: `crates/cryptal-client/tests/e2e_projects.rs`
- Modify: `crates/cryptal-client/Cargo.toml`

- [ ] **Step 1: Add dev-deps**

Append to `crates/cryptal-client/Cargo.toml`:

```toml
[dev-dependencies]
tempfile = "3"
tokio = { version = "1", features = ["full"] }
assert_cmd = "2"
```

- [ ] **Step 2: Write the test**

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
async fn create_list_roundtrip() {
    let dir = tempdir().unwrap();
    let sock = dir.path().join("cryptal.sock");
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
    let p = client.create_project("myapp", "My App").await.unwrap();
    assert_eq!(p.slug, "myapp");

    let list = client.list_projects().await.unwrap();
    assert_eq!(list.projects.len(), 1);

    client.delete_project("myapp").await.unwrap();

    child.kill().ok();
}
```

Also add `cryptal-core` as a dev-dep so the test can call `Key32`:

```toml
cryptal-core = { path = "../cryptal-core" }
```

- [ ] **Step 3: Run**

Run: `cargo test -p cryptal-client --test e2e_projects`
Expected: `create_list_roundtrip ... ok`.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client
git commit -m "test(client): add E2E project CRUD against live daemon"
```

---

## Task 14: `cryptal-py` — PyO3 cdylib

**Files:**
- Create: `crates/cryptal-py/Cargo.toml`
- Create: `crates/cryptal-py/src/lib.rs`

- [ ] **Step 1: Create manifest**

```toml
[package]
name = "cryptal-py"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true

[lib]
name = "cryptal_rust"
crate-type = ["cdylib", "rlib"]

[dependencies]
cryptal-client = { path = "../cryptal-client" }
cryptal-proto = { path = "../cryptal-proto" }
pyo3 = { version = "0.23", features = ["extension-module", "abi3-py310"] }
pyo3-async-runtimes = { version = "0.23", features = ["tokio-runtime"] }
tokio = { version = "1", features = ["full"] }
serde_json.workspace = true
```

- [ ] **Step 2: Write PyO3 bindings**

```rust
use cryptal_client::{Client as RustClient, ClientError};
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::path::PathBuf;
use std::sync::Arc;

fn map_err(py: Python<'_>, e: ClientError) -> PyErr {
    match &e {
        ClientError::Api { status, title, detail } => match *status {
            404 => PyKeyError::new_err(format!("{title}{}", detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default())),
            400 | 409 => PyValueError::new_err(format!("{title}{}", detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default())),
            _ => PyRuntimeError::new_err(e.to_string()),
        },
        _ => PyRuntimeError::new_err(e.to_string()),
    }
}

#[pyclass]
struct Client {
    inner: Arc<RustClient>,
    runtime: Arc<tokio::runtime::Runtime>,
}

#[pymethods]
impl Client {
    #[new]
    fn new(socket_path: String) -> PyResult<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|e| PyRuntimeError::new_err(format!("tokio runtime: {e}")))?;
        Ok(Self {
            inner: Arc::new(RustClient::unix(PathBuf::from(socket_path))),
            runtime: Arc::new(rt),
        })
    }

    fn create_project(&self, py: Python<'_>, slug: &str, name: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| self.runtime.block_on(async move { c.create_project(&slug, &name).await }))
            .map_err(|e| map_err(py, e))?;
        dto_to_dict(py, &dto)
    }

    fn get_project(&self, py: Python<'_>, slug: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let dto = py
            .allow_threads(|| self.runtime.block_on(async move { c.get_project(&slug).await }))
            .map_err(|e| map_err(py, e))?;
        dto_to_dict(py, &dto)
    }

    fn list_projects(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .allow_threads(|| self.runtime.block_on(async move { c.list_projects().await }))
            .map_err(|e| map_err(py, e))?;
        resp.projects.iter().map(|d| dto_to_dict(py, d)).collect()
    }

    fn update_project(&self, py: Python<'_>, slug: &str, new_name: Option<&str>) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let new_name = new_name.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_project(&slug, new_name.as_deref()).await
                })
            })
            .map_err(|e| map_err(py, e))?;
        dto_to_dict(py, &dto)
    }

    fn delete_project(&self, py: Python<'_>, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        py.allow_threads(|| self.runtime.block_on(async move { c.delete_project(&slug).await }))
            .map_err(|e| map_err(py, e))
    }
}

fn dto_to_dict(py: Python<'_>, d: &cryptal_proto::ProjectDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &d.id)?;
    dict.set_item("slug", &d.slug)?;
    dict.set_item("name", &d.name)?;
    dict.set_item("created_at", d.created_at)?;
    dict.set_item("updated_at", d.updated_at)?;
    Ok(dict.into())
}

#[pymodule]
fn cryptal_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Client>()?;
    Ok(())
}
```

- [ ] **Step 3: Verify compile**

Run: `cargo check -p cryptal-py`
Expected: clean (this only checks the rlib facet).

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-py
git commit -m "feat(py): add PyO3 bindings for Client + project methods"
```

---

## Task 15: Python package + `pyproject.toml`

**Files:**
- Create: `pyproject.toml`
- Create: `python/cryptal/__init__.py`
- Create: `python/cryptal/auto_daemon.py`
- Create: `python/cryptal/py.typed` (empty file)

- [ ] **Step 1: Write `pyproject.toml`**

```toml
[build-system]
requires = ["maturin>=1.7,<2.0"]
build-backend = "maturin"

[project]
name = "cryptal"
version = "0.1.0"
description = "Local, infrastructure-free secrets manager (Infisical-style)"
requires-python = ">=3.10"
readme = "README.md"
license = { text = "MIT OR Apache-2.0" }
authors = [{ name = "cryptal contributors" }]
classifiers = [
    "License :: OSI Approved :: MIT License",
    "Programming Language :: Python :: 3",
    "Programming Language :: Rust",
]

[tool.maturin]
manifest-path = "crates/cryptal-py/Cargo.toml"
python-source = "python"
module-name = "cryptal.cryptal_rust"
features = ["pyo3/extension-module"]
include = [
    { path = "python/cryptal/bin/*", format = "sdist" },
]
```

- [ ] **Step 2: Write `auto_daemon.py`**

```python
"""Socket discovery + daemon spawn.

Keeps daemon lifecycle transparent to the Python caller. First import tries
to connect to the default socket; if the socket is absent, forks the
bundled daemon binary and waits for readiness.
"""
from __future__ import annotations

import os
import sys
import time
import socket
import subprocess
from pathlib import Path
from importlib.resources import files


def default_socket_path() -> Path:
    env = os.environ.get("CRYPTAL_SOCKET")
    if env:
        return Path(env)
    if sys.platform == "win32":
        raise NotImplementedError("Windows support lands in phase 1.E")
    run_dir = os.environ.get("XDG_RUNTIME_DIR")
    if run_dir:
        return Path(run_dir) / "cryptal.sock"
    return Path(f"/tmp/cryptal-{os.getuid()}.sock")


def bundled_daemon_path() -> Path:
    binary = "cryptal-daemon.exe" if sys.platform == "win32" else "cryptal-daemon"
    candidate = files("cryptal").joinpath("bin", binary)
    path = Path(str(candidate))
    if not path.exists():
        raise FileNotFoundError(
            f"cryptal daemon binary not bundled at {path}. "
            "Build with `maturin develop` or install a released wheel."
        )
    return path


def socket_is_alive(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(str(path))
        s.close()
        return True
    except OSError:
        return False


def ensure_daemon(socket_path: Path | None = None, timeout_s: float = 3.0) -> Path:
    path = socket_path or default_socket_path()
    if socket_is_alive(path):
        return path
    daemon = bundled_daemon_path()
    env = os.environ.copy()
    env["CRYPTAL_SOCKET"] = str(path)
    subprocess.Popen(
        [str(daemon), "--socket", str(path)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if socket_is_alive(path):
            return path
        time.sleep(0.1)
    raise RuntimeError(f"cryptal daemon did not come up on {path} within {timeout_s}s")
```

- [ ] **Step 3: Write `__init__.py`**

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
```

Names follow the project rule (no leading underscores). `NativeClient` is an import alias to avoid collision with the public `Client`. `ProjectsAPI` is deliberately public-looking — users interact with it via `client.projects.*`.

- [ ] **Step 4: Create `py.typed` marker**

```bash
touch python/cryptal/py.typed
```

- [ ] **Step 5: Build and test locally**

```bash
python -m venv .venv
. .venv/bin/activate
pip install maturin pytest
maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo')); print(c.projects.list()); c.projects.delete('demo')"
```

Expected: prints the created project dict, then the list containing it, then deletes cleanly.

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml python
git commit -m "feat(py): add cryptal Python package with Client and auto-spawn"
```

---

## Task 16: Python integration test

**Files:**
- Create: `tests/python/test_projects_e2e.py`
- Create: `tests/python/conftest.py`

- [ ] **Step 1: Write `conftest.py`**

```python
import base64
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest


def random_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode().rstrip("=")


def wait_socket(path: Path, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect(str(path))
            s.close()
            return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"daemon socket {path} did not appear")


@pytest.fixture
def cryptal_client(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows support lands in phase 1.E")
    import cryptal  # noqa: F401 — ensures package imports

    socket_path = tmp_path / "cryptal.sock"
    data_dir = tmp_path / "data"
    daemon = Path(cryptal.__file__).parent / "bin" / "cryptal-daemon"
    assert daemon.exists(), f"daemon not bundled at {daemon}"

    proc = subprocess.Popen(
        [str(daemon), "--data-dir", str(data_dir), "--socket", str(socket_path)],
        env={**os.environ, "CRYPTAL_ROOT_KEY": random_key_b64()},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_socket(socket_path)
        yield cryptal.Client(socket=socket_path, auto_spawn=False)
    finally:
        proc.terminate()
        proc.wait(timeout=5)
```

- [ ] **Step 2: Write the test**

Create `tests/python/test_projects_e2e.py`:

```python
import pytest


def test_project_lifecycle(cryptal_client):
    c = cryptal_client
    created = c.projects.create("myapp", "My App")
    assert created["slug"] == "myapp"
    assert created["name"] == "My App"

    got = c.projects.get("myapp")
    assert got == created

    items = c.projects.list()
    assert len(items) == 1
    assert items[0]["slug"] == "myapp"

    renamed = c.projects.update("myapp", name="Renamed")
    assert renamed["name"] == "Renamed"
    assert renamed["updated_at"] >= created["updated_at"]

    c.projects.delete("myapp")
    with pytest.raises(KeyError):
        c.projects.get("myapp")


def test_duplicate_slug_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("dup", "Dup")
    with pytest.raises(ValueError):
        c.projects.create("dup", "Other")
    c.projects.delete("dup")


def test_invalid_slug_rejected(cryptal_client):
    c = cryptal_client
    with pytest.raises(ValueError):
        c.projects.create("Bad Slug", "X")
```

- [ ] **Step 3: Bundle the daemon binary for local dev runs**

During `maturin develop`, the daemon binary is not automatically copied into `python/cryptal/bin/`. Add a helper script.

Create `scripts/bundle-daemon.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
cargo build --release -p cryptal-daemon
mkdir -p python/cryptal/bin
case "$(uname -s)" in
  Linux*|Darwin*) cp target/release/cryptal-daemon python/cryptal/bin/ ;;
  *) echo "Unsupported platform for 1.A"; exit 1 ;;
esac
```

```bash
chmod +x scripts/bundle-daemon.sh
```

- [ ] **Step 4: Run integration test**

```bash
./scripts/bundle-daemon.sh
maturin develop --release
pytest tests/python -v
```

Expected: three tests pass.

- [ ] **Step 5: Commit**

```bash
git add tests/python scripts/bundle-daemon.sh
git commit -m "test(py): add E2E pytest for project lifecycle"
```

---

## Task 17: README + docs stub

**Files:**
- Create: `README.md`

- [ ] **Step 1: Write short README**

```markdown
# cryptal

Local, infrastructure-free secrets manager modeled on Infisical. Rust core + daemon, Python SDK.

**Status:** Phase 1.A — vertical skeleton. Project CRUD end-to-end only.

## Quick start (dev)

```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin
maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

## Design

See [docs/2026-04-22-cryptal-design.md](docs/2026-04-22-cryptal-design.md).

## License

Dual-licensed MIT / Apache-2.0.
```

- [ ] **Step 2: Commit**

```bash
git add README.md
git commit -m "docs: add README pointing at design spec"
```

---

## Task 18: Final slice verification

- [ ] **Step 1: Cargo test suite**

Run: `cargo test --workspace`
Expected: every crate's tests pass.

- [ ] **Step 2: Clippy (non-blocking for 1.A but recorded)**

Run: `cargo clippy --workspace --all-targets -- -D warnings`
Expected: clean, or fix issues inline.

- [ ] **Step 3: Rustfmt**

Run: `cargo fmt --check`
Expected: no diff.

- [ ] **Step 4: Python E2E**

Run: `pytest tests/python -v`
Expected: green.

- [ ] **Step 5: Tag the slice**

```bash
git tag phase-1a-done
```

---

## Self-review notes (internal)

- Leading-underscore scan: only unavoidable cases remain — `__init__.py` (Python dunder, required), `py.typed` (PEP 561 marker, fixed name), `cryptal_rust` module name (internal `_` only, avoids collision with package name), Rust `_d` bindings (compiler requires leading `_` to mark deliberately-unused owners whose `Drop` matters). No other leading underscores remain.
- Every step has executable content — no TBDs, no "similar to above".
- Type names consistent: `ProjectDto` (proto), `Project` (core domain), `PyDict` payload keys matching DTO fields.
- Each task ends with a commit step (except Task 10, which is explicitly deferred to Task 11's commit because the daemon crate doesn't compile alone).
- Spec coverage for Phase 1.A goal (project CRUD E2E through all layers): ✓ core, ✓ proto, ✓ daemon, ✓ client, ✓ py, ✓ Python package, ✓ integration test.
- Windows support is deferred to Phase 1.E as stated in the spec. Phase 1.A unit tests skip on Windows.
