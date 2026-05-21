# Cryptal Phase 1.D Implementation Plan — Identity + Access Tokens

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land identity + access-token foundation for cryptal (issue #6) — CRUD on identity kinds + identities, mintable Argon2id-hashed tokens with one-time plaintext, and a `verify_token` helper ready for the 1.D5 auth gate. No auth enforcement in this phase.

**Architecture:** New V004 migration adds an extensible `identity_kind` lookup table and rebuilds `identity` with an FK. Storage gets three new modules (`identity_kinds.rs`, `identities.rs`, `tokens.rs`). Daemon adds three routers under the existing axum/UDS stack. Client + PyO3 mirror the HTTP surface, with manual `Debug`/`__repr__` redaction on the only-shown-once token plaintext.

**Tech Stack:** Rust 1.85, rusqlite 0.32, refinery 0.8, axum 0.8, argon2 0.5 (already vendored in cryptal-core), PyO3 0.23 with abi3-py310, pytest E2E.

**Spec:** `docs/2026-05-22-cryptal-phase-1d-design.md`

**Conventions (read this once before starting):**

- Cargo is at `~/.cargo/bin/cargo` and is NOT on `$PATH` for sandboxes. Use the absolute path.
- DO NOT run `cargo update` without `--precise`. Lockfile pins (`time=0.3.36`, `url=2.4.1`) are needed for Rust 1.85.
- Error shape on the wire is RFC 7807 `ProblemDetails` (`type`/`title`/`status`/`detail`/`instance`), NOT `{error, code}`. The spec doc is correct in the storage layer; only the wire error wording differs.
- Python SDK exposes resources as **namespaced API objects** attached to `Client` (e.g. `c.projects.create(...)`). New code MUST follow that pattern, not flat methods.
- No leading underscores on file/module/function names unless strictly required (e.g. Rust `_` discards, Python dunders).
- `cryptal-daemon` does NOT enforce token auth in this phase. UDS continues to trust filesystem perms. 1.D5 wires actual auth middleware.

---

## File Structure

### Created

- `crates/cryptal-core/migrations/V004__identity_kind.sql`
- `crates/cryptal-core/src/storage/identity_kinds.rs` — kind CRUD
- `crates/cryptal-core/src/storage/identities.rs` — identity CRUD
- `crates/cryptal-core/src/storage/tokens.rs` — token mint/list/revoke/verify
- `crates/cryptal-core/tests/migrations_v004.rs`
- `crates/cryptal-core/tests/identity_kinds.rs`
- `crates/cryptal-core/tests/identities.rs`
- `crates/cryptal-core/tests/tokens.rs`
- `crates/cryptal-daemon/src/identity_kinds.rs` — 3 routes
- `crates/cryptal-daemon/src/identities.rs` — 5 routes
- `crates/cryptal-daemon/src/tokens.rs` — 3 routes
- `crates/cryptal-client/tests/e2e_identities.rs` (covers kinds, identities, tokens together)
- `tests/python/test_identities_e2e.py` (covers kinds, identities, tokens together)

### Modified

- `crates/cryptal-core/Cargo.toml` — no change expected (`argon2 0.5` already present)
- `crates/cryptal-core/src/crypto.rs` — add `random_token`, `hash_token`, `verify_token_hash`
- `crates/cryptal-core/src/domain.rs` — add `Identity`, `IdentityKind`, `AccessTokenMeta`, `AccessTokenMint`, `Capability`
- `crates/cryptal-core/src/storage/mod.rs` — declare new modules
- `crates/cryptal-core/src/lib.rs` — re-exports
- `crates/cryptal-proto/src/lib.rs` — DTOs + `Capability::parse` + redacted `Debug` impl
- `crates/cryptal-daemon/src/main.rs` — merge 3 new routers
- `crates/cryptal-client/src/lib.rs` — 11 new client methods
- `crates/cryptal-py/src/lib.rs` — PyO3 methods + dict converters + redacted mint dict shape
- `python/cryptal/__init__.py` — `IdentityKindsAPI`, `IdentitiesAPI`, `TokensAPI`, plus `AccessTokenMint` wrapper class with redacting `__repr__`

---

## Task 1: V004 migration — `identity_kind` lookup + FK on `identity.kind`

**Files:**
- Create: `crates/cryptal-core/migrations/V004__identity_kind.sql`
- Create: `crates/cryptal-core/tests/migrations_v004.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/migrations_v004.rs`:

```rust
use rusqlite::Connection;

#[test]
fn v004_creates_identity_kind_table_and_seeds() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();

    let cols: Vec<String> = conn
        .prepare("PRAGMA table_info(identity_kind)")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(1))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(cols.contains(&"slug".to_string()), "cols: {cols:?}");
    assert!(cols.contains(&"description".to_string()), "cols: {cols:?}");
    assert!(cols.contains(&"created_at".to_string()), "cols: {cols:?}");

    let kinds: Vec<String> = conn
        .prepare("SELECT slug FROM identity_kind ORDER BY slug")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(kinds, vec!["service-account".to_string(), "user".to_string()]);
}

#[test]
fn v004_identity_table_has_fk_to_identity_kind() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    conn.execute("PRAGMA foreign_keys = ON", []).unwrap();

    // FK should reject unknown kind.
    let err = conn.execute(
        "INSERT INTO identity (id, name, kind, created_at)
         VALUES ('01H0', 'x', 'nonexistent-kind', 0)",
        [],
    );
    assert!(err.is_err(), "expected FK rejection, got: {err:?}");

    // FK should accept seeded kind.
    conn.execute(
        "INSERT INTO identity (id, name, kind, created_at)
         VALUES ('01H1', 'x', 'user', 0)",
        [],
    )
    .unwrap();
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v004
```

Expected: FAIL — migration V004 does not exist yet.

- [ ] **Step 3: Write the migration**

Create `crates/cryptal-core/migrations/V004__identity_kind.sql`:

```sql
-- 1. Lookup table for identity kinds (extensible without code changes).
CREATE TABLE identity_kind (
  slug        TEXT PRIMARY KEY,
  description TEXT,
  created_at  INTEGER NOT NULL
);

-- 2. Seed defaults.
INSERT INTO identity_kind (slug, description, created_at) VALUES
  ('user',            'Human user',                (CAST(strftime('%s','now') AS INTEGER) * 1000)),
  ('service-account', 'Machine / CI / automation', (CAST(strftime('%s','now') AS INTEGER) * 1000));

-- 3. Rebuild identity with FK to identity_kind(slug). V001's identity table
--    is empty in practice (never written), so the data copy is a no-op.
CREATE TABLE identity_new (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  kind        TEXT NOT NULL REFERENCES identity_kind(slug),
  created_at  INTEGER NOT NULL
);
INSERT INTO identity_new (id, name, kind, created_at)
  SELECT id, name, kind, created_at FROM identity;
DROP TABLE identity;
ALTER TABLE identity_new RENAME TO identity;
```

- [ ] **Step 4: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v004
```

Expected: PASS (both tests).

Also run all migration tests to make sure nothing else regressed:

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations --test migrations_v002 --test migrations_v003 --test migrations_v004
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/migrations/V004__identity_kind.sql \
        crates/cryptal-core/tests/migrations_v004.rs
git commit -m "feat(core): V004 migration adds identity_kind lookup + FK on identity.kind"
```

---

## Task 2: Crypto helpers — `random_token`, `hash_token`, `verify_token_hash`

**Files:**
- Modify: `crates/cryptal-core/src/crypto.rs`

Argon2 0.5 is already in `[dependencies]`. No `Cargo.toml` change.

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/src/crypto.rs` (inside the existing `#[cfg(test)] mod tests`, or add a new test module — pick a name that doesn't collide; use `mod token_tests`):

```rust
#[cfg(test)]
mod token_tests {
    use super::*;

    #[test]
    fn random_token_starts_with_prefix_and_has_correct_length() {
        let t = random_token();
        assert!(t.starts_with("cryp_"), "token: {t}");
        // "cryp_" (5) + base64url-no-pad of 32 bytes (43) = 48 chars.
        assert_eq!(t.len(), 48, "token: {t}");
    }

    #[test]
    fn random_token_is_unique() {
        let a = random_token();
        let b = random_token();
        assert_ne!(a, b);
    }

    #[test]
    fn hash_token_produces_argon2id_phc() {
        let h = hash_token("cryp_test").unwrap();
        assert!(h.starts_with("$argon2id$"), "hash: {h}");
    }

    #[test]
    fn verify_token_hash_round_trip() {
        let plaintext = random_token();
        let h = hash_token(&plaintext).unwrap();
        assert!(verify_token_hash(&plaintext, &h));
        assert!(!verify_token_hash("cryp_wrong", &h));
    }

    #[test]
    fn verify_token_hash_rejects_malformed_phc() {
        assert!(!verify_token_hash("cryp_x", "not-a-phc-string"));
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

```bash
~/.cargo/bin/cargo test -p cryptal-core --lib token_tests
```

Expected: FAIL — `random_token`, `hash_token`, `verify_token_hash` not defined.

- [ ] **Step 3: Add implementations**

Append to `crates/cryptal-core/src/crypto.rs` (after the `aad_secret_value` helper, before the `hierarchy_tests` module):

```rust
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const TOKEN_PREFIX: &str = "cryp_";
const TOKEN_BYTES: usize = 32;

/// Generate plaintext token: `cryp_` + base64url-no-pad(32 random bytes).
/// Total length is 48 chars; entropy is 256 bits.
pub fn random_token() -> String {
    let mut buf = [0u8; TOKEN_BYTES];
    getrandom::getrandom(&mut buf).expect("getrandom failed");
    format!("{}{}", TOKEN_PREFIX, URL_SAFE_NO_PAD.encode(buf))
}

/// Argon2id hash of plaintext token. Returns PHC string (e.g. `$argon2id$...`).
/// The PHC string self-describes algorithm + params + salt, so future param
/// changes won't require a schema migration.
pub fn hash_token(plaintext: &str) -> crate::Result<String> {
    use argon2::password_hash::{PasswordHasher, SaltString, rand_core::OsRng};
    use argon2::Argon2;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| crate::CoreError::Crypto(format!("argon2 hash: {e}")))
}

/// Verify a plaintext token against its stored PHC hash.
/// Returns false on any error (malformed PHC, mismatch, etc.) — never panics.
pub fn verify_token_hash(plaintext: &str, phc_hash: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;
    let Ok(parsed) = PasswordHash::new(phc_hash) else { return false; };
    Argon2::default()
        .verify_password(plaintext.as_bytes(), &parsed)
        .is_ok()
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --lib token_tests
```

Expected: PASS (5/5).

Also run the full crypto module tests to make sure nothing else regressed:

```bash
~/.cargo/bin/cargo test -p cryptal-core --lib crypto
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/crypto.rs
git commit -m "feat(core): add random_token + Argon2id hash_token / verify_token_hash"
```

---

## Task 3: Domain types — `Identity`, `IdentityKind`, `AccessTokenMeta`, `AccessTokenMint`, `Capability`

**Files:**
- Modify: `crates/cryptal-core/src/domain.rs`
- Modify: `crates/cryptal-core/src/lib.rs`

- [ ] **Step 1: Write the failing test**

Add a test module at the bottom of `crates/cryptal-core/src/domain.rs`:

```rust
#[cfg(test)]
mod identity_types_tests {
    use super::*;

    #[test]
    fn access_token_mint_debug_redacts_plaintext() {
        let mint = AccessTokenMint {
            token: "cryp_super_secret_plaintext".into(),
            meta: AccessTokenMeta {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: None,
                created_at: 0,
                last_used_at: None,
            },
        };
        let dbg = format!("{mint:?}");
        assert!(!dbg.contains("cryp_super_secret_plaintext"), "Debug leaked: {dbg}");
        assert!(dbg.contains("redacted"), "Debug missing marker: {dbg}");
    }

    #[test]
    fn capability_parses_three_segments() {
        let c = Capability::parse("project:myapp:read").unwrap();
        assert_eq!(c.domain, "project");
        assert_eq!(c.resource, "myapp");
        assert_eq!(c.action, "read");
    }

    #[test]
    fn capability_allows_wildcards() {
        let c = Capability::parse("project:*:read").unwrap();
        assert_eq!(c.resource, "*");
    }

    #[test]
    fn capability_rejects_bad_shape() {
        assert!(Capability::parse("nope").is_err());
        assert!(Capability::parse("a:b:c:d").is_err());
        assert!(Capability::parse("PROJECT:x:read").is_err());
        assert!(Capability::parse(":x:read").is_err());
        assert!(Capability::parse("project::read").is_err());
        assert!(Capability::parse("project:x:").is_err());
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --lib identity_types_tests
```

Expected: FAIL — types not defined.

- [ ] **Step 3: Add types**

Append to `crates/cryptal-core/src/domain.rs`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityKind {
    pub slug: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenMeta {
    pub id: String,
    pub identity_id: String,
    pub scope: Vec<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// `AccessTokenMint` carries the only-shown-once plaintext alongside the
/// stored meta. Manual `Debug` impl redacts the plaintext so it cannot
/// accidentally land in tracing or panic output.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenMint {
    pub token: String,
    pub meta: AccessTokenMeta,
}

impl fmt::Debug for AccessTokenMint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenMint")
            .field("token", &"<redacted>")
            .field("meta", &self.meta)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capability {
    pub domain: String,
    pub resource: String,
    pub action: String,
}

impl Capability {
    /// Parse `<domain>:<resource>:<action>`. Each segment is `[a-z0-9_*-]+`,
    /// length 1..=64. Wildcards (`*`) are allowed in any segment.
    pub fn parse(s: &str) -> crate::Result<Self> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 3 {
            return Err(crate::CoreError::Invalid(format!(
                "capability must have 3 segments separated by ':': {s}"
            )));
        }
        for seg in &parts {
            if seg.is_empty() || seg.len() > 64 {
                return Err(crate::CoreError::Invalid(format!(
                    "capability segment must be 1..=64 chars: {s}"
                )));
            }
            if !seg
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '*')
            {
                return Err(crate::CoreError::Invalid(format!(
                    "capability segment must match [a-z0-9_*-]: {s}"
                )));
            }
        }
        Ok(Self {
            domain: parts[0].into(),
            resource: parts[1].into(),
            action: parts[2].into(),
        })
    }

    pub fn as_string(&self) -> String {
        format!("{}:{}:{}", self.domain, self.resource, self.action)
    }
}
```

Then update `crates/cryptal-core/src/lib.rs` to re-export these:

```rust
pub use domain::{
    AccessTokenMeta, AccessTokenMint, Capability, Environment, Folder, FolderImport, Identity,
    IdentityKind, ImportSource, Project, Secret, SecretVersionMeta, SecretVersionWithValue,
    SecretWithValue, Tag,
};
```

- [ ] **Step 4: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --lib identity_types_tests
```

Expected: PASS (4/4).

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/domain.rs crates/cryptal-core/src/lib.rs
git commit -m "feat(core): add Identity / IdentityKind / AccessToken* / Capability domain types"
```

---

## Task 4: Storage — `identity_kinds` CRUD

**Files:**
- Create: `crates/cryptal-core/src/storage/identity_kinds.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/tests/identity_kinds.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/identity_kinds.rs`:

```rust
use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn list_returns_seeded_kinds() {
    let (_d, s) = new_store();
    let kinds = s.list_identity_kinds().unwrap();
    let slugs: Vec<&str> = kinds.iter().map(|k| k.slug.as_str()).collect();
    assert!(slugs.contains(&"user"), "got: {slugs:?}");
    assert!(slugs.contains(&"service-account"), "got: {slugs:?}");
}

#[test]
fn create_and_delete_kind() {
    let (_d, s) = new_store();
    let k = s.create_identity_kind("bot", Some("CI bot")).unwrap();
    assert_eq!(k.slug, "bot");
    assert_eq!(k.description.as_deref(), Some("CI bot"));
    s.delete_identity_kind("bot").unwrap();
    assert!(
        !s.list_identity_kinds()
            .unwrap()
            .iter()
            .any(|k| k.slug == "bot")
    );
}

#[test]
fn create_kind_with_bad_slug_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity_kind("", None),
        Err(CoreError::Invalid(_))
    ));
    assert!(matches!(
        s.create_identity_kind("Bad Slug", None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn create_duplicate_kind_rejected() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity_kind("user", None),
        Err(CoreError::AlreadyExists(_))
    ));
}

#[test]
fn delete_unknown_kind_returns_not_found() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.delete_identity_kind("nonexistent"),
        Err(CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test identity_kinds
```

Expected: FAIL — module not defined.

- [ ] **Step 3: Add module declaration**

Edit `crates/cryptal-core/src/storage/mod.rs` — add `mod identity_kinds;` to the module list (keep alphabetical: between `folders` and `imports`, or wherever the existing module list goes; new modules `identities` and `tokens` will be added in later tasks):

```rust
mod environments;
mod folders;
mod identity_kinds;
mod imports;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
```

- [ ] **Step 4: Implement storage**

Create `crates/cryptal-core/src/storage/identity_kinds.rs`:

```rust
use super::{Storage, now_ms};
use crate::Result;
use crate::domain::IdentityKind;
use crate::error::CoreError;
use rusqlite::params;

impl Storage {
    pub fn create_identity_kind(
        &self,
        slug: &str,
        description: Option<&str>,
    ) -> Result<IdentityKind> {
        validate_kind_slug(slug)?;
        let now = now_ms();
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO identity_kind (slug, description, created_at)
                 VALUES (?1, ?2, ?3)",
                params![slug, description, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::AlreadyExists(format!("identity_kind:{slug}"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(IdentityKind {
            slug: slug.into(),
            description: description.map(|s| s.to_string()),
            created_at: now,
        })
    }

    pub fn list_identity_kinds(&self) -> Result<Vec<IdentityKind>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT slug, description, created_at FROM identity_kind ORDER BY slug",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(IdentityKind {
                        slug: r.get(0)?,
                        description: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn delete_identity_kind(&self, slug: &str) -> Result<()> {
        self.with_conn(|c| {
            let changed = c
                .execute(
                    "DELETE FROM identity_kind WHERE slug = ?1",
                    params![slug],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::Invalid(format!("identity_kind:{slug} is in use"))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity_kind:{slug}")));
            }
            Ok(())
        })
    }
}

fn validate_kind_slug(slug: &str) -> Result<()> {
    if slug.is_empty() || slug.len() > 64 {
        return Err(CoreError::Invalid(
            "identity_kind slug must be 1..=64 chars".into(),
        ));
    }
    if !slug
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(CoreError::Invalid(
            "identity_kind slug must be lowercase [a-z0-9_-]".into(),
        ));
    }
    Ok(())
}
```

- [ ] **Step 5: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test identity_kinds
```

Expected: PASS (5/5).

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/identity_kinds.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/identity_kinds.rs
git commit -m "feat(core): storage CRUD for identity_kind"
```

---

## Task 5: Storage — `identities` CRUD

**Files:**
- Create: `crates/cryptal-core/src/storage/identities.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/tests/identities.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/identities.rs`:

```rust
use cryptal_core::{CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

#[test]
fn create_get_list_update_delete() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci-prod", "service-account").unwrap();
    assert_eq!(i.name, "ci-prod");
    assert_eq!(i.kind, "service-account");

    let g = s.get_identity(&i.id).unwrap();
    assert_eq!(g, i);

    assert_eq!(s.list_identities().unwrap().len(), 1);

    let updated = s
        .update_identity(&i.id, Some("ci-prod-v2"), None)
        .unwrap();
    assert_eq!(updated.name, "ci-prod-v2");

    let rekinded = s.update_identity(&i.id, None, Some("user")).unwrap();
    assert_eq!(rekinded.kind, "user");

    s.delete_identity(&i.id).unwrap();
    assert!(matches!(s.get_identity(&i.id), Err(CoreError::NotFound(_))));
}

#[test]
fn create_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let err = s.create_identity("x", "nonexistent-kind").unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn update_with_unknown_kind_rejected() {
    let (_d, s) = new_store();
    let i = s.create_identity("x", "user").unwrap();
    assert!(matches!(
        s.update_identity(&i.id, None, Some("nope")),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn delete_kind_in_use_rejected() {
    let (_d, s) = new_store();
    s.create_identity_kind("bot", None).unwrap();
    s.create_identity("the-bot", "bot").unwrap();
    let err = s.delete_identity_kind("bot").unwrap_err();
    assert!(matches!(err, CoreError::Invalid(_)), "got: {err:?}");
}

#[test]
fn name_validation() {
    let (_d, s) = new_store();
    assert!(matches!(
        s.create_identity("", "user"),
        Err(CoreError::Invalid(_))
    ));
    let too_long = "x".repeat(129);
    assert!(matches!(
        s.create_identity(&too_long, "user"),
        Err(CoreError::Invalid(_))
    ));
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test identities
```

Expected: FAIL — module not defined.

- [ ] **Step 3: Add module declaration**

Edit `crates/cryptal-core/src/storage/mod.rs`:

```rust
mod environments;
mod folders;
mod identities;
mod identity_kinds;
mod imports;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
```

- [ ] **Step 4: Implement storage**

Create `crates/cryptal-core/src/storage/identities.rs`:

```rust
use super::{Storage, now_ms};
use crate::Result;
use crate::domain::Identity;
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn create_identity(&self, name: &str, kind: &str) -> Result<Identity> {
        validate_identity_name(name)?;
        let id = Ulid::new().to_string();
        let now = now_ms();
        self.with_conn(|c| {
            c.execute(
                "INSERT INTO identity (id, name, kind, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![id, name, kind, now],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    CoreError::Invalid(format!("identity kind '{kind}' not found"))
                }
                other => CoreError::Storage(other),
            })?;
            Ok(())
        })?;
        Ok(Identity {
            id,
            name: name.into(),
            kind: kind.into(),
            created_at: now,
        })
    }

    pub fn get_identity(&self, id: &str) -> Result<Identity> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, name, kind, created_at FROM identity WHERE id = ?1",
                params![id],
                |r| {
                    Ok(Identity {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        kind: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("identity:{id}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }

    pub fn list_identities(&self) -> Result<Vec<Identity>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, name, kind, created_at FROM identity ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Identity {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        kind: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_identity(
        &self,
        id: &str,
        new_name: Option<&str>,
        new_kind: Option<&str>,
    ) -> Result<Identity> {
        if let Some(name) = new_name {
            validate_identity_name(name)?;
        }
        self.with_conn(|c| {
            let changed = c
                .execute(
                    "UPDATE identity
                        SET name = COALESCE(?1, name),
                            kind = COALESCE(?2, kind)
                      WHERE id = ?3",
                    params![new_name, new_kind, id],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        CoreError::Invalid(format!(
                            "identity kind '{}' not found",
                            new_kind.unwrap_or("?")
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity:{id}")));
            }
            Ok(())
        })?;
        self.get_identity(id)
    }

    pub fn delete_identity(&self, id: &str) -> Result<()> {
        self.with_conn(|c| {
            let changed = c.execute("DELETE FROM identity WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("identity:{id}")));
            }
            Ok(())
        })
    }
}

fn validate_identity_name(name: &str) -> Result<()> {
    if name.is_empty() || name.chars().count() > 128 {
        return Err(CoreError::Invalid(
            "identity name must be 1..=128 chars".into(),
        ));
    }
    Ok(())
}
```

- [ ] **Step 5: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test identities --test identity_kinds
```

Expected: PASS (10/10 combined).

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/identities.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/identities.rs
git commit -m "feat(core): storage CRUD for identity"
```

---

## Task 6: Storage — tokens (`mint`, `list`, `revoke`, `verify_token`)

**Files:**
- Create: `crates/cryptal-core/src/storage/tokens.rs`
- Modify: `crates/cryptal-core/src/storage/mod.rs`
- Create: `crates/cryptal-core/tests/tokens.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/tokens.rs`:

```rust
use cryptal_core::{Capability, CoreError, Storage, crypto::Key32};
use tempfile::tempdir;

fn new_store() -> (tempfile::TempDir, Storage) {
    let dir = tempdir().unwrap();
    let s = Storage::open(dir.path().join("cryptal.db"), Key32::random()).unwrap();
    (dir, s)
}

fn caps(strs: &[&str]) -> Vec<Capability> {
    strs.iter().map(|s| Capability::parse(s).unwrap()).collect()
}

#[test]
fn mint_returns_plaintext_with_expected_shape() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    assert!(mint.token.starts_with("cryp_"), "{}", mint.token);
    assert_eq!(mint.token.len(), 48);
    assert_eq!(mint.meta.identity_id, i.id);
    assert_eq!(mint.meta.scope, vec!["project:*:read".to_string()]);
    assert!(mint.meta.expires_at.is_none());
    assert!(mint.meta.last_used_at.is_none());
}

#[test]
fn verify_token_finds_owner_and_updates_last_used_at() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();

    let owner = s.verify_token(&mint.token).unwrap();
    assert_eq!(owner.id, i.id);

    // last_used_at must be set after verify.
    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert_eq!(tokens.len(), 1);
    assert!(tokens[0].last_used_at.is_some());
}

#[test]
fn verify_unknown_token_returns_not_found() {
    let (_d, s) = new_store();
    let err = s.verify_token("cryp_unknown").unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_malformed_token_returns_not_found() {
    let (_d, s) = new_store();
    let err = s.verify_token("not-a-token").unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn verify_expired_token_returns_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), Some(0))
        .unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_then_verify_returns_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.revoke_token(&mint.meta.id).unwrap();
    let err = s.verify_token(&mint.token).unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}

#[test]
fn revoke_twice_second_is_not_found() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    let mint = s
        .mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.revoke_token(&mint.meta.id).unwrap();
    assert!(matches!(
        s.revoke_token(&mint.meta.id),
        Err(CoreError::NotFound(_))
    ));
}

#[test]
fn list_tokens_returns_meta_only() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    s.mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.mint_token(&i.id, &caps(&["project:*:write"]), None)
        .unwrap();
    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert_eq!(tokens.len(), 2);
    // AccessTokenMeta has no "token" / plaintext field by type.
    let _: &str = tokens[0].id.as_str();
    let _: &Vec<String> = &tokens[0].scope;
}

#[test]
fn delete_identity_cascades_tokens() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    s.mint_token(&i.id, &caps(&["project:*:read"]), None)
        .unwrap();
    s.delete_identity(&i.id).unwrap();
    // No identity → list-for-identity returns empty (not an error here,
    // because the row went away with the FK cascade).
    let tokens = s.list_tokens_for_identity(&i.id).unwrap();
    assert!(tokens.is_empty());
}

#[test]
fn mint_with_empty_scope_rejected() {
    let (_d, s) = new_store();
    let i = s.create_identity("ci", "service-account").unwrap();
    assert!(matches!(
        s.mint_token(&i.id, &[], None),
        Err(CoreError::Invalid(_))
    ));
}

#[test]
fn mint_for_unknown_identity_returns_not_found() {
    let (_d, s) = new_store();
    let err = s
        .mint_token("01HNOPE", &caps(&["project:*:read"]), None)
        .unwrap_err();
    assert!(matches!(err, CoreError::NotFound(_)), "got: {err:?}");
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tokens
```

Expected: FAIL — module not defined.

- [ ] **Step 3: Add module declaration**

Edit `crates/cryptal-core/src/storage/mod.rs`:

```rust
mod environments;
mod folders;
mod identities;
mod identity_kinds;
mod imports;
mod pdk_cache;
mod projects;
mod secrets;
mod tags;
mod tokens;
```

- [ ] **Step 4: Implement storage**

Create `crates/cryptal-core/src/storage/tokens.rs`:

```rust
use super::{Storage, now_ms};
use crate::Result;
use crate::crypto::{hash_token, random_token, verify_token_hash};
use crate::domain::{AccessTokenMeta, AccessTokenMint, Capability, Identity};
use crate::error::CoreError;
use rusqlite::params;
use ulid::Ulid;

impl Storage {
    pub fn mint_token(
        &self,
        identity_id: &str,
        scope: &[Capability],
        expires_at: Option<i64>,
    ) -> Result<AccessTokenMint> {
        if scope.is_empty() {
            return Err(CoreError::Invalid("token scope cannot be empty".into()));
        }
        // Verify identity exists up-front so we return NotFound rather than
        // surfacing a FK violation later.
        let _ = self.get_identity(identity_id)?;

        let id = Ulid::new().to_string();
        let plaintext = random_token();
        let phc = hash_token(&plaintext)?;
        let now = now_ms();
        let scope_strings: Vec<String> = scope.iter().map(|c| c.as_string()).collect();
        let scope_json = serde_json::to_string(&scope_strings)
            .map_err(|e| CoreError::Invalid(format!("scope serialize: {e}")))?;

        self.with_conn(|c| {
            c.execute(
                "INSERT INTO access_token
                   (id, identity_id, token_hash, scope, expires_at, created_at, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                params![id, identity_id, phc.as_bytes(), scope_json, expires_at, now],
            )?;
            Ok(())
        })?;

        Ok(AccessTokenMint {
            token: plaintext,
            meta: AccessTokenMeta {
                id,
                identity_id: identity_id.into(),
                scope: scope_strings,
                expires_at,
                created_at: now,
                last_used_at: None,
            },
        })
    }

    pub fn list_tokens_for_identity(&self, identity_id: &str) -> Result<Vec<AccessTokenMeta>> {
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, scope, expires_at, created_at, last_used_at
                   FROM access_token
                  WHERE identity_id = ?1
                  ORDER BY created_at ASC",
            )?;
            let rows = stmt
                .query_map(params![identity_id], |r| {
                    let scope_json: String = r.get(2)?;
                    let scope: Vec<String> = serde_json::from_str(&scope_json)
                        .unwrap_or_default();
                    Ok(AccessTokenMeta {
                        id: r.get(0)?,
                        identity_id: r.get(1)?,
                        scope,
                        expires_at: r.get(3)?,
                        created_at: r.get(4)?,
                        last_used_at: r.get(5)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn revoke_token(&self, token_id: &str) -> Result<()> {
        self.with_conn(|c| {
            let changed =
                c.execute("DELETE FROM access_token WHERE id = ?1", params![token_id])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("access_token:{token_id}")));
            }
            Ok(())
        })
    }

    /// Resolve a plaintext token to its owning Identity. Returns NotFound for
    /// any non-positive outcome (malformed prefix, hash miss, expired token,
    /// revoked / deleted row). Updates `last_used_at` on the matched row on
    /// success — best-effort, errors there are ignored. Not exposed via HTTP.
    pub fn verify_token(&self, plaintext: &str) -> Result<Identity> {
        if !plaintext.starts_with("cryp_") {
            return Err(CoreError::NotFound("access_token:malformed".into()));
        }
        let now = now_ms();
        let matched = self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT id, identity_id, token_hash, expires_at
                   FROM access_token
                  LIMIT 1000",
            )?;
            let rows: Vec<(String, String, Vec<u8>, Option<i64>)> = stmt
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;

        for (token_id, identity_id, phc_bytes, expires_at) in matched {
            let Ok(phc_str) = std::str::from_utf8(&phc_bytes) else {
                continue;
            };
            if !verify_token_hash(plaintext, phc_str) {
                continue;
            }
            if let Some(exp) = expires_at {
                if exp < now {
                    return Err(CoreError::NotFound("access_token:expired".into()));
                }
            }
            // Best-effort update of last_used_at; ignore failure.
            let _ = self.with_conn(|c| {
                c.execute(
                    "UPDATE access_token SET last_used_at = ?1 WHERE id = ?2",
                    params![now, token_id],
                )?;
                Ok(())
            });
            return self.get_identity(&identity_id);
        }
        Err(CoreError::NotFound("access_token:not_found".into()))
    }
}
```

- [ ] **Step 5: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test tokens
```

Expected: PASS (10/10).

Also run the whole cryptal-core test suite to make sure nothing else regressed:

```bash
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/tokens.rs \
        crates/cryptal-core/src/storage/mod.rs \
        crates/cryptal-core/tests/tokens.rs
git commit -m "feat(core): token mint/list/revoke/verify with Argon2id PHC storage"
```

---

## Task 7: Proto DTOs + requests + redacted Debug

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Write the failing test**

Append a test module to `crates/cryptal-proto/src/lib.rs`:

```rust
#[cfg(test)]
mod identity_dto_tests {
    use super::*;

    #[test]
    fn access_token_mint_response_debug_redacts_token() {
        let r = AccessTokenMintResponse {
            token: "cryp_super_secret_plaintext".into(),
            meta: AccessTokenMetaDto {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: None,
                created_at: 0,
                last_used_at: None,
            },
        };
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("cryp_super_secret_plaintext"), "leaked: {dbg}");
        assert!(dbg.contains("redacted"), "no marker: {dbg}");
    }

    #[test]
    fn dtos_round_trip_via_serde() {
        let r = AccessTokenMintResponse {
            token: "cryp_x".into(),
            meta: AccessTokenMetaDto {
                id: "01H".into(),
                identity_id: "01I".into(),
                scope: vec!["project:*:read".into()],
                expires_at: Some(1735689600000),
                created_at: 1716336000000,
                last_used_at: None,
            },
        };
        let json = serde_json::to_string(&r).unwrap();
        let parsed: AccessTokenMintResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.token, "cryp_x");
        assert_eq!(parsed.meta.scope, vec!["project:*:read"]);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-proto --lib identity_dto_tests
```

Expected: FAIL — DTOs not defined.

- [ ] **Step 3: Add DTOs**

Append to `crates/cryptal-proto/src/lib.rs`:

```rust
// ---- Identity kinds ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityKindDto {
    pub slug: String,
    pub description: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIdentityKindRequest {
    pub slug: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListIdentityKindsResponse {
    pub identity_kinds: Vec<IdentityKindDto>,
}

// ---- Identities ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityDto {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateIdentityRequest {
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateIdentityRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListIdentitiesResponse {
    pub identities: Vec<IdentityDto>,
}

// ---- Access tokens ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessTokenMetaDto {
    pub id: String,
    pub identity_id: String,
    pub scope: Vec<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintTokenRequest {
    pub scope: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
}

/// `token` is the plaintext, only ever returned at mint time. Manual `Debug`
/// impl redacts it so traceable code paths (tracing, panic messages, dbg!)
/// can't accidentally leak it.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccessTokenMintResponse {
    pub token: String,
    pub meta: AccessTokenMetaDto,
}

impl fmt::Debug for AccessTokenMintResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessTokenMintResponse")
            .field("token", &"<redacted>")
            .field("meta", &self.meta)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAccessTokensResponse {
    pub tokens: Vec<AccessTokenMetaDto>,
}
```

- [ ] **Step 4: Run test to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-proto --lib identity_dto_tests
```

Expected: PASS (2/2).

Also build the workspace to ensure no downstream compile breakage yet:

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-proto/src/lib.rs
git commit -m "feat(proto): identity / access-token DTOs with redacted mint Debug"
```

---

## Task 8: Daemon — `identity_kinds` routes

**Files:**
- Create: `crates/cryptal-daemon/src/identity_kinds.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

The daemon crate has no `[dev-dependencies]` and no tests directory; the existing pattern is HTTP-level e2e via real daemon spawn in `crates/cryptal-client/tests/`. We follow that pattern. Daemon-side HTTP coverage lands in Task 11's `e2e_identities.rs`.

- [ ] **Step 1: Build to confirm the daemon compiles before routes exist**

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: PASS (this is a sanity check; storage + proto already exist).

- [ ] **Step 2: Implement the daemon routes**

Create `crates/cryptal-daemon/src/identity_kinds.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_proto::{
    CreateIdentityKindRequest, IdentityKindDto, ListIdentityKindsResponse,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/identity-kinds", post(create).get(list))
        .route("/v1/identity-kinds/{slug}", axum::routing::delete(destroy))
}

fn to_dto(k: cryptal_core::IdentityKind) -> IdentityKindDto {
    IdentityKindDto {
        slug: k.slug,
        description: k.description,
        created_at: k.created_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Json(req): Json<CreateIdentityKindRequest>,
) -> Result<Json<IdentityKindDto>, ApiError> {
    Ok(Json(to_dto(
        s.storage
            .create_identity_kind(&req.slug, req.description.as_deref())?,
    )))
}

async fn list(
    State(s): State<AppState>,
) -> Result<Json<ListIdentityKindsResponse>, ApiError> {
    Ok(Json(ListIdentityKindsResponse {
        identity_kinds: s
            .storage
            .list_identity_kinds()?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn destroy(
    State(s): State<AppState>,
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_identity_kind(&slug)?;
    Ok(StatusCode::NO_CONTENT)
}
```

Then edit `crates/cryptal-daemon/src/main.rs`:

1. Add `mod identity_kinds;` near the top (keep alphabetical, after `health`).
2. Add `.merge(identity_kinds::router())` to the `Router::new()` chain inside `main()`.

- [ ] **Step 3: Build to verify the daemon still compiles**

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-daemon/src/identity_kinds.rs \
        crates/cryptal-daemon/src/main.rs
git commit -m "feat(daemon): /v1/identity-kinds routes"
```

---

## Task 9: Daemon — `identities` routes

**Files:**
- Create: `crates/cryptal-daemon/src/identities.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

Same convention as Task 8 — HTTP-level e2e is covered by `e2e_identities.rs` in Task 11.

- [ ] **Step 1: Implement the daemon routes**

Create `crates/cryptal-daemon/src/identities.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use cryptal_proto::{
    CreateIdentityRequest, IdentityDto, ListIdentitiesResponse, UpdateIdentityRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/identities", post(create).get(list))
        .route(
            "/v1/identities/{id}",
            get(get_one).patch(update).delete(destroy),
        )
}

fn to_dto(i: cryptal_core::Identity) -> IdentityDto {
    IdentityDto {
        id: i.id,
        name: i.name,
        kind: i.kind,
        created_at: i.created_at,
    }
}

async fn create(
    State(s): State<AppState>,
    Json(req): Json<CreateIdentityRequest>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(s.storage.create_identity(&req.name, &req.kind)?)))
}

async fn list(
    State(s): State<AppState>,
) -> Result<Json<ListIdentitiesResponse>, ApiError> {
    Ok(Json(ListIdentitiesResponse {
        identities: s
            .storage
            .list_identities()?
            .into_iter()
            .map(to_dto)
            .collect(),
    }))
}

async fn get_one(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(s.storage.get_identity(&id)?)))
}

async fn update(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UpdateIdentityRequest>,
) -> Result<Json<IdentityDto>, ApiError> {
    Ok(Json(to_dto(s.storage.update_identity(
        &id,
        req.name.as_deref(),
        req.kind.as_deref(),
    )?)))
}

async fn destroy(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.storage.delete_identity(&id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

Then edit `crates/cryptal-daemon/src/main.rs`:

1. Add `mod identities;` near the top (alphabetical, after `health`).
2. Add `.merge(identities::router())` to the chain in `main()`.

- [ ] **Step 2: Build to verify the daemon compiles**

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: PASS.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-daemon/src/identities.rs \
        crates/cryptal-daemon/src/main.rs
git commit -m "feat(daemon): /v1/identities routes"
```

---

## Task 10: Daemon — token routes (mint / list / revoke)

**Files:**
- Create: `crates/cryptal-daemon/src/tokens.rs`
- Modify: `crates/cryptal-daemon/src/main.rs`

Same convention as Tasks 8 / 9 — HTTP-level e2e for tokens is part of Task 11's `e2e_identities.rs` (the same test file covers mint / list / revoke + bad-scope 400 + double-revoke 404 + plaintext-only-on-mint assertions).

- [ ] **Step 1: Implement the daemon routes**

Create `crates/cryptal-daemon/src/tokens.rs`:

```rust
use crate::{error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use cryptal_core::Capability;
use cryptal_proto::{
    AccessTokenMetaDto, AccessTokenMintResponse, ListAccessTokensResponse, MintTokenRequest,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/identities/{id}/tokens",
            post(mint).get(list),
        )
        .route("/v1/tokens/{id}", delete(revoke))
}

fn meta_to_dto(m: cryptal_core::AccessTokenMeta) -> AccessTokenMetaDto {
    AccessTokenMetaDto {
        id: m.id,
        identity_id: m.identity_id,
        scope: m.scope,
        expires_at: m.expires_at,
        created_at: m.created_at,
        last_used_at: m.last_used_at,
    }
}

async fn mint(
    State(s): State<AppState>,
    Path(identity_id): Path<String>,
    Json(req): Json<MintTokenRequest>,
) -> Result<Json<AccessTokenMintResponse>, ApiError> {
    let caps: Vec<Capability> = req
        .scope
        .iter()
        .map(|c| Capability::parse(c))
        .collect::<Result<_, _>>()?;
    let m = s.storage.mint_token(&identity_id, &caps, req.expires_at)?;
    Ok(Json(AccessTokenMintResponse {
        token: m.token,
        meta: meta_to_dto(m.meta),
    }))
}

async fn list(
    State(s): State<AppState>,
    Path(identity_id): Path<String>,
) -> Result<Json<ListAccessTokensResponse>, ApiError> {
    // Surface unknown-identity as 404. Storage::list returns empty for unknown,
    // so probe via get_identity first.
    let _ = s.storage.get_identity(&identity_id)?;
    Ok(Json(ListAccessTokensResponse {
        tokens: s
            .storage
            .list_tokens_for_identity(&identity_id)?
            .into_iter()
            .map(meta_to_dto)
            .collect(),
    }))
}

async fn revoke(
    State(s): State<AppState>,
    Path(token_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.storage.revoke_token(&token_id)?;
    Ok(StatusCode::NO_CONTENT)
}
```

Then edit `crates/cryptal-daemon/src/main.rs`:

1. Add `mod tokens;` (alphabetical, after `tags`).
2. Add `.merge(tokens::router())` to the `Router::new()` chain.

- [ ] **Step 2: Build to verify the daemon compiles**

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: PASS.

- [ ] **Step 3: Commit**

```bash
git add crates/cryptal-daemon/src/tokens.rs \
        crates/cryptal-daemon/src/main.rs
git commit -m "feat(daemon): /v1/identities/{id}/tokens + /v1/tokens/{id} routes"
```

---

## Task 11: Client — identity-kinds + identities + tokens methods

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`
- Create: `crates/cryptal-client/tests/e2e_identities.rs`

- [ ] **Step 1: Write the failing e2e**

Create `crates/cryptal-client/tests/e2e_identities.rs`:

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

fn assert_status(err: cryptal_client::ClientError, expected: u16) {
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, expected),
        other => panic!("expected ApiError {expected}, got {other:?}"),
    }
}

#[tokio::test]
async fn identity_kinds_identities_and_tokens_roundtrip() {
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

    // Kinds: list seeded, add bot, deletion.
    let kinds = client.list_identity_kinds().await.unwrap();
    let slugs: Vec<&str> = kinds
        .identity_kinds
        .iter()
        .map(|k| k.slug.as_str())
        .collect();
    assert!(slugs.contains(&"user"));
    assert!(slugs.contains(&"service-account"));

    let bot = client
        .create_identity_kind("bot", Some("CI bot"))
        .await
        .unwrap();
    assert_eq!(bot.slug, "bot");

    // Bad slug → 400.
    let err = client.create_identity_kind("Bad Slug", None).await.unwrap_err();
    assert_status(err, 400);

    // Identities CRUD.
    let ident = client
        .create_identity("ci-prod", "service-account")
        .await
        .unwrap();
    assert_eq!(ident.name, "ci-prod");

    let got = client.get_identity(&ident.id).await.unwrap();
    assert_eq!(got.id, ident.id);

    let list = client.list_identities().await.unwrap();
    assert_eq!(list.identities.len(), 1);

    let renamed = client
        .update_identity(&ident.id, Some("ci-prod-v2"), None)
        .await
        .unwrap();
    assert_eq!(renamed.name, "ci-prod-v2");

    // Unknown kind → 400.
    let err = client.create_identity("x", "nonexistent-kind").await.unwrap_err();
    assert_status(err, 400);

    // Unknown id → 404.
    let err = client.get_identity("01HNOPE").await.unwrap_err();
    assert_status(err, 404);

    // Mint returns plaintext + meta.
    let mint = client
        .mint_token(&ident.id, &["project:*:read".into()], None)
        .await
        .unwrap();
    assert!(mint.token.starts_with("cryp_"), "{}", mint.token);
    assert_eq!(mint.token.len(), 48);

    // List returns meta only (no plaintext field on the type).
    let tokens = client.list_tokens(&ident.id).await.unwrap();
    assert_eq!(tokens.tokens.len(), 1);
    assert_eq!(tokens.tokens[0].scope, vec!["project:*:read".to_string()]);

    // Bad capability → 400.
    let err = client
        .mint_token(&ident.id, &["nope".into()], None)
        .await
        .unwrap_err();
    assert_status(err, 400);

    // Revoke; second revoke → 404.
    client.revoke_token(&mint.meta.id).await.unwrap();
    let err = client.revoke_token(&mint.meta.id).await.unwrap_err();
    assert_status(err, 404);

    // Cleanup.
    client.delete_identity(&ident.id).await.unwrap();
    client.delete_identity_kind("bot").await.unwrap();

    child.kill().ok();
    child.wait().ok();
}
```

- [ ] **Step 2: Run test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_identities
```

Expected: FAIL — client methods not implemented.

- [ ] **Step 3: Add client methods**

In `crates/cryptal-client/src/lib.rs`, first extend the imports near the top:

```rust
use cryptal_proto::{
    AccessTokenMintResponse, CreateEnvironmentRequest, CreateFolderImportRequest,
    CreateFolderRequest, CreateIdentityKindRequest, CreateIdentityRequest, CreateProjectRequest,
    CreateTagRequest, EnvironmentDto, FolderDto, FolderImportDto, IdentityDto, IdentityKindDto,
    ListAccessTokensResponse, ListEnvironmentsResponse, ListFolderImportsResponse,
    ListFoldersResponse, ListIdentitiesResponse, ListIdentityKindsResponse, ListProjectsResponse,
    ListSecretVersionsResponse, ListSecretsResponse, ListTagsResponse, MintTokenRequest,
    ProblemDetails, ProjectDto, PutSecretRequest, RestoreVersionRequest, SecretVersionWithValueDto,
    SecretWithValueDto, TagDto, UpdateEnvironmentRequest, UpdateFolderImportRequest,
    UpdateFolderRequest, UpdateIdentityRequest, UpdateProjectRequest, UpdateTagRequest,
};
```

Then append a new `impl Client { ... }` block at the end of the file:

```rust
impl Client {
    // ---- Identity kinds ----
    pub async fn create_identity_kind(
        &self,
        slug: &str,
        description: Option<&str>,
    ) -> Result<IdentityKindDto> {
        self.send_json(
            Method::POST,
            "/v1/identity-kinds",
            &CreateIdentityKindRequest {
                slug: slug.into(),
                description: description.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn list_identity_kinds(&self) -> Result<ListIdentityKindsResponse> {
        self.send_empty(Method::GET, "/v1/identity-kinds").await
    }

    pub async fn delete_identity_kind(&self, slug: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/identity-kinds/{slug}"))
            .await?;
        Ok(())
    }

    // ---- Identities ----
    pub async fn create_identity(&self, name: &str, kind: &str) -> Result<IdentityDto> {
        self.send_json(
            Method::POST,
            "/v1/identities",
            &CreateIdentityRequest {
                name: name.into(),
                kind: kind.into(),
            },
        )
        .await
    }

    pub async fn get_identity(&self, id: &str) -> Result<IdentityDto> {
        self.send_empty(Method::GET, &format!("/v1/identities/{id}"))
            .await
    }

    pub async fn list_identities(&self) -> Result<ListIdentitiesResponse> {
        self.send_empty(Method::GET, "/v1/identities").await
    }

    pub async fn update_identity(
        &self,
        id: &str,
        new_name: Option<&str>,
        new_kind: Option<&str>,
    ) -> Result<IdentityDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/identities/{id}"),
            &UpdateIdentityRequest {
                name: new_name.map(|s| s.to_string()),
                kind: new_kind.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_identity(&self, id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/identities/{id}"))
            .await?;
        Ok(())
    }

    // ---- Access tokens ----
    pub async fn mint_token(
        &self,
        identity_id: &str,
        scope: &[String],
        expires_at: Option<i64>,
    ) -> Result<AccessTokenMintResponse> {
        self.send_json(
            Method::POST,
            &format!("/v1/identities/{identity_id}/tokens"),
            &MintTokenRequest {
                scope: scope.to_vec(),
                expires_at,
            },
        )
        .await
    }

    pub async fn list_tokens(&self, identity_id: &str) -> Result<ListAccessTokensResponse> {
        self.send_empty(
            Method::GET,
            &format!("/v1/identities/{identity_id}/tokens"),
        )
        .await
    }

    pub async fn revoke_token(&self, token_id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/tokens/{token_id}"))
            .await?;
        Ok(())
    }
}
```

- [ ] **Step 4: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_identities
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-client/src/lib.rs \
        crates/cryptal-client/tests/e2e_identities.rs
git commit -m "feat(client): identity-kinds, identities, and access-token methods"
```

---

## Task 12: PyO3 — native bindings for identity-kinds, identities, tokens

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`

- [ ] **Step 1: Confirm test gate**

Python E2E tests land in Task 13. For Task 12, just verify the workspace builds and the new native methods exist by extending `cargo check` and writing a brief Rust-side smoke that confirms the symbols compile through to the cdylib (no new Rust test files needed — the Python tests in Task 13 are the functional gate).

- [ ] **Step 2: Add native methods**

In `crates/cryptal-py/src/lib.rs`, append to the `#[pymethods] impl Client` block (before its closing brace):

```rust
    // ---- Identity kinds ----
    #[pyo3(signature = (slug, description=None))]
    fn create_identity_kind(
        &self,
        py: Python<'_>,
        slug: &str,
        description: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let description = description.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.create_identity_kind(&slug, description.as_deref()).await
                })
            })
            .map_err(map_err)?;
        identity_kind_dto_to_dict(py, &dto)
    }

    fn list_identity_kinds(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.list_identity_kinds().await })
            })
            .map_err(map_err)?;
        resp.identity_kinds
            .iter()
            .map(|k| identity_kind_dto_to_dict(py, k))
            .collect()
    }

    fn delete_identity_kind(&self, py: Python<'_>, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.delete_identity_kind(&slug).await })
        })
        .map_err(map_err)
    }

    // ---- Identities ----
    fn create_identity(
        &self,
        py: Python<'_>,
        name: &str,
        kind: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let name = name.to_string();
        let kind = kind.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.create_identity(&name, &kind).await })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn get_identity(&self, py: Python<'_>, id: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let id = id.to_string();
        let dto = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.get_identity(&id).await })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn list_identities(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.list_identities().await })
            })
            .map_err(map_err)?;
        resp.identities
            .iter()
            .map(|i| identity_dto_to_dict(py, i))
            .collect()
    }

    #[pyo3(signature = (id, name=None, kind=None))]
    fn update_identity(
        &self,
        py: Python<'_>,
        id: &str,
        name: Option<&str>,
        kind: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let id = id.to_string();
        let name = name.map(|s| s.to_string());
        let kind = kind.map(|s| s.to_string());
        let dto = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.update_identity(&id, name.as_deref(), kind.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn delete_identity(&self, py: Python<'_>, id: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let id = id.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.delete_identity(&id).await })
        })
        .map_err(map_err)
    }

    // ---- Access tokens ----
    #[pyo3(signature = (identity_id, scope, expires_at=None))]
    fn mint_token(
        &self,
        py: Python<'_>,
        identity_id: &str,
        scope: Vec<String>,
        expires_at: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime.block_on(async move {
                    c.mint_token(&identity_id, &scope, expires_at).await
                })
            })
            .map_err(map_err)?;
        mint_response_to_dict(py, &resp)
    }

    fn list_tokens(&self, py: Python<'_>, identity_id: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let resp = py
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.list_tokens(&identity_id).await })
            })
            .map_err(map_err)?;
        resp.tokens
            .iter()
            .map(|m| token_meta_dto_to_dict(py, m))
            .collect()
    }

    fn revoke_token(&self, py: Python<'_>, token_id: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let token_id = token_id.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.revoke_token(&token_id).await })
        })
        .map_err(map_err)
    }
```

Then append the converter helpers at module scope (next to the existing `tag_dto_to_dict`, `folder_dto_to_dict`, etc.):

```rust
fn identity_kind_dto_to_dict(
    py: Python<'_>,
    k: &cryptal_proto::IdentityKindDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("slug", &k.slug)?;
    dict.set_item("description", &k.description)?;
    dict.set_item("created_at", k.created_at)?;
    Ok(dict.into())
}

fn identity_dto_to_dict(
    py: Python<'_>,
    i: &cryptal_proto::IdentityDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &i.id)?;
    dict.set_item("name", &i.name)?;
    dict.set_item("kind", &i.kind)?;
    dict.set_item("created_at", i.created_at)?;
    Ok(dict.into())
}

fn token_meta_dto_to_dict(
    py: Python<'_>,
    m: &cryptal_proto::AccessTokenMetaDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &m.id)?;
    dict.set_item("identity_id", &m.identity_id)?;
    dict.set_item("scope", &m.scope)?;
    dict.set_item("expires_at", m.expires_at)?;
    dict.set_item("created_at", m.created_at)?;
    dict.set_item("last_used_at", m.last_used_at)?;
    Ok(dict.into())
}

fn mint_response_to_dict(
    py: Python<'_>,
    r: &cryptal_proto::AccessTokenMintResponse,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("token", &r.token)?;
    let meta = token_meta_dto_to_dict(py, &r.meta)?;
    dict.set_item("meta", meta)?;
    Ok(dict.into())
}
```

- [ ] **Step 3: Build to verify it compiles**

```bash
~/.cargo/bin/cargo build --workspace
```

Expected: success — no compile errors.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-py/src/lib.rs
git commit -m "feat(py): native methods for identity-kinds, identities, and tokens"
```

---

## Task 13: Python SDK wrappers + E2E pytest

**Files:**
- Modify: `python/cryptal/__init__.py`
- Create: `tests/python/test_identities_e2e.py`

- [ ] **Step 1: Write the failing pytest**

Create `tests/python/test_identities_e2e.py`:

```python
import pytest


def test_identity_kind_lifecycle(cryptal_client):
    c = cryptal_client
    kinds = c.identity_kinds.list()
    slugs = {k["slug"] for k in kinds}
    assert "user" in slugs
    assert "service-account" in slugs

    bot = c.identity_kinds.create("bot", description="CI bot")
    assert bot["slug"] == "bot"
    c.identity_kinds.delete("bot")


def test_identity_kind_in_use_cannot_delete(cryptal_client):
    c = cryptal_client
    c.identity_kinds.create("bot2", description="CI bot")
    c.identities.create(name="bot-x", kind="bot2")
    with pytest.raises(ValueError):
        c.identity_kinds.delete("bot2")
    # cleanup via cascade
    for i in c.identities.list():
        c.identities.delete(i["id"])
    c.identity_kinds.delete("bot2")


def test_identity_crud(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-prod", kind="service-account")
    assert ident["name"] == "ci-prod"
    assert ident["kind"] == "service-account"

    got = c.identities.get(ident["id"])
    assert got["id"] == ident["id"]

    listed = c.identities.list()
    assert len(listed) == 1

    renamed = c.identities.update(ident["id"], name="ci-prod-v2")
    assert renamed["name"] == "ci-prod-v2"

    c.identities.delete(ident["id"])
    with pytest.raises(KeyError):
        c.identities.get(ident["id"])


def test_identity_unknown_kind_rejected(cryptal_client):
    c = cryptal_client
    with pytest.raises(ValueError):
        c.identities.create(name="x", kind="nonexistent-kind")


def test_mint_token_redacts_plaintext_in_repr(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-mint", kind="service-account")
    mint = c.tokens.mint(
        identity_id=ident["id"],
        scope=["project:*:read"],
    )
    assert mint.token.startswith("cryp_")
    assert "cryp_" in mint.token
    assert mint.token not in repr(mint)
    assert "<redacted>" in repr(mint)


def test_token_list_returns_meta_only(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-list", kind="service-account")
    c.tokens.mint(identity_id=ident["id"], scope=["project:*:read"])
    tokens = c.tokens.list(identity_id=ident["id"])
    assert len(tokens) == 1
    assert "token" not in tokens[0], f"list leaked plaintext: {tokens[0]}"
    assert tokens[0]["scope"] == ["project:*:read"]


def test_token_revoke(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-revoke", kind="service-account")
    mint = c.tokens.mint(identity_id=ident["id"], scope=["project:*:read"])
    c.tokens.revoke(token_id=mint.meta["id"])
    with pytest.raises(KeyError):
        c.tokens.revoke(token_id=mint.meta["id"])


def test_token_bad_scope_rejected(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-bad", kind="service-account")
    with pytest.raises(ValueError):
        c.tokens.mint(identity_id=ident["id"], scope=["not-a-cap"])
```

- [ ] **Step 2: Run pytest to verify it fails**

```bash
cd /Users/wassim/My_Projects/cryptal && maturin develop --quiet && python -m pytest tests/python/test_identities_e2e.py -v
```

Expected: FAIL — wrapper API objects (`identity_kinds`, `identities`, `tokens`) not attached to `Client`.

- [ ] **Step 3: Add Python wrappers**

Edit `python/cryptal/__init__.py`. Add a new dataclass-like wrapper class and three API classes, then attach them to `Client`.

Add this near the top, after the imports:

```python
from dataclasses import dataclass, field


@dataclass
class AccessTokenMint:
    """Mint result. `token` is plaintext, only visible at this moment.
    `__repr__` redacts it so it cannot leak via tracebacks, REPL, or logs.
    """

    token: str = field(repr=False)
    meta: dict[str, Any]

    def __repr__(self) -> str:
        return f"AccessTokenMint(token='<redacted>', meta={self.meta!r})"
```

Then add the API classes (place them near the bottom, before the `Client` class):

```python
class IdentityKindsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, slug: str, *, description: str | None = None) -> dict[str, Any]:
        return self.native.create_identity_kind(slug, description)

    def list(self) -> list[dict[str, Any]]:
        return self.native.list_identity_kinds()

    def delete(self, slug: str) -> None:
        self.native.delete_identity_kind(slug)


class IdentitiesAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, *, name: str, kind: str) -> dict[str, Any]:
        return self.native.create_identity(name, kind)

    def get(self, identity_id: str) -> dict[str, Any]:
        return self.native.get_identity(identity_id)

    def list(self) -> list[dict[str, Any]]:
        return self.native.list_identities()

    def update(
        self,
        identity_id: str,
        *,
        name: str | None = None,
        kind: str | None = None,
    ) -> dict[str, Any]:
        return self.native.update_identity(identity_id, name, kind)

    def delete(self, identity_id: str) -> None:
        self.native.delete_identity(identity_id)


class TokensAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def mint(
        self,
        *,
        identity_id: str,
        scope: list[str],
        expires_at: int | None = None,
    ) -> AccessTokenMint:
        raw = self.native.mint_token(identity_id, scope, expires_at)
        return AccessTokenMint(token=raw["token"], meta=raw["meta"])

    def list(self, *, identity_id: str) -> list[dict[str, Any]]:
        return self.native.list_tokens(identity_id)

    def revoke(self, *, token_id: str) -> None:
        self.native.revoke_token(token_id)
```

Update `Client.__init__` so it attaches the new APIs (add three lines at the end):

```python
self.identity_kinds = IdentityKindsAPI(self.native)
self.identities = IdentitiesAPI(self.native)
self.tokens = TokensAPI(self.native)
```

Update `__all__`:

```python
__all__ = ["AccessTokenMint", "Client", "ensure_daemon"]
```

- [ ] **Step 4: Run pytest to verify pass**

```bash
cd /Users/wassim/My_Projects/cryptal && maturin develop --quiet && python -m pytest tests/python/test_identities_e2e.py -v
```

Expected: PASS (8/8).

- [ ] **Step 5: Commit**

```bash
git add python/cryptal/__init__.py tests/python/test_identities_e2e.py
git commit -m "feat(py): identity_kinds, identities, tokens SDK APIs + AccessTokenMint repr-redaction"
```

---

## Task 14: Workspace-level full-suite verification

**Files:** none (verification only).

- [ ] **Step 1: Cargo fmt + clippy**

```bash
~/.cargo/bin/cargo fmt --all
~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings
```

Expected: clean. Fix any clippy errors before continuing.

- [ ] **Step 2: Full Rust test suite**

```bash
~/.cargo/bin/cargo test --workspace
```

Expected: ALL PASS.

- [ ] **Step 3: Full Python test suite**

```bash
cd /Users/wassim/My_Projects/cryptal && maturin develop --quiet && python -m pytest tests/python -v
```

Expected: ALL PASS.

- [ ] **Step 4: Commit (if formatter touched anything)**

```bash
git status
# If anything is dirty:
git add -u
git commit -m "chore: apply rustfmt across phase 1.D"
```

- [ ] **Step 5: Phase review pass**

Before opening the PR, run a full commit-by-commit review of every commit landed in this phase. For each commit:

1. `git show <sha>` — read the diff.
2. Confirm spec coverage, naming consistency, no leftover TODOs, no leading-underscore violations, no plaintext-token leakage into log lines.
3. Fix issues with follow-up commits if needed.

This step is non-negotiable per project standing rules.

- [ ] **Step 6: Tag**

```bash
git tag phase-1d-done
```

---

## Spec ↔ Plan Coverage Map

| Spec section | Task(s) |
|---|---|
| §2 Architecture (file structure) | covered piecewise by tasks 1–13 |
| §3 V004 migration | Task 1 |
| §3 Storage signatures (kinds) | Task 4 |
| §3 Storage signatures (identities) | Task 5 |
| §3 Storage signatures (tokens) + `verify_token` flow + perf note | Task 6 |
| §3 Validation rules | Tasks 4, 5, 6 |
| §3 Cascades | Task 5 (delete-cascades-tokens test in Task 6) |
| §4 Crypto helpers | Task 2 |
| §4 Plaintext lifecycle (redaction) | Task 3 (`AccessTokenMint` Debug), Task 7 (`AccessTokenMintResponse` Debug), Task 13 (`AccessTokenMint.__repr__`) |
| §5 HTTP API: identity-kinds | Task 8 |
| §5 HTTP API: identities | Task 9 |
| §5 HTTP API: tokens | Task 10 |
| §5 Error mapping | Tasks 8/9/10 (existing `ApiError` already handles `NotFound`/`Invalid`) |
| §6 Rust client | Task 11 |
| §6 Python SDK | Tasks 12 (native) + 13 (wrappers) |
| §7 Testing — storage tests | Tasks 4 (kinds), 5 (identities), 6 (tokens) |
| §7 Testing — proto tests | Task 7 |
| §7 Testing — daemon HTTP coverage (via real-daemon spawn) | Task 11 (consolidated) |
| §7 Testing — client e2e | Task 11 |
| §7 Testing — pytest e2e | Task 13 |
| §7 Coverage discipline | Tasks 4–13 (see test lists per task) |
| §8 Deferred items | Spec references only; no code change |

## Final Self-Review

- **Spec coverage:** every spec section maps to at least one task above (see map).
- **Placeholders:** none — every step shows the exact code to write or command to run.
- **Type consistency:** `verify_token_hash` (crypto helper, 2-arg) is distinct from `Storage::verify_token` (storage method, 1-arg) — both names used consistently across all later tasks. `AccessTokenMeta` field set matches across domain, proto DTO, and Python dict. `IdentityKindDto.description` is `Option<String>` in proto and `str | None` in Python — consistent.
- **Naming:** no leading underscores. New modules: `identity_kinds`, `identities`, `tokens`. No collisions with existing modules.
- **Wire shape:** RFC 7807 `ProblemDetails` — already in place from prior phases. Plan does not change it. Client error mapping already supports the new endpoints because `ClientError::Api` is shape-agnostic.

---

## Execution Handoff

Plan complete and saved to `docs/2026-05-22-cryptal-phase-1d-plan.md`. Two execution options:

1. **Subagent-Driven (recommended)** — fresh subagent per task, two-stage review per task, fast iteration.
2. **Inline Execution** — execute tasks in this session with checkpoints between batches.

Which approach?
