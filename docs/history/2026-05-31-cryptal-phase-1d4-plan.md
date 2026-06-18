# Cryptal Phase 1.D4 Implementation Plan — Personal Secrets

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Per-identity personal overrides of shared secrets — an authenticated identity can create / get / list / delete / version-restore their personal value for a secret name, and a resolved read returns personal-shadows-shared.

**Architecture:** Personal secrets live in the existing `secret` table, discriminated by `type='personal'` + a new `owner_identity_id` column. V006 rebuilds the table to swap the table-level `UNIQUE(folder,name,type)` for two partial unique indexes. Six new storage methods mirror the shared-secret patterns with `type='personal' AND owner_identity_id=?` filters; versioning reuses `secret_version` unchanged. Personal-secret HTTP routes are TCP-only (the owner is derived from the bearer token; UDS → 400). A `?resolve=true` flag on the existing shared GET does personal-shadows-shared. Personal mutations emit `personal_secret:*` audit events via the 1.D3 `record_event` helper.

**Tech Stack:** Rust 1.85, rusqlite 0.32 (partial unique indexes, `PRAGMA foreign_keys` bracketed rebuild), axum 0.8 `Option<Extension<Identity>>`, PyO3 0.23. No new dependencies.

**Spec:** `docs/2026-05-31-cryptal-phase-1d4-design.md`

**Conventions (read once):**

- Cargo at `~/.cargo/bin/cargo`. NOT on `$PATH`.
- DO NOT `cargo update` without `--precise`. Lockfile pinned for Rust 1.85.
- No leading underscores on new names.
- Action strings `<resource>:<verb>` (e.g. `personal_secret:put`). Same convention as 1.D3.
- `record_event` errors propagate (transaction-joined; an audit failure rolls the mutation back).
- Personal secret VALUE never appears in audit metadata — only version numbers.
- `SECRET_TYPE` const in `secrets.rs` is `"shared"`. Add a `PERSONAL_TYPE` const = `"personal"`.
- The `secret_version` table keys on `secret_id` and is type-agnostic — reuse it verbatim for personal versioning.

---

## File Structure

### Created

- `crates/cryptal-core/migrations/V006__personal_secrets.sql`
- `crates/cryptal-core/tests/migrations_v006.rs`
- `crates/cryptal-client/tests/e2e_tcp_personal.rs`
- `tests/python/test_personal_secrets_e2e.py`

### Modified

- `crates/cryptal-core/src/storage/secrets.rs` — `PERSONAL_TYPE` const; six new methods; explicit `AND owner_identity_id IS NULL` on existing shared method WHERE clauses.
- `crates/cryptal-core/tests/secrets.rs` — personal-secret + resolver tests.
- `crates/cryptal-proto/src/lib.rs` — `SecretWithValueDto` gains `is_personal: bool`.
- `crates/cryptal-daemon/src/secrets.rs` — `to_dto` gains `is_personal` param; new personal routes + `?resolve=true` on shared GET; TCP-only guard.
- `crates/cryptal-client/src/lib.rs` — personal methods + `get_secret_resolved`.
- `crates/cryptal-py/src/lib.rs` — native personal methods + `get_secret_resolved` + `is_personal` dict key.
- `python/cryptal/__init__.py` — `PersonalSecretsAPI` + `SecretsAPI.get(resolve=...)`.

---

## Task 1: V006 migration — `owner_identity_id` + partial unique indexes

**Files:**
- Create: `crates/cryptal-core/migrations/V006__personal_secrets.sql`
- Create: `crates/cryptal-core/tests/migrations_v006.rs`

- [ ] **Step 1: Write the failing test**

Create `crates/cryptal-core/tests/migrations_v006.rs`:

```rust
use rusqlite::Connection;

#[test]
fn v006_adds_owner_column_nullable() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let cols: Vec<(String, i64)> = conn
        .prepare("PRAGMA table_info(secret)")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i64>(3)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let owner = cols.iter().find(|(n, _)| n == "owner_identity_id");
    assert!(owner.is_some(), "owner_identity_id missing: {cols:?}");
    assert_eq!(owner.unwrap().1, 0, "owner_identity_id should be nullable");
}

#[test]
fn v006_creates_both_partial_indexes() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    let idx: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='secret'")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(idx.iter().any(|n| n == "secret_shared_unique"), "indexes: {idx:?}");
    assert!(idx.iter().any(|n| n == "secret_personal_unique"), "indexes: {idx:?}");
}

#[test]
fn v006_uniqueness_semantics() {
    let mut conn = Connection::open_in_memory().unwrap();
    cryptal_core::migrations::run(&mut conn).unwrap();
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

    // Seed a folder row the secrets can reference (FK off, so a bare id is fine
    // for the constraint test; we only exercise the secret unique indexes here).
    let mk = |id: &str, name: &str, ty: &str, owner: Option<&str>| {
        conn.execute(
            "INSERT INTO secret
               (id, folder_id, name, value_ct, value_nonce, type, owner_identity_id,
                current_version, created_at, updated_at)
             VALUES (?1, 'f1', ?2, x'00', x'00', ?3, ?4, 1, 0, 0)",
            rusqlite::params![id, name, ty, owner],
        )
    };

    // Two shared rows, same (folder,name) → second fails.
    mk("s1", "host", "shared", None).unwrap();
    assert!(mk("s2", "host", "shared", None).is_err(), "dup shared allowed");

    // Personal + shared, same (folder,name) → ok (different index).
    mk("p1", "host", "personal", Some("idA")).unwrap();

    // Two personal rows, same (folder,name), different owner → ok.
    mk("p2", "host", "personal", Some("idB")).unwrap();

    // Two personal rows, same (folder,name), same owner → second fails.
    assert!(mk("p3", "host", "personal", Some("idA")).is_err(), "dup personal allowed");
}
```

- [ ] **Step 2: Run the test to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v006
```

Expected: FAIL — V006 doesn't exist; column + indexes absent.

- [ ] **Step 3: Write the migration**

Create `crates/cryptal-core/migrations/V006__personal_secrets.sql`:

```sql
PRAGMA foreign_keys = OFF;

CREATE TABLE secret_new (
  id                      TEXT PRIMARY KEY,
  folder_id               TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  value_ct                BLOB NOT NULL,
  value_nonce             BLOB NOT NULL,
  comment                 TEXT,
  type                    TEXT NOT NULL DEFAULT 'shared',
  owner_identity_id       TEXT REFERENCES identity(id) ON DELETE CASCADE,
  skip_multiline_encoding INTEGER NOT NULL DEFAULT 0,
  current_version         INTEGER NOT NULL DEFAULT 1,
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL
);
INSERT INTO secret_new
  (id, folder_id, name, value_ct, value_nonce, comment, type,
   owner_identity_id, skip_multiline_encoding, current_version, created_at, updated_at)
  SELECT id, folder_id, name, value_ct, value_nonce, comment, type,
         NULL, skip_multiline_encoding, current_version, created_at, updated_at
    FROM secret;
DROP TABLE secret;
ALTER TABLE secret_new RENAME TO secret;

CREATE UNIQUE INDEX secret_shared_unique
  ON secret (folder_id, name) WHERE type = 'shared';
CREATE UNIQUE INDEX secret_personal_unique
  ON secret (folder_id, name, owner_identity_id) WHERE type = 'personal';

PRAGMA foreign_keys = ON;
```

- [ ] **Step 4: Run tests to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v006
```

Expected: PASS (3/3).

Also run the full migration set + secrets suite to confirm the rebuild didn't break existing secret behaviour:

```bash
~/.cargo/bin/cargo test -p cryptal-core --test migrations_v006 --test secrets
```

Expected: ALL PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/migrations/V006__personal_secrets.sql \
        crates/cryptal-core/tests/migrations_v006.rs
git commit -m "feat(core): V006 migration adds owner_identity_id + partial unique indexes"
```

---

## Task 2: Proto DTO — `is_personal` field

**Files:**
- Modify: `crates/cryptal-proto/src/lib.rs`

- [ ] **Step 1: Write the failing test**

Append to the `#[cfg(test)] mod` block in `crates/cryptal-proto/src/lib.rs` (or add one if none — check first):

```rust
#[test]
fn secret_with_value_dto_defaults_is_personal_false() {
    let json = r#"{
        "id":"s1","folder_id":"f1","path":"/db","name":"host",
        "value":"v","current_version":1,"created_at":0,"updated_at":0,
        "tags":[],"imported_from":null
    }"#;
    let dto: SecretWithValueDto = serde_json::from_str(json).unwrap();
    assert!(!dto.is_personal, "is_personal must default to false when absent");
}
```

- [ ] **Step 2: Run to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-proto --lib secret_with_value_dto_defaults_is_personal_false
```

Expected: FAIL — `is_personal` field doesn't exist.

- [ ] **Step 3: Add the field**

In `crates/cryptal-proto/src/lib.rs`, find `pub struct SecretWithValueDto`. Add the field at the end of the struct, before the closing brace:

```rust
    #[serde(default)]
    pub is_personal: bool,
```

`#[serde(default)]` makes it optional on deserialize (defaults to `false`), preserving backward compatibility with shared-only responses that omit it.

- [ ] **Step 4: Run to verify pass**

```bash
~/.cargo/bin/cargo test -p cryptal-proto --lib
```

Expected: PASS.

Build the workspace to surface every construction site of `SecretWithValueDto` that now needs the field:

```bash
~/.cargo/bin/cargo build -p cryptal-daemon 2>&1 | tail -20
```

The daemon's `to_dto` constructs `SecretWithValueDto` — it'll fail to compile (missing field). That's fixed in Task 7. For THIS commit, the proto crate compiles standalone; the daemon break is expected and lands with Task 7.

To keep this commit's own crate green without touching the daemon yet, verify proto in isolation:

```bash
~/.cargo/bin/cargo test -p cryptal-proto
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-proto/src/lib.rs
git commit -m "feat(proto): SecretWithValueDto gains is_personal flag (serde default false)"
```

Note: the workspace won't fully build until Task 7 updates the daemon's `to_dto`. Tasks 3–6 are pure `cryptal-core` work and build/test fine in isolation via `cargo test -p cryptal-core`. Task 7 closes the daemon gap. If you prefer a continuously-green workspace, you may reorder to do Task 7's `to_dto` signature change immediately after this task — but the per-crate test commands in Tasks 3–6 work regardless.

---

## Task 3: Storage — `put_personal_secret` + `get_personal_secret` + explicit shared filter

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/tests/secrets.rs` (the existing `store()` helper creates `myapp`/`dev`/`/db`/`/db/postgres`; `p(...)` parses a FolderPath; identities are created via `s.create_identity(name, kind, actor)`):

```rust
#[test]
fn put_personal_then_get_personal_round_trip() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret(
        "myapp", "dev", &p("/db/postgres"), "host", "alice-host",
        None, &owner.id, Some(&owner.id),
    ).unwrap();
    let got = s.get_personal_secret(
        "myapp", "dev", &p("/db/postgres"), "host", &owner.id,
    ).unwrap();
    assert_eq!(got.value, "alice-host");
    assert_eq!(got.current_version, 1);
}

#[test]
fn put_personal_bumps_version() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, &owner.id, None).unwrap();
    let v2 = s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "v2", None, &owner.id, None).unwrap();
    assert_eq!(v2.current_version, 2);
    let got = s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id).unwrap();
    assert_eq!(got.value, "v2");
}

#[test]
fn get_personal_404_when_no_override() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn personal_and_shared_coexist_same_name() {
    let (_d, s) = store();
    let owner = s.create_identity("alice", "user", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "shared-val", None, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "alice-val", None, &owner.id, None).unwrap();
    // Shared getter sees shared; personal getter sees personal.
    let shared = s.get_secret("myapp", "dev", &p("/db/postgres"), "host", false, false).unwrap();
    let personal = s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &owner.id).unwrap();
    assert_eq!(shared.value, "shared-val");
    assert_eq!(personal.value, "alice-val");
}

#[test]
fn two_identities_independent_overrides() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    let b = s.create_identity("bob", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "A-val", None, &a.id, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "B-val", None, &b.id, None).unwrap();
    assert_eq!(s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id).unwrap().value, "A-val");
    assert_eq!(s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &b.id).unwrap().value, "B-val");
}

#[test]
fn put_personal_unknown_identity_rejected() {
    let (_d, s) = store();
    let err = s.put_personal_secret(
        "myapp", "dev", &p("/db/postgres"), "host", "v", None, "ident_nope", None,
    ).unwrap_err();
    assert!(matches!(err, cryptal_core::CoreError::Invalid(_)), "got: {err:?}");
}
```

- [ ] **Step 2: Run to verify they fail**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets put_personal 2>&1 | tail -10
```

Expected: compile failure — methods don't exist.

- [ ] **Step 3: Add `PERSONAL_TYPE` const + `put_personal_secret`**

In `crates/cryptal-core/src/storage/secrets.rs`, near the existing `const SECRET_TYPE: &str = "shared";` add:

```rust
const PERSONAL_TYPE: &str = "personal";
```

Then add `put_personal_secret` inside `impl Storage`. It mirrors `put_secret` but keys on `(folder, name, type='personal', owner_identity_id)`, INSERTs the `type` + `owner_identity_id` columns, maps FK violation (unknown identity) to `Invalid`, and emits a `personal_secret:put` audit event:

```rust
    #[allow(clippy::too_many_arguments)]
    pub fn put_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
        comment: Option<&str>,
        owner_identity_id: &str,
        actor_id: Option<&str>,
    ) -> Result<Secret> {
        validate_secret_name(name)?;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let now = now_ms();
        let folder_path_string = path.as_str().to_string();

        self.with_tx(|c| {
            let folder_id = resolve_folder_id(c, &env_id, path)?;
            let existing: Option<(String, i64)> = c
                .query_row(
                    "SELECT id, current_version FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                         AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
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
                                         owner_identity_id, current_version, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                    params![
                        secret_id, folder_id, name, ct, nonce.to_vec(),
                        PERSONAL_TYPE, owner_identity_id, version, now
                    ],
                )
                .map_err(|e| match e {
                    rusqlite::Error::SqliteFailure(err, _)
                        if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                    {
                        // Either the partial unique index (duplicate) or the
                        // identity FK (unknown owner). Both are caller errors.
                        CoreError::Invalid(format!(
                            "personal secret {}/{}: constraint violation (unknown identity or duplicate)",
                            folder_path_string, name
                        ))
                    }
                    other => CoreError::Storage(other),
                })?;
            } else {
                c.execute(
                    "UPDATE secret
                        SET value_ct = ?1, value_nonce = ?2, current_version = ?3, updated_at = ?4
                      WHERE id = ?5",
                    params![ct, nonce.to_vec(), version, now, secret_id],
                )?;
            }
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(), secret_id, version, ct, nonce.to_vec(),
                    comment, actor_id, now
                ],
            )?;
            self.record_event(
                c,
                actor_id,
                "personal_secret:put",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"version": version}),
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
```

- [ ] **Step 4: Add `get_personal_secret`**

Mirror `get_secret` (the simple non-resolver branch) but filter on personal+owner:

```rust
    pub fn get_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        owner_identity_id: &str,
    ) -> Result<SecretWithValue> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let pdk = {
            let kms = self.kms_key().clone();
            let pid = project_id.clone();
            self.with_conn(|c| self.pdk_cache().get_or_load(c, &kms, &pid))?
        };
        let aead = Aead256::new(&pdk);
        let path_string = path.as_str().to_string();

        self.with_conn(|c| {
            let row = c
                .query_row(
                    "SELECT id, value_ct, value_nonce, current_version, created_at, updated_at
                       FROM secret
                      WHERE folder_id = ?1 AND name = ?2 AND type = ?3
                        AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
                    |r| Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    )),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("personal_secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;
            let (id, ct, nonce, version, created_at, updated_at) = row;
            let aad = aad_secret_value(&id, version as u32);
            let pt = aead.open(&ct, &nonce, &aad)?;
            let value = String::from_utf8(pt)
                .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
            Ok(SecretWithValue {
                id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                value,
                current_version: version,
                created_at,
                updated_at,
                tags: Vec::new(),
                imported_from: None,
            })
        })
    }
```

- [ ] **Step 5: Make the existing shared methods explicit about owner**

In the WHERE clauses of `put_secret` (the `SELECT id, current_version`), `get_secret` (the `SELECT ... FROM secret`), `delete_secret`, and `restore_version` (its secret-id lookup), append `AND owner_identity_id IS NULL` after the existing `type = ?3` / `type = 'shared'` conditions. This guarantees shared methods never touch personal rows even though `type='shared'` already implies owner NULL.

Example for `get_secret`'s query:

```rust
    "SELECT id, value_ct, value_nonce, current_version, created_at, updated_at
       FROM secret
      WHERE folder_id = ?1 AND name = ?2 AND type = ?3 AND owner_identity_id IS NULL",
```

Apply the same `AND owner_identity_id IS NULL` to the analogous queries in `put_secret`, `delete_secret`, `restore_version`. The `list_secrets` fast-path helper (`list_candidate_secrets`) and resolver helpers also need it — find their `WHERE`/filter on `type` and add `AND owner_identity_id IS NULL` (or `s.owner_identity_id IS NULL` with the table alias they use). Check `list_candidate_secrets`, `resolve_secrets_at`, and `candidate_folders` in the same file.

- [ ] **Step 6: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets
```

Expected: ALL PASS (existing shared tests + the 6 new personal tests).

Full core suite:

```bash
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: ALL PASS.

- [ ] **Step 7: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): put_personal_secret + get_personal_secret; shared methods exclude personal rows"
```

---

## Task 4: Storage — `list_personal_secrets` + `delete_personal_secret`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn list_personal_secrets_returns_only_owner_rows() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    let b = s.create_identity("bob", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "A1", None, &a.id, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "port", "A2", None, &a.id, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "B1", None, &b.id, None).unwrap();
    let alice_list = s.list_personal_secrets("myapp", "dev", &p("/db/postgres"), &a.id).unwrap();
    assert_eq!(alice_list.len(), 2);
    assert!(alice_list.iter().all(|x| x.value.starts_with('A')));
}

#[test]
fn delete_personal_secret_round_trip() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "A1", None, &a.id, None).unwrap();
    s.delete_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id, Some(&a.id)).unwrap();
    assert!(matches!(
        s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn delete_personal_secret_404_when_absent() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.delete_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id, None),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}

#[test]
fn delete_identity_cascades_personal_secrets() {
    use rusqlite::Connection;
    let (dir, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "A1", None, &a.id, None).unwrap();
    s.delete_identity(&a.id, None).unwrap();
    let c = Connection::open(dir.path().join("cryptal.db")).unwrap();
    let cnt: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM secret WHERE type='personal' AND owner_identity_id=?1",
            rusqlite::params![&a.id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cnt, 0, "personal secrets should cascade-delete with the identity");
}
```

- [ ] **Step 2: Run to verify they fail**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets list_personal delete_personal delete_identity_cascades_personal 2>&1 | tail -10
```

Expected: compile failure — methods don't exist.

- [ ] **Step 3: Add `list_personal_secrets`**

Lists the owner's personal rows in a single folder (non-recursive — mirrors the simple list). Add to `impl Storage`:

```rust
    pub fn list_personal_secrets(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        owner_identity_id: &str,
    ) -> Result<Vec<SecretWithValue>> {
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
            let mut stmt = c.prepare(
                "SELECT id, name, value_ct, value_nonce, current_version, created_at, updated_at
                   FROM secret
                  WHERE folder_id = ?1 AND type = ?2 AND owner_identity_id = ?3
                  ORDER BY name",
            )?;
            let raw = stmt
                .query_map(params![folder_id, PERSONAL_TYPE, owner_identity_id], |r| {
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
            let mut out = Vec::with_capacity(raw.len());
            for (id, name, ct, nonce, version, created_at, updated_at) in raw {
                let aad = aad_secret_value(&id, version as u32);
                let pt = aead.open(&ct, &nonce, &aad)?;
                let value = String::from_utf8(pt)
                    .map_err(|_| CoreError::Crypto("secret plaintext is not valid UTF-8".into()))?;
                out.push(SecretWithValue {
                    id,
                    folder_id: folder_id.clone(),
                    path: path_string.clone(),
                    name,
                    value,
                    current_version: version,
                    created_at,
                    updated_at,
                    tags: Vec::new(),
                    imported_from: None,
                });
            }
            Ok(out)
        })
    }
```

- [ ] **Step 4: Add `delete_personal_secret`**

Mirror `delete_secret` but key on personal+owner, audit `personal_secret:delete`:

```rust
    pub fn delete_personal_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        owner_identity_id: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, path)?;
        let path_string = path.as_str().to_string();
        self.with_tx(|c| {
            let changed = c.execute(
                "DELETE FROM secret
                   WHERE folder_id = ?1 AND name = ?2 AND type = ?3 AND owner_identity_id = ?4",
                params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!(
                    "personal_secret:{}/{}",
                    path_string, name
                )));
            }
            self.record_event(
                c,
                actor_id,
                "personal_secret:delete",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }
```

- [ ] **Step 5: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: ALL PASS.

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): list_personal_secrets + delete_personal_secret (cascade on identity delete)"
```

---

## Task 5: Storage — `restore_personal_version`

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

- [ ] **Step 1: Write the failing test**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn restore_personal_version_restores_prior_value() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "v1", None, &a.id, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "v2", None, &a.id, None).unwrap();
    let restored = s.restore_personal_version(
        "myapp", "dev", &p("/db/postgres"), "host", 1, None, &a.id, Some(&a.id),
    ).unwrap();
    assert_eq!(restored.current_version, 3);
    let got = s.get_personal_secret("myapp", "dev", &p("/db/postgres"), "host", &a.id).unwrap();
    assert_eq!(got.value, "v1");
}
```

- [ ] **Step 2: Run to verify it fails**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets restore_personal_version 2>&1 | tail -10
```

Expected: compile failure.

- [ ] **Step 3: Add `restore_personal_version`**

Mirror the existing `restore_version` (read it first to match the re-seal logic) but resolve the secret by `(folder, name, type='personal', owner)`. Audit `personal_secret:restore`:

```rust
    #[allow(clippy::too_many_arguments)]
    pub fn restore_personal_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
        comment: Option<&str>,
        owner_identity_id: &str,
        actor_id: Option<&str>,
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

        self.with_tx(|c| {
            // Resolve this owner's personal secret_id.
            let secret_id: String = c
                .query_row(
                    "SELECT id FROM secret
                       WHERE folder_id = ?1 AND name = ?2 AND type = ?3 AND owner_identity_id = ?4",
                    params![folder_id, name, PERSONAL_TYPE, owner_identity_id],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("personal_secret:{}/{}", path_string, name))
                    }
                    other => CoreError::Storage(other),
                })?;

            // Load the source version's ciphertext.
            let (src_ct, src_nonce): (Vec<u8>, Vec<u8>) = c
                .query_row(
                    "SELECT value_ct, value_nonce FROM secret_version
                       WHERE secret_id = ?1 AND version = ?2",
                    params![secret_id, version],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| match e {
                    rusqlite::Error::QueryReturnedNoRows => {
                        CoreError::NotFound(format!("version:{}/{}@{}", path_string, name, version))
                    }
                    other => CoreError::Storage(other),
                })?;

            // Decrypt under the source version's AAD, re-seal under the new version's AAD.
            let src_aad = aad_secret_value(&secret_id, version as u32);
            let plaintext = aead.open(&src_ct, &src_nonce, &src_aad)?;

            let current: i64 = c.query_row(
                "SELECT current_version FROM secret WHERE id = ?1",
                params![secret_id],
                |r| r.get(0),
            )?;
            let new_version = current + 1;
            let new_aad = aad_secret_value(&secret_id, new_version as u32);
            let (new_ct, new_nonce) = aead.seal(&plaintext, &new_aad)?;

            c.execute(
                "UPDATE secret
                    SET value_ct = ?1, value_nonce = ?2, current_version = ?3, updated_at = ?4
                  WHERE id = ?5",
                params![new_ct, new_nonce.to_vec(), new_version, now, secret_id],
            )?;
            c.execute(
                "INSERT INTO secret_version
                   (id, secret_id, version, value_ct, value_nonce, comment, actor_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    Ulid::new().to_string(), secret_id, new_version, new_ct, new_nonce.to_vec(),
                    comment, actor_id, now
                ],
            )?;
            self.record_event(
                c,
                actor_id,
                "personal_secret:restore",
                Some(&project_id),
                Some(&env_id),
                &format!(
                    "projects/{project_slug}/environments/{env_slug}/personal-secrets{}/{name}",
                    path.as_str()
                ),
                serde_json::json!({"restored_from": version, "new_version": new_version}),
            )?;
            Ok(Secret {
                id: secret_id,
                folder_id: folder_id.clone(),
                path: path_string.clone(),
                name: name.to_string(),
                current_version: new_version,
                created_at: now,
                updated_at: now,
            })
        })
    }
```

**Important:** read the existing `restore_version` first and match its exact re-seal pattern (variable names, AAD calls, version-arithmetic). The skeleton above mirrors the shared logic; reconcile any difference (e.g. if the existing code uses `MAX(version)` instead of `current_version`, match that).

- [ ] **Step 4: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: ALL PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): restore_personal_version reuses secret_version re-seal logic"
```

---

## Task 6: Storage — `get_secret_resolved` (personal-shadows-shared)

**Files:**
- Modify: `crates/cryptal-core/src/storage/secrets.rs`
- Modify: `crates/cryptal-core/tests/secrets.rs`

The resolver returns `(SecretWithValue, bool)` where the bool is `is_personal`. A tuple keeps the `SecretWithValue` domain struct unchanged (no construction-site sweep); the daemon maps the bool onto the DTO's `is_personal` field.

- [ ] **Step 1: Write the failing tests**

Append to `crates/cryptal-core/tests/secrets.rs`:

```rust
#[test]
fn resolved_returns_personal_when_override_exists() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "shared-val", None, None).unwrap();
    s.put_personal_secret("myapp", "dev", &p("/db/postgres"), "host", "alice-val", None, &a.id, None).unwrap();
    let (sec, is_personal) = s.get_secret_resolved("myapp", "dev", &p("/db/postgres"), "host", Some(&a.id)).unwrap();
    assert_eq!(sec.value, "alice-val");
    assert!(is_personal);
}

#[test]
fn resolved_falls_back_to_shared_when_no_override() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "shared-val", None, None).unwrap();
    let (sec, is_personal) = s.get_secret_resolved("myapp", "dev", &p("/db/postgres"), "host", Some(&a.id)).unwrap();
    assert_eq!(sec.value, "shared-val");
    assert!(!is_personal);
}

#[test]
fn resolved_viewer_none_returns_shared() {
    let (_d, s) = store();
    s.put_secret("myapp", "dev", &p("/db/postgres"), "host", "shared-val", None, None).unwrap();
    let (sec, is_personal) = s.get_secret_resolved("myapp", "dev", &p("/db/postgres"), "host", None).unwrap();
    assert_eq!(sec.value, "shared-val");
    assert!(!is_personal);
}

#[test]
fn resolved_404_when_neither_exists() {
    let (_d, s) = store();
    let a = s.create_identity("alice", "user", None).unwrap();
    assert!(matches!(
        s.get_secret_resolved("myapp", "dev", &p("/db/postgres"), "host", Some(&a.id)),
        Err(cryptal_core::CoreError::NotFound(_))
    ));
}
```

- [ ] **Step 2: Run to verify they fail**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets resolved 2>&1 | tail -10
```

Expected: compile failure.

- [ ] **Step 3: Add `get_secret_resolved`**

```rust
    /// Personal-shadows-shared resolver. Returns (secret, is_personal).
    /// viewer=Some(id) with a personal override → that override (true).
    /// Else the shared value (false). viewer=None → shared only.
    pub fn get_secret_resolved(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        viewer_identity_id: Option<&str>,
    ) -> Result<(SecretWithValue, bool)> {
        if let Some(owner) = viewer_identity_id {
            match self.get_personal_secret(project_slug, env_slug, path, name, owner) {
                Ok(sec) => return Ok((sec, true)),
                Err(CoreError::NotFound(_)) => {} // fall through to shared
                Err(e) => return Err(e),
            }
        }
        let shared = self.get_secret(project_slug, env_slug, path, name, false, false)?;
        Ok((shared, false))
    }
```

This composes the two existing getters — no new SQL. The personal NotFound is swallowed to fall through; any other error propagates; a shared NotFound surfaces as the final 404.

- [ ] **Step 4: Run tests**

```bash
~/.cargo/bin/cargo test -p cryptal-core --test secrets
~/.cargo/bin/cargo test -p cryptal-core
```

Expected: ALL PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-core/src/storage/secrets.rs crates/cryptal-core/tests/secrets.rs
git commit -m "feat(core): get_secret_resolved composes personal-shadows-shared"
```

---

## Task 7: Daemon — personal routes, resolved GET, TCP-only guard, `to_dto` update

**Files:**
- Modify: `crates/cryptal-daemon/src/secrets.rs`

This task closes the workspace-build gap left by Task 2 (the new `is_personal` DTO field).

- [ ] **Step 1: Update `to_dto` to carry `is_personal`**

In `crates/cryptal-daemon/src/secrets.rs`, change the `to_dto` helper to accept an `is_personal` flag:

```rust
fn to_dto(s: cryptal_core::SecretWithValue, is_personal: bool) -> SecretWithValueDto {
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
        imported_from: s.imported_from.map(|src| cryptal_proto::ImportSourceDto {
            env: src.env,
            path: src.path,
        }),
        is_personal,
    }
}
```

Update every existing call site of `to_dto(...)` in this file (the shared `put_one`, `get_one`, `restore_version`, `list` handlers) to pass `false`:

```rust
Ok(Json(to_dto(full, false)))
// and for list: .map(|s| to_dto(s, false))
```

- [ ] **Step 2: Add personal-secret handlers**

Add the TCP-only guard helper at the top of the handler section, then the five handlers. Reuse the existing `GetQuery`/`ListQuery` deserializers (they carry `path`):

```rust
fn require_identity(identity: &Option<axum::Extension<Identity>>) -> Result<&str, ApiError> {
    identity
        .as_ref()
        .map(|e| e.0.id.as_str())
        .ok_or_else(|| {
            ApiError::from(cryptal_core::CoreError::Invalid(
                "personal secrets require an authenticated identity".into(),
            ))
        })
}

async fn put_personal(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_personal_secret(
        &project, &env, &path, &req.name, &req.value, req.comment.as_deref(), owner, Some(owner),
    )?;
    let full = s.storage.get_personal_secret(&project, &env, &path, &req.name, owner)?;
    Ok(Json(to_dto(full, true)))
}

async fn get_personal(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    Ok(Json(to_dto(
        s.storage.get_personal_secret(&project, &env, &path, &name, owner)?,
        true,
    )))
}

async fn list_personal(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    ExtraQuery(q): ExtraQuery<ListQuery>,
) -> Result<Json<ListSecretsResponse>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    let secrets = s
        .storage
        .list_personal_secrets(&project, &env, &path, owner)?
        .into_iter()
        .map(|x| to_dto(x, true))
        .collect();
    Ok(Json(ListSecretsResponse { secrets }))
}

async fn destroy_personal(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<StatusCode, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    s.storage.delete_personal_secret(&project, &env, &path, &name, owner, Some(owner))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore_personal(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
    Json(req): Json<RestoreVersionRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = require_identity(&identity)?;
    let path = FolderPath::parse(&q.path)?;
    s.storage.restore_personal_version(
        &project, &env, &path, &name, req.version, req.comment.as_deref(), owner, Some(owner),
    )?;
    let full = s.storage.get_personal_secret(&project, &env, &path, &name, owner)?;
    Ok(Json(to_dto(full, true)))
}
```

Confirm `RestoreVersionRequest`, `PutSecretRequest`, `ListSecretsResponse`, `GetQuery`, `ListQuery` are already imported/defined in this file (they are — used by the shared handlers). `Identity` is already imported (1.D2). `axum::Extension` may need adding to the `use axum::{...}` block.

- [ ] **Step 3: Add the `&resolve=true` flag to the shared GET**

Find `GetQuery` (the deserializer for the shared `get_one` handler's query). Add a `resolve` field:

```rust
#[derive(Deserialize)]
struct GetQuery {
    path: String,
    #[serde(default)]
    include_tags: bool,
    #[serde(default)]
    include_imports: bool,
    #[serde(default)]
    resolve: bool,
}
```

(Match the existing `GetQuery` field set; add only `resolve` with `#[serde(default)]`.)

Update `get_one` to branch on `resolve`:

```rust
async fn get_one(
    State(s): State<AppState>,
    identity: Option<axum::Extension<Identity>>,
    Path((project, env, name)): Path<(String, String, String)>,
    Query(q): Query<GetQuery>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let path = FolderPath::parse(&q.path)?;
    if q.resolve {
        let viewer = identity.as_ref().map(|e| e.0.id.as_str());
        let (sec, is_personal) = s.storage.get_secret_resolved(&project, &env, &path, &name, viewer)?;
        return Ok(Json(to_dto(sec, is_personal)));
    }
    Ok(Json(to_dto(
        s.storage.get_secret(&project, &env, &path, &name, q.include_tags, q.include_imports)?,
        false,
    )))
}
```

`get_one` previously had no `identity` extractor — add `identity: Option<axum::Extension<Identity>>` after `State`. This is harmless for the non-resolve path (it's ignored).

- [ ] **Step 4: Register the routes**

In `pub fn router()`, add three route lines (the personal-secrets collection, item, and restore):

```rust
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets",
            put(put_personal).get(list_personal),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets/{name}",
            get(get_personal).delete(destroy_personal),
        )
        .route(
            "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore",
            post(restore_personal),
        )
```

- [ ] **Step 5: Build + run**

```bash
~/.cargo/bin/cargo build --workspace
~/.cargo/bin/cargo test -p cryptal-daemon
~/.cargo/bin/cargo test -p cryptal-client
```

Expected: workspace builds clean (Task 2's gap now closed); existing daemon + client tests pass (shared behaviour unchanged; the new `is_personal: false` is serialized but ignored by existing assertions).

- [ ] **Step 6: Commit**

```bash
git add crates/cryptal-daemon/src/secrets.rs
git commit -m "feat(daemon): personal-secret routes + resolved GET + TCP-only guard"
```

---

## Task 8: Client (Rust) — personal methods + `get_secret_resolved` + e2e

**Files:**
- Modify: `crates/cryptal-client/src/lib.rs`
- Create: `crates/cryptal-client/tests/e2e_tcp_personal.rs`

- [ ] **Step 1: Add client methods**

In `crates/cryptal-client/src/lib.rs`, find the existing secret methods (e.g. `put_secret`, `get_secret`). Add the personal methods + resolver alongside them. They reuse the existing request DTOs (`PutSecretRequest`, `RestoreVersionRequest`) and response types (`SecretWithValueDto`, `ListSecretsResponse`):

```rust
    pub async fn put_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        let body = PutSecretRequest {
            path: path.to_string(),
            name: name.to_string(),
            value: value.to_string(),
            comment: comment.map(|s| s.to_string()),
        };
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/environments/{env}/personal-secrets"),
            &body,
        )
        .await
    }

    pub async fn get_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets/{name}?path={}",
                urlencoding::encode(path)
            ),
        )
        .await
    }

    pub async fn list_personal_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
    ) -> Result<ListSecretsResponse> {
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets?path={}",
                urlencoding::encode(path)
            ),
        )
        .await
    }

    pub async fn delete_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<()> {
        self.send_no_content(
            Method::DELETE,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets/{name}?path={}",
                urlencoding::encode(path)
            ),
        )
        .await
    }

    pub async fn restore_personal_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        let body = RestoreVersionRequest {
            version,
            comment: comment.map(|s| s.to_string()),
        };
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore?path={}",
                urlencoding::encode(path)
            ),
            &body,
        )
        .await
    }

    /// Resolved read: personal-shadows-shared for the authenticated identity.
    pub async fn get_secret_resolved(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={}&resolve=true",
                urlencoding::encode(path)
            ),
        )
        .await
    }
```

**Reconcile with the actual client helpers:** the method names `send_json`, `send_empty`, `send_no_content` are illustrative — match whatever the existing `get_secret` / `delete_secret` / `put_secret` use in this file (e.g. the existing `delete_secret` shows the DELETE helper name; `put_secret` shows the JSON-body helper; `get_secret` shows the GET helper). Read those three first and mirror exactly. Likewise confirm the exact field set of `PutSecretRequest` / `RestoreVersionRequest` and the query-encoding pattern (the existing `get_secret` shows how `path` is encoded into the query string).

- [ ] **Step 2: Write the e2e test**

Create `crates/cryptal-client/tests/e2e_tcp_personal.rs`. Mirror the scaffolding in `crates/cryptal-client/tests/e2e_tcp_personal.rs`'s sibling `e2e_tcp_audit_trail.rs` / `e2e_tcp_actor.rs` (free_port, wait_tcp_listening, wait_socket, gen_cert via rcgen). Then:

```rust
#[tokio::test]
async fn personal_secret_shadows_shared_over_tcp() {
    // ... spawn daemon with --listen-tcp + cert (copy the scaffolding helpers
    //     from e2e_tcp_audit_trail.rs verbatim: free_port, wait_socket,
    //     wait_tcp_listening, gen_cert) ...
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

    // UDS: set up project/folder + shared secret + two identities + tokens.
    let uds = Client::unix(&sock);
    uds.create_project("myapp", "My App").await.unwrap();
    uds.create_folder("myapp", "dev", "/", "db").await.unwrap();
    uds.put_secret("myapp", "dev", "/db", "host", "shared-val", None).await.unwrap();
    let a = uds.create_identity("alice", "user").await.unwrap();
    let b = uds.create_identity("bob", "user").await.unwrap();
    let a_tok = uds.mint_token(&a.id, &["*:*:*".to_string()], None).await.unwrap();
    let b_tok = uds.mint_token(&b.id, &["*:*:*".to_string()], None).await.unwrap();

    // Alice (TCP): set personal override, resolved read returns it.
    let alice = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&a_tok.token).trust_cert_file(&cert_path).unwrap().build().unwrap();
    alice.put_personal_secret("myapp", "dev", "/db", "host", "alice-val", None).await.unwrap();
    let r = alice.get_secret_resolved("myapp", "dev", "/db", "host").await.unwrap();
    assert_eq!(r.value, "alice-val");
    assert!(r.is_personal);

    // Bob (TCP): no override → resolved read returns shared.
    let bob = Client::tcp(&format!("https://127.0.0.1:{port}"))
        .token(&b_tok.token).trust_cert_file(&cert_path).unwrap().build().unwrap();
    let rb = bob.get_secret_resolved("myapp", "dev", "/db", "host").await.unwrap();
    assert_eq!(rb.value, "shared-val");
    assert!(!rb.is_personal);

    // UDS: personal op → 400.
    let err = uds.put_personal_secret("myapp", "dev", "/db", "host", "x", None).await.unwrap_err();
    match err {
        cryptal_client::ClientError::Api { status, .. } => assert_eq!(status, 400),
        other => panic!("expected 400, got {other:?}"),
    }

    // Alice deletes her override → resolved read falls back to shared.
    alice.delete_personal_secret("myapp", "dev", "/db", "host").await.unwrap();
    let r2 = alice.get_secret_resolved("myapp", "dev", "/db", "host").await.unwrap();
    assert_eq!(r2.value, "shared-val");
    assert!(!r2.is_personal);

    // Audit: personal_secret:put attributed to alice; no plaintext leak.
    let c = rusqlite::Connection::open(data_dir.join("cryptal.db")).unwrap();
    let alice_puts: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action='personal_secret:put' AND actor_id=?1",
        rusqlite::params![&a.id], |r| r.get(0)).unwrap();
    assert!(alice_puts >= 1);
    let leaks: i64 = c.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE metadata_json LIKE '%alice-val%'",
        [], |r| r.get(0)).unwrap();
    assert_eq!(leaks, 0);

    child.kill().ok();
    let _ = child.wait();
}
```

Copy the helper fns (`free_port`, `wait_socket`, `wait_tcp_listening`, `gen_cert`) verbatim from `e2e_tcp_audit_trail.rs` into this file (the duplication-across-integration-test-files convention is already established). Add `use` lines to match that file's imports.

- [ ] **Step 3: Run the e2e + full client suite**

```bash
~/.cargo/bin/cargo test -p cryptal-client --test e2e_tcp_personal
~/.cargo/bin/cargo test -p cryptal-client
```

Expected: ALL PASS. If a client method signature drifted (e.g. `mint_token` arity), adjust the test to match the real API.

- [ ] **Step 4: Commit**

```bash
git add crates/cryptal-client/src/lib.rs crates/cryptal-client/tests/e2e_tcp_personal.rs
git commit -m "feat(client): personal-secret methods + get_secret_resolved + e2e"
```

---

## Task 9: Python SDK — `PersonalSecretsAPI` + `secrets.get(resolve=...)` + pytest

**Files:**
- Modify: `crates/cryptal-py/src/lib.rs`
- Modify: `python/cryptal/__init__.py`
- Create: `tests/python/test_personal_secrets_e2e.py`

- [ ] **Step 1: Add native PyO3 methods**

In `crates/cryptal-py/src/lib.rs`, find the existing secret methods (`put_secret`, `get_secret`, `delete_secret`, `restore_secret_version` — match the real names). Add native wrappers mirroring them for personal + the resolver. Each follows the existing block-on pattern. Example for two of them:

```rust
    fn put_personal_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> PyResult<PyObject> {
        let dto = self
            .rt
            .block_on(self.inner.put_personal_secret(project, env, path, name, value, comment))
            .map_err(map_err)?;
        Ok(secret_value_dto_to_dict(py, &dto))
    }

    fn get_secret_resolved(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<PyObject> {
        let dto = self
            .rt
            .block_on(self.inner.get_secret_resolved(project, env, path, name))
            .map_err(map_err)?;
        Ok(secret_value_dto_to_dict(py, &dto))
    }
```

Add `get_personal_secret`, `list_personal_secrets`, `delete_personal_secret`, `restore_personal_version` the same way. **Match the existing methods' exact shape** — read `put_secret` / `get_secret` / `list_secrets` / `delete_secret` / `restore_secret_version` in this file first (runtime field name `self.rt` vs `self.runtime`, the `map_err` helper, the dict-builder name `secret_value_dto_to_dict`, and how a `Vec<SecretWithValueDto>` is turned into a Python list). Reconcile signatures (e.g. the daemon list returns `ListSecretsResponse { secrets: Vec<...> }` — the native list method should return the Python list of dicts, mirroring the existing `list_secrets`).

Update `secret_value_dto_to_dict` to set the new `is_personal` key:

```rust
    dict.set_item("is_personal", dto.is_personal)?;
```

- [ ] **Step 2: Add the Python `PersonalSecretsAPI` + `resolve` kwarg**

In `python/cryptal/__init__.py`, add a `PersonalSecretsAPI` mirroring the existing `SecretsAPI` (keyword-only args, dict returns):

```python
class PersonalSecretsAPI:
    def __init__(self, native):
        self._native = native

    def put(self, project, env, *, path, name, value, comment=None):
        return self._native.put_personal_secret(project, env, path, name, value, comment)

    def get(self, project, env, *, path, name):
        return self._native.get_personal_secret(project, env, path, name)

    def list(self, project, env, *, path):
        return self._native.list_personal_secrets(project, env, path)

    def delete(self, project, env, *, path, name):
        return self._native.delete_personal_secret(project, env, path, name)

    def restore(self, project, env, *, path, name, version, comment=None):
        return self._native.restore_personal_version(project, env, path, name, version, comment)
```

Match the calling convention of the existing `SecretsAPI` (positional `project, env` vs keyword — mirror exactly what `SecretsAPI` does in this file).

Attach it in `Client.__init__` next to `self.secrets = SecretsAPI(...)`:

```python
        self.personal_secrets = PersonalSecretsAPI(self._native)
```

Add the `resolve` kwarg to `SecretsAPI.get`:

```python
    def get(self, project, env, *, path, name, include_tags=False, include_imports=False, resolve=False):
        if resolve:
            return self._native.get_secret_resolved(project, env, path, name)
        return self._native.get_secret(project, env, path, name, include_tags, include_imports)
```

Match the existing `SecretsAPI.get` signature exactly and only add the `resolve` branch.

- [ ] **Step 3: Write the pytest**

Create `tests/python/test_personal_secrets_e2e.py`. Use the existing TCP-fixture pattern from `tests/python/test_tcp_e2e.py` (it mints a root token + builds a TCP client). Mirror that fixture; then:

```python
def test_personal_secret_crud_and_resolve(tcp_client_factory):
    # tcp_client_factory: reuse the helper from test_tcp_e2e.py that returns
    # (uds_client, tcp_client_for_token, identity_id). If the existing fixture
    # differs, adapt to its actual shape.
    uds, make_tcp, _root = tcp_client_factory

    uds.projects.create(slug="myapp", name="My App")
    uds.folders.create("myapp", "dev", path="/", name="db")
    uds.secrets.put("myapp", "dev", path="/db", name="host", value="shared-val")
    ident = uds.identities.create(name="alice", kind="user")
    tok = uds.tokens.mint(identity_id=ident["id"], scopes=["*:*:*"])
    alice = make_tcp(tok["token"])

    # Personal CRUD.
    alice.personal_secrets.put("myapp", "dev", path="/db", name="host", value="alice-val")
    got = alice.personal_secrets.get("myapp", "dev", path="/db", name="host")
    assert got["value"] == "alice-val"

    # Resolved read returns the personal override.
    r = alice.secrets.get("myapp", "dev", path="/db", name="host", resolve=True)
    assert r["value"] == "alice-val"
    assert r["is_personal"] is True

    # Delete → resolved falls back to shared.
    alice.personal_secrets.delete("myapp", "dev", path="/db", name="host")
    r2 = alice.secrets.get("myapp", "dev", path="/db", name="host", resolve=True)
    assert r2["value"] == "shared-val"
    assert r2["is_personal"] is False


def test_personal_secret_over_uds_raises(tcp_client_factory):
    uds, _make_tcp, _root = tcp_client_factory
    uds.projects.create(slug="myapp2", name="My App 2")
    uds.folders.create("myapp2", "dev", path="/", name="db")
    import pytest
    with pytest.raises(ValueError):
        uds.personal_secrets.put("myapp2", "dev", path="/db", name="host", value="x")
```

**Adapt to the real fixture.** Read `tests/python/test_tcp_e2e.py` first — match its fixture name/shape (how it spawns the daemon, mints the root token, builds the TCP client, and the exact method names like `tokens.mint(identity_id=..., scopes=...)` vs positional). The two test bodies above are the intent; wire them to the actual fixture/API.

- [ ] **Step 4: Build + run pytest**

```bash
~/.cargo/bin/cargo build --release -p cryptal-daemon
ditto target/release/cryptal-daemon python/cryptal/bin/cryptal-daemon
source /Users/wassim/My_Projects/cryptal/.venv/bin/activate
cd /Users/wassim/My_Projects/cryptal
maturin develop --quiet
python -m pytest tests/python/test_personal_secrets_e2e.py -v 2>&1 | tail -20
```

Expected: PASS. Then the full suite:

```bash
python -m pytest tests/python -v 2>&1 | tail -10
```

Expected: ALL PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/cryptal-py/src/lib.rs python/cryptal/__init__.py tests/python/test_personal_secrets_e2e.py
git commit -m "feat(py): personal_secrets API + secrets.get(resolve=...) + pytest"
```

---

## Task 10: Workspace verification + phase review + tag

**Files:** none (verification only).

- [ ] **Step 1: cargo fmt --all**

```bash
~/.cargo/bin/cargo fmt --all
git status
```

If changes: `git add -u && git commit -m "chore: rustfmt across phase 1.D4"`. Else skip.

- [ ] **Step 2: cargo clippy --workspace --all-targets -- -D warnings**

```bash
~/.cargo/bin/cargo clippy --workspace --all-targets -- -D warnings 2>&1 | tail -30
```

Expected: clean. The new `put_personal_secret` (8 args) and `restore_personal_version` (8 args) carry `#[allow(clippy::too_many_arguments)]` already. If clippy flags new-code issues, fix and commit `fix(clippy): suppress phase 1.D4 warnings`. If pre-existing, note it, don't fix.

- [ ] **Step 3: Full Rust test suite**

```bash
~/.cargo/bin/cargo test --workspace 2>&1 | tail -30
```

Expected: ALL PASS except `cryptal-py` link stage (known PyO3 env limitation). Per-crate fallback if noisy:

```bash
~/.cargo/bin/cargo test -p cryptal-core
~/.cargo/bin/cargo test -p cryptal-proto
~/.cargo/bin/cargo test -p cryptal-daemon
~/.cargo/bin/cargo test -p cryptal-client
```

- [ ] **Step 4: Full Python pytest**

```bash
~/.cargo/bin/cargo build --release -p cryptal-daemon
ditto target/release/cryptal-daemon python/cryptal/bin/cryptal-daemon
source /Users/wassim/My_Projects/cryptal/.venv/bin/activate
cd /Users/wassim/My_Projects/cryptal
maturin develop --quiet
python -m pytest tests/python -v 2>&1 | tail -10
```

Expected: ALL PASS.

- [ ] **Step 5: Phase commit-by-commit review**

```bash
git log --oneline <merge-base>..HEAD
```

(`<merge-base>` = the commit `main` was at when `phase-1d4` branched.) For each implementation commit, `git show <sha> --stat` + skim. Spot-check:

- No leading-underscore file/identifier names.
- No `TODO`/`FIXME`/`XXX`/`dbg!()`/`println!()`/`eprintln!()` in production paths.
- No plaintext secret value in `personal_secret:*` audit metadata (verified by the e2e `LIKE '%alice-val%'` == 0 assertion + storage plaintext smoke).
- `Cargo.lock` unchanged (no new deps).
- `time` still 0.3.36, `url` still 2.4.1.
- Personal ops 400 over UDS (verified by e2e + pytest).
- Shared-secret behaviour unchanged (existing shared tests still green).
- `secret_personal_unique` + `secret_shared_unique` partial indexes present.

Report findings per commit.

- [ ] **Step 6: File follow-up issues**

```bash
gh issue create --label "enhancement,phase-2" --title "Personal overrides through folder imports" --body "1.D4 personal secrets do not propagate through the folder-import resolver graph. A personal override at a source folder isn't seen at an importing folder. Decide desired semantics + implement."
gh issue create --label "enhancement,phase-2" --title "Tags on personal secrets" --body "1.D4 cut tags for personal secrets. If per-identity override organization is wanted, add tag attach/detach for type='personal' rows."
```

Print the URLs.

- [ ] **Step 7: Tag**

```bash
git tag phase-1d4-done
git log --oneline -1 phase-1d4-done
```

---

## Spec ↔ Plan Coverage Map

| Spec section | Task(s) |
|---|---|
| §2 Architecture / file structure | Tasks 1–9 |
| §3 V006 migration + partial indexes | Task 1 |
| §4 `put_personal_secret`, `get_personal_secret` | Task 3 |
| §4 `list_personal_secrets`, `delete_personal_secret` | Task 4 |
| §4 `restore_personal_version` | Task 5 |
| §4 `get_secret_resolved` resolution algorithm | Task 6 |
| §4 shared methods exclude personal rows (`owner IS NULL`) | Task 3 |
| §4 crypto/AAD unchanged | Tasks 3,5 (reuse `aad_secret_value`) |
| §5 personal routes + TCP-only guard | Task 7 |
| §5 resolved GET `?resolve=true` | Task 7 |
| §5 DTO `is_personal` | Task 2 (field) + Task 7 (`to_dto`) |
| §6 Rust client methods + `get_secret_resolved` | Task 8 |
| §6 Python `personal_secrets` + `resolve` kwarg | Task 9 |
| §7 audit `personal_secret:*` events | Tasks 3,4,5 (per-method emission) |
| §7 migration test | Task 1 |
| §7 storage unit tests | Tasks 3,4,5,6 |
| §7 client e2e | Task 8 |
| §7 pytest | Task 9 |
| §7 no existing-test sweep | confirmed (shared signatures unchanged) |
| §8 deferred items (imports, tags) | Task 10 step 6 |

## Final Self-Review

- **Spec coverage:** every spec section maps to a task.
- **Placeholders:** none — concrete code or commands in every step.
- **Type consistency:** `owner_identity_id: &str` and `actor_id: Option<&str>` used uniformly across the six new methods. `get_secret_resolved -> Result<(SecretWithValue, bool)>` (tuple carrier) consistent between Task 6 (def) and Task 7 (daemon consumer). `PERSONAL_TYPE` const used in every personal query. `is_personal` DTO field (Task 2) consumed by `to_dto(s, is_personal)` (Task 7) and set in the dict-builder (Task 9).
- **Build continuity:** Task 2 adds the DTO field, which breaks the daemon's `to_dto` until Task 7. Flagged explicitly in Task 2's notes; Tasks 3–6 are `cryptal-core`-only and test green in isolation; Task 7 restores a green workspace. An engineer wanting continuous-green may hoist Task 7's `to_dto` signature change right after Task 2 — noted inline.
- **Cargo.lock:** no new deps. Should not change across any implementation commit.

---

## Execution Handoff

Plan complete and saved to `docs/2026-05-31-cryptal-phase-1d4-plan.md`. Two execution options:

1. **Subagent-Driven (recommended)** — fresh subagent per task, two-stage review per task, fast iteration.
2. **Inline Execution** — execute tasks in this session with checkpoints between batches.

Which approach?
