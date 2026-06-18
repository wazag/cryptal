# cryptal — Phase 1.C Design

> Builds on [Phase 1.A](2026-04-22-cryptal-design.md) and [Phase 1.B](2026-04-25-cryptal-phase-1b-design.md).
> Phase 1.C adds **secret version history** — list past versions, read a specific old version, and restore. Tags and folder imports split out to **1.C2** and **1.C3** respectively (original phasing bundled all three; split during 1.C brainstorm to keep PR review tractable).

---

## Goal

Make 1.B's "every put writes a `secret_version` row" addressable from the SDK so users can:

```python
import cryptal
c = cryptal.Client()
c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
c.secrets.put("myapp", "dev", path="/db", name="host", value="v2", comment="dns flip")
c.secrets.put("myapp", "dev", path="/db", name="host", value="v3")

versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
# [{'version': 3, 'created_at': ..., 'comment': None},
#  {'version': 2, 'created_at': ..., 'comment': 'dns flip'},
#  {'version': 1, 'created_at': ..., 'comment': None}]

old = c.secrets.get_version("myapp", "dev", path="/db", name="host", version=1)
# {'version': 1, 'value': 'v1', 'comment': None, ...}

# "oh I broke prod" — restore v1 as the new live version
c.secrets.restore("myapp", "dev", path="/db", name="host", version=1,
                  comment="reverting bad config push")
# returns the new live version dict (current_version=4, value='v1')
```

## In scope

- `put_secret` gains optional `comment` parameter; stored on the `secret_version` row.
- `list_versions(project, env, path, name)` returns version metadata only (no decrypted values, no AEAD work).
- `get_version(project, env, path, name, version)` returns a specific version with its decrypted value.
- `restore_version(project, env, path, name, version, comment?)` re-seals the old value as a new version and updates `secret.current_version`.
- Retention is unbounded — every put writes one row, kept forever. Pruning deferred.

## Out of scope (deferred)

| Feature | Defer to | Why |
|---|---|---|
| Version pruning (count/time bounds) | 1.E or later | local store, growth tolerable; YAGNI for 1.C |
| Delete a specific version | won't ship | breaks AAD/history integrity; users restore instead |
| Diff between versions | client-side concern | trivial in Python with two `get_version` calls |
| `actor_id` on version rows (who pushed?) | 1.D | needs identity / auth |
| Tags | 1.C2 | independent subsystem |
| Folder imports | 1.C3 | independent subsystem |

---

## 1. Architecture (delta from 1.B)

No new crates. No new schema migration. The V001 `secret_version` table already has the `comment` column we need. 1.B writes rows on every put; 1.C just adds the read + restore paths.

- `cryptal-core/src/storage/secrets.rs` extends with `list_versions`, `get_version`, `restore_version`. `put_secret` signature gains `comment: Option<&str>`.
- `cryptal-core/src/domain.rs` adds `SecretVersionMeta` (no value) + `SecretVersionWithValue` (with value, manual `Debug` redaction same pattern as `SecretWithValue`).
- `cryptal-proto/src/lib.rs` adds `SecretVersionMetaDto`, `SecretVersionWithValueDto`, `ListSecretVersionsResponse`, `RestoreVersionRequest`. `PutSecretRequest` gains optional `comment`.
- `cryptal-daemon/src/secrets.rs` adds three new sub-routes nested under the existing secrets path.
- `cryptal-client/src/lib.rs` extends with `list_versions_for_secret`, `get_secret_version`, `restore_secret_version`. `put_secret` signature gains `comment: Option<&str>`.
- `cryptal-py/src/lib.rs` extends `Client` PyO3 with three new methods + one new dict converter. `put_secret` gains `comment` kwarg.
- `python/cryptal/__init__.py` extends `SecretsAPI` with `list_versions`, `get_version`, `restore`. `put` gains `comment` kwarg.

The version comment lives on the `secret_version` row, not on the live `secret` row. The schema's `secret.comment` column stays unused (NULL).

---

## 2. Storage layer

### Signatures

```rust
impl Storage {
    // CHANGED:
    pub fn put_secret(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        value: &str,
        comment: Option<&str>,    // NEW: stored on secret_version row
    ) -> Result<Secret>;

    // NEW:
    pub fn list_versions(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
    ) -> Result<Vec<SecretVersionMeta>>;

    pub fn get_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
    ) -> Result<SecretVersionWithValue>;

    pub fn restore_version(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<Secret>;
}
```

### `list_versions`

One query, no decrypt:

```sql
SELECT id, version, created_at, comment
  FROM secret_version
 WHERE secret_id = ?
 ORDER BY version DESC
```

Returns `Vec<SecretVersionMeta { id, version, created_at, comment: Option<String> }>`. Fast and cheap — version metadata is non-sensitive.

### `get_version`

```sql
SELECT id, value_ct, value_nonce, comment, created_at
  FROM secret_version
 WHERE secret_id = ? AND version = ?
```

AAD reconstruction matches put: `aad_secret_value(secret_id, version)`. Decrypt with PDK from cache. UTF-8 fail → `CoreError::Crypto`. Missing version → `CoreError::NotFound("secret_version:{name}:v{n}")`.

### `restore_version(N, comment_opt)`

Single SQLite transaction:

1. Resolve `secret_id` from `(folder_id, name, type='shared')`. 404 if missing.
2. Load row N from `secret_version`. 404 if version doesn't exist.
3. Decrypt N's ciphertext with AAD `aad_secret_value(secret_id, N)`. Crypto error propagates.
4. Compute `new_version = current_max + 1` where `current_max = SELECT MAX(version) FROM secret_version WHERE secret_id = ?`. Monotone; never reuse a version number.
5. Re-seal plaintext with AAD `aad_secret_value(secret_id, new_version)`. **Why re-seal:** copying old ciphertext directly would store ciphertext sealed under AAD `vN` but tagged as `current_version = new_version`; next `get_secret` would decrypt with AAD `v{new_version}` and the AEAD verifier would reject it. Re-seal makes the new live row internally consistent.
6. Pick the version comment:
   - If user passed `comment`, use that.
   - Else default: `format!("restored from v{N}")`.
7. `INSERT secret_version (id, secret_id, version, value_ct, value_nonce, comment, created_at)` at `new_version`.
8. `UPDATE secret SET value_ct=?, value_nonce=?, current_version=new_version, updated_at=now`.
9. Return the resulting `Secret { current_version = new_version, ... }`.

All under `with_tx`. AEAD failure or DB error rolls back the transaction.

### PDK lookup

Same pattern as 1.B's get/put — `get_or_load(c, &kms, &project_id)` once per call, drops the conn lock before the next `with_tx`.

### Default comment encoding

`restore_version`'s auto-comment uses the form `"restored from v{N}"` exactly. Future consumers can pattern-match on this prefix if they want UI badges. Documented in the spec, not promised as a stable API contract.

---

## 3. Cryptography path

No new primitives, AAD constants, or key types. Reuses:

- `aad_secret_value(secret_id, version)` — same function used in 1.B put/get.
- `Aead256::new(&pdk)` per call — cheap (single AES key schedule).
- `PdkCache::get_or_load` — same cache, no eviction changes.

### Why this is safe

- **AAD binds to (secret_id, version):** old version `vN` decrypts only when its AAD says `vN`. Restore creates a NEW version row with NEW AAD, never reusing the old ciphertext under a new label. AEAD verification works correctly on subsequent gets.
- **No ciphertext re-use across versions:** every version row has its own nonce + ciphertext. Even if the plaintext is identical (restore copies the value), the nonce is fresh per put.
- **Version monotonicity:** `new_version = max + 1` survives concurrent restores: SQLite tx serialization + `secret_version.UNIQUE(secret_id, version)` prevent collisions. Concurrent restore attempts: one succeeds, the loser hits the unique constraint, mapped to a retriable Storage error. Acceptable for 1.C; rare in practice.

---

## 4. HTTP API

Three new routes, nested under existing `/secrets/{name}/...`. All under `/v1/projects/{project}/environments/{env}/`.

```
GET    /secrets/{name}/versions?path=/db
       → 200 {versions: [SecretVersionMetaDto, ...]}     -- newest first

GET    /secrets/{name}/versions/{n}?path=/db
       → 200 SecretVersionWithValueDto

POST   /secrets/{name}/restore?path=/db
       body: {version: int, comment?: string}
       → 200 SecretWithValueDto                          -- the new live row
```

`PUT /secrets` body extended:

```json
{"path": "/db", "name": "host", "value": "...", "comment": "rotation"}
```

`comment` defaults to `None` if absent (serde `#[serde(default)] Option<String>`). Old 1.B clients keep working.

### DTOs

```rust
struct SecretVersionMetaDto {
    pub id: String,
    pub version: i64,
    pub created_at: i64,
    pub comment: Option<String>,
}

struct SecretVersionWithValueDto {
    pub id: String,
    pub version: i64,
    pub value: String,             // manual Debug redaction
    pub comment: Option<String>,
    pub created_at: i64,
}

struct ListSecretVersionsResponse {
    pub versions: Vec<SecretVersionMetaDto>,
}

struct RestoreVersionRequest {
    pub version: i64,
    pub comment: Option<String>,
}
```

`SecretVersionWithValueDto` derives `Clone + Serialize + Deserialize + PartialEq + Eq` and implements `Debug` manually to print `<N bytes redacted>` for `value` — same pattern as the BUG #2 fix from 1.B review. Defensive from day 1.

### Error mapping

Reuses the existing `ApiError` → Problem+JSON layer. New variants of `CoreError::NotFound`:

| Variant | HTTP | `detail` |
|---|---|---|
| Secret missing | 404 | `"not found: secret:{path}/{name}"` |
| Version missing | 404 | `"not found: secret_version:{name}:v{n}"` |
| Bad path / bad version int | 400 | parse error |

`{n}` URL segment uses `axum::extract::Path<i64>` — non-numeric returns 400 automatically.

---

## 5. Python SDK

`SecretsAPI` extended:

```python
class SecretsAPI:
    def put(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        value: str,
        comment: str | None = None,   # NEW
    ) -> dict[str, Any]: ...

    def list_versions(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
    ) -> list[dict[str, Any]]: ...

    def get_version(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
    ) -> dict[str, Any]: ...

    def restore(
        self,
        project: str,
        env: str,
        *,
        path: str,
        name: str,
        version: int,
        comment: str | None = None,
    ) -> dict[str, Any]: ...
```

PyO3 layer (in `crates/cryptal-py/src/lib.rs`):
- `put_secret(..., comment: Option<&str>)` — signature change.
- `list_versions_for_secret(project, env, path, name) -> Vec<Py<PyDict>>`
- `get_secret_version(project, env, path, name, version) -> Py<PyDict>`
- `restore_secret_version(project, env, path, name, version, comment: Option<&str>) -> Py<PyDict>`
- New dict converter `version_meta_dto_to_dict` for the metadata-only list shape.

Error mapping unchanged: 404 → `KeyError`, 400 → `ValueError`, 5xx → `RuntimeError`.

---

## 6. Testing

### `cryptal-core` integration tests (extend `tests/secrets.rs`)

- `comment_on_put_persists_to_version_row` — put with `Some("rotation")`, verify version row has it.
- `list_versions_returns_desc_order` — put v1, v2, v3 → list returns [v3, v2, v1].
- `list_versions_excludes_other_secrets` — two secrets in same folder, list one, get only its versions.
- `get_version_decrypts_old_value` — put "v1", put "v2"; get_version(1) returns "v1".
- `get_version_missing_returns_not_found` — get_version(99) on existing secret → NotFound.
- `restore_version_creates_new_live_version` — restore v1 → current_version = max+1, value = v1's value.
- `restore_version_default_comment` — restore without comment → version row comment matches `^restored from v\d+$`.
- `restore_version_with_user_comment` — user comment overrides default.
- `restore_version_aad_binds_to_new_version` — after restore, `get_secret` works (proves AAD points at new version, not old).

### `cryptal-daemon` smoke (in T-final, curl)

- PUT secret twice → GET /versions returns 2 rows desc.
- GET /versions/1 returns v1's value.
- POST /restore → new SecretWithValueDto, current_version bumped.
- PUT with `comment` body → version row has comment.

### `cryptal-client` Rust E2E (`tests/e2e_versions.rs`)

One test, full lifecycle: spawn daemon, put 3 times, list (3 rows desc), get_version(1) matches, restore(1) → current_version=4, restored value matches v1.

### Python E2E (`tests/python/test_versions_e2e.py`)

5 tests:
- `test_put_with_comment_stored_on_version`
- `test_list_versions_desc_order`
- `test_get_old_version`
- `test_restore_old_version`
- `test_get_nonexistent_version_keyerror`

### Acceptance gate (T-final)

```bash
~/.cargo/bin/cargo test --workspace --exclude cryptal-py
~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings
~/.cargo/bin/cargo fmt --check
./scripts/bundle-daemon.sh && maturin develop --release && pytest tests/python -v
git tag phase-1c-done
```

Full PR commit-by-commit review pass before opening PR (per project rule from 1.B review).

---

## Risks

- **Race on concurrent `restore` calls for the same secret.** Two parallel restores both compute `max + 1` then INSERT → second hits `UNIQUE(secret_id, version)` constraint, returns `Storage(...)` error → caller retries. Acceptable. Could tighten with `INSERT ... RETURNING` + SAVEPOINT but YAGNI.
- **Restoring a very old version after schema rotation.** No schema rotation in 1.C, but when version pruning lands (1.E?), we need to decide: restore deleted version → 410 Gone? Defer the decision.
- **Default comment string `"restored from v{N}"` is a soft contract.** Documented but not promised stable. UI consumers should treat the prefix as advisory.
- **Comment column is not encrypted.** It's user-supplied free text and could leak intent (e.g. `"rotating compromised cred"`). Documented as caveat. The value itself remains encrypted; comments are metadata. If users want secret comments, they put them in the value.

---

## License

Same as 1.A — MIT OR Apache-2.0.
