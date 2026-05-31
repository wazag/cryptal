# Cryptal Phase 1.D4 — Personal Secrets (Design)

**Date:** 2026-05-31
**Issue:** [#5](https://github.com/wazag/cryptal/issues/5)
**Status:** Approved
**Predecessor:** Phase 1.D3 (audit log writes, PR #38 merged)
**Successors:** #26 (AI-agent-safe secrets), 1.E packaging cluster (#10–#13), 2.x.

---

## 1. Goal

Per-identity personal overrides of shared secrets (the Infisical model). A shared secret `DB_URL` at `/prod` can be shadowed by each identity's own personal value. On a resolved fetch, an authenticated identity sees their personal override if set, else falls back to the shared value.

After 1.D4:

- An authenticated identity can create / get / list / delete / version-restore their personal override of any secret name.
- A resolved read (`?resolve=true` on the existing secret GET) returns personal-shadows-shared for the requesting identity.
- Personal secrets are TCP-only (they require an authenticated identity). Over UDS, personal-secret operations return 400.
- Personal mutations emit audit events. Personal secret values never appear in audit metadata.

**Out of scope:**
- Tags on personal secrets (tagging is a shared-secret organizational concept).
- Personal overrides propagating through folder imports (file as follow-up if needed).
- Personal-secret audit query endpoint (covered by deferred #34).
- Personal-secret management over UDS / on behalf of another identity.

---

## 2. Architecture (delta from 1.D3)

Personal secrets live in the same `secret` table, discriminated by `type` (`shared` / `personal`) plus a new `owner_identity_id` column. Same project DEK, same `secret_version` versioning machinery, same AAD scheme.

| File | Change |
|---|---|
| `cryptal-core/migrations/V006__personal_secrets.sql` | new — add `owner_identity_id TEXT NULL REFERENCES identity(id) ON DELETE CASCADE`; rebuild `secret` to drop the table-level `UNIQUE(folder_id,name,type)` and replace it with two partial unique indexes. |
| `cryptal-core/src/storage/secrets.rs` | new methods: `put_personal_secret`, `get_personal_secret`, `list_personal_secrets`, `delete_personal_secret`, `restore_personal_version`, `get_secret_resolved`. Existing shared methods gain an explicit `AND owner_identity_id IS NULL` filter (no signature change). |
| `cryptal-proto/src/lib.rs` | `SecretWithValueDto` gains `#[serde(default)] is_personal: bool`. |
| `cryptal-daemon/src/secrets.rs` | new personal-secret routes (TCP-only guard via `Option<Extension<Identity>>`); existing shared GET gains `&resolve=true`. |
| `cryptal-daemon/src/main.rs` | merge the new routes (fold into the existing secrets router). |
| `cryptal-client/src/lib.rs` | personal-secret methods + `get_secret_resolved`. |
| `cryptal-py/src/lib.rs` + `python/cryptal/__init__.py` | `client.personal_secrets.*` API + `secrets.get(..., resolve=True)`. |

**TCP-only:** personal-secret operations require an authenticated identity. Over UDS → 400 (`CoreError::Invalid → 400`, no new error variant). Shared-secret behaviour over UDS unchanged.

**Versioning:** personal secrets get full version history — `secret_version` keys on `secret_id`, so personal rows (each a distinct ULID) version exactly like shared.

**No tags** on personal secrets.

**Audit:** personal mutations emit `personal_secret:put` / `:delete` / `:restore` via the 1.D3 `record_event` helper.

**No new dependencies.**

---

## 3. V006 migration

`secret` has a table-level `UNIQUE(folder_id, name, type)`. SQLite can't `DROP CONSTRAINT`, so rebuild — same pattern as V004, bracketed with `PRAGMA foreign_keys = OFF/ON` because `secret_version` and `secret_tag` reference `secret(id) ON DELETE CASCADE`.

```sql
PRAGMA foreign_keys = OFF;

-- 1. Rebuild secret: add owner_identity_id, drop the table-level UNIQUE.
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

-- 2. Partial unique indexes replace the old table-level UNIQUE.
CREATE UNIQUE INDEX secret_shared_unique
  ON secret (folder_id, name) WHERE type = 'shared';
CREATE UNIQUE INDEX secret_personal_unique
  ON secret (folder_id, name, owner_identity_id) WHERE type = 'personal';

PRAGMA foreign_keys = ON;
```

**Why partial indexes:** a single `UNIQUE(folder_id, name, type, owner_identity_id)` would fail because SQLite treats NULLs as distinct — multiple all-NULL-owner shared rows for the same (folder, name) would be allowed, breaking shared uniqueness. The two partial indexes give exact semantics: one shared per (folder, name); one personal per (folder, name, owner).

**Data migration:** existing rows are all `type='shared'`, owner NULL. No-op in practice; the `SELECT` is exhaustive for correctness.

**Cascade:** personal secrets auto-delete when their owning identity is deleted (`owner_identity_id ... ON DELETE CASCADE`). Shared rows (owner NULL) unaffected.

Migration test (`tests/migrations_v006.rs`):
- `secret.owner_identity_id` present + nullable.
- Both partial unique indexes exist (`sqlite_master WHERE type='index'`).
- Two shared rows same (folder, name) → fail; two personal rows same (folder, name) different owner → ok; same owner → fail; personal + shared same (folder, name) → ok.

---

## 4. Storage API

`owner_identity_id` keys the personal row; `actor_id` is the audit actor. For personal secrets both are the authenticated identity, passed as the same value but kept as distinct params so row-key and audit concerns stay separate.

```rust
impl Storage {
    pub fn put_personal_secret(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        name: &str, value: &str, comment: Option<&str>,
        owner_identity_id: &str, actor_id: Option<&str>,
    ) -> Result<Secret>;

    pub fn get_personal_secret(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        name: &str, owner_identity_id: &str,
    ) -> Result<SecretWithValue>;

    pub fn list_personal_secrets(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        owner_identity_id: &str,
    ) -> Result<Vec<SecretWithValue>>;

    pub fn delete_personal_secret(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        name: &str, owner_identity_id: &str, actor_id: Option<&str>,
    ) -> Result<()>;

    pub fn restore_personal_version(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        name: &str, version: i64, comment: Option<&str>,
        owner_identity_id: &str, actor_id: Option<&str>,
    ) -> Result<Secret>;

    /// Personal-shadows-shared resolver. viewer=Some(id) with a personal
    /// override → personal (is_personal=true); else shared
    /// (is_personal=false). viewer=None → shared only.
    pub fn get_secret_resolved(
        &self, project_slug: &str, env_slug: &str, path: &FolderPath,
        name: &str, viewer_identity_id: Option<&str>,
    ) -> Result<SecretWithValue>;
}
```

### Resolution algorithm (`get_secret_resolved`)

1. If `viewer_identity_id` is `Some(id)`: look up `type='personal' AND owner_identity_id=id AND folder+name`. Found → decrypt + return with `is_personal=true`.
2. Else (no personal row, or viewer `None`) → fall through to the shared row (`type='shared'`). Return with `is_personal=false`.
3. Neither → `NotFound`.

### Crypto / AAD

Personal secrets encrypt with the project DEK and the existing `aad_secret_value(secret_id, version)` binding. Each personal row has its own ULID `secret_id`, so its AAD is naturally distinct from the shared secret's. No crypto change.

### Existing shared methods

Add `AND owner_identity_id IS NULL` to the WHERE clauses of `put_secret`, `get_secret`, `delete_secret`, `restore_version`, `list_secrets` where they currently filter only `type='shared'`. No public signature change → no call-site sweep.

### Validation

`owner_identity_id` must reference an existing identity — enforced by the FK at INSERT, surfaced as `Invalid("identity not found")` (mapped like existing FK-violation handling).

### Why a separate `restore_personal_version`

The existing `restore_version` resolves its target by `(folder, name, type='shared')`. Threading an optional owner through it would muddy the common shared path. A focused sibling keeps each query unambiguous; both may share a private re-seal helper internally.

---

## 5. HTTP API + daemon handlers

### New routes (all under `Domain::Secrets` for capability checks)

| Method | Path | Cap (verb default) |
|---|---|---|
| `PUT` | `/v1/projects/{p}/environments/{e}/personal-secrets` | `secrets:*:write` |
| `GET` | `/v1/projects/{p}/environments/{e}/personal-secrets/{name}?path=` | `secrets:*:read` |
| `GET` | `/v1/projects/{p}/environments/{e}/personal-secrets?path=` | `secrets:*:read` |
| `DELETE` | `/v1/projects/{p}/environments/{e}/personal-secrets/{name}?path=` | `secrets:*:delete` |
| `POST` | `/v1/projects/{p}/environments/{e}/personal-secrets/{name}/restore?path=` | `secrets:*:write` |

Path-prefix inference (1.D5) maps `/personal-secrets` to `Domain::Secrets`; method→action defaults cover all five. No explicit `require_cap` annotations needed (none deviate from verb defaults).

### TCP-only guard

Every personal handler extracts `Option<Extension<Identity>>` and derives the owner:

```rust
async fn put_personal(
    State(s): State<AppState>,
    identity: Option<Extension<Identity>>,
    Path((project, env)): Path<(String, String)>,
    Json(req): Json<PutSecretRequest>,
) -> Result<Json<SecretWithValueDto>, ApiError> {
    let owner = identity
        .as_ref()
        .map(|e| e.0.id.as_str())
        .ok_or_else(|| CoreError::Invalid(
            "personal secrets require an authenticated identity".into()))?;
    let path = FolderPath::parse(&req.path)?;
    s.storage.put_personal_secret(
        &project, &env, &path, &req.name, &req.value,
        req.comment.as_deref(), owner, Some(owner),
    )?;
    let full = s.storage.get_personal_secret(&project, &env, &path, &req.name, owner)?;
    Ok(Json(to_dto(full)))
}
```

UDS → `identity` is `None` → `CoreError::Invalid` → **400**. No new `ApiError` variant. Owner and audit actor are both the authenticated identity.

### Resolved read on the existing shared GET

`GET /v1/.../secrets/{name}` gains an optional `&resolve=true`:
- `resolve=true` + authenticated identity → `get_secret_resolved(viewer=Some(id))` → personal-shadows-shared.
- `resolve=true` + no identity (UDS) → resolver with `viewer=None` → returns shared (no error).
- `resolve` absent/false → unchanged shared-only `get_secret`.

The dedicated `/personal-secrets/{name}` GET is the explicit "my override only, 404 if none" path; the resolved GET is "effective value for who I am."

### DTO

Reuse `SecretWithValueDto` with `#[serde(default)] is_personal: bool`. On the resolved GET, tells the caller whether they got their override or the shared fallback. Default `false` preserves backward-compat.

### main.rs

Fold the new routes into the existing `secrets::router()` — they share the secrets module + DTO.

---

## 6. Client + Python SDK

### `cryptal-client` (Rust)

```rust
impl Client {
    pub async fn put_personal_secret(&self, project, env, path, name, value, comment: Option<&str>) -> Result<SecretWithValueDto>;
    pub async fn get_personal_secret(&self, project, env, path, name) -> Result<SecretWithValueDto>;
    pub async fn list_personal_secrets(&self, project, env, path) -> Result<ListSecretsResponse>;
    pub async fn delete_personal_secret(&self, project, env, path, name) -> Result<()>;
    pub async fn restore_personal_version(&self, project, env, path, name, version, comment: Option<&str>) -> Result<SecretWithValueDto>;
    pub async fn get_secret_resolved(&self, project, env, path, name) -> Result<SecretWithValueDto>;
}
```

Personal methods send no `identity_id` on the wire — the daemon derives the owner from the bearer token. Only meaningful on a TCP client with a token; on a UDS client they return `ClientError::Api { status: 400, .. }`. Doc comments say so. `get_secret_resolved` hits the existing secret GET with `&resolve=true`.

### Python SDK

New namespaced API `client.personal_secrets`:

```python
client.personal_secrets.put(project, env, path="/db", name="host", value="my-override", comment=None)
client.personal_secrets.get(project, env, path="/db", name="host")        # 404 if no override
client.personal_secrets.list(project, env, path="/db")
client.personal_secrets.delete(project, env, path="/db", name="host")
client.personal_secrets.restore(project, env, path="/db", name="host", version=2, comment=None)

client.secrets.get(project, env, path="/db", name="host", resolve=True)   # personal-shadows-shared
```

`PersonalSecretsAPI` mirrors `SecretsAPI` (keyword-only args, dict returns), attached in `Client.__init__`. `SecretsAPI.get` gains `resolve: bool = False` → native `get_secret_resolved` when true. PyO3 native `Client` gains matching methods + dict converters (reuse `secret_value_dto_to_dict`, add `is_personal`). Error mapping unchanged: a UDS Python client calling `personal_secrets.put` gets 400 → `ValueError`; insufficient TCP scope → `PermissionError`.

---

## 7. Audit + testing

### Audit (reuses 1.D3 `record_event`)

```text
personal_secret:put       {"version": <new-version>}
personal_secret:delete    {}
personal_secret:restore   {"restored_from": <old>, "new_version": <new>}
```

- `resource_path`: `projects/<p>/environments/<e>/personal-secrets<path>/<name>`.
- `project_id` + `environment_id`: populated.
- `actor_id`: the owning/authenticated identity.
- **Plaintext discipline:** metadata carries only version numbers, never the value.

### Storage unit tests

`tests/migrations_v006.rs`: columns + both partial indexes + uniqueness behaviour (shared dup fails, personal-different-owner ok, personal-same-owner fails, personal+shared coexist).

`tests/secrets.rs` (personal additions):
- `put_personal_then_get_personal_round_trip`.
- `put_personal_bumps_version`.
- `restore_personal_version`.
- `get_personal_404_when_no_override`.
- `resolved_returns_personal_when_override_exists`.
- `resolved_falls_back_to_shared_when_no_override`.
- `resolved_viewer_none_returns_shared`.
- `personal_and_shared_coexist_same_name` (independent values, same folder+name).
- `two_identities_independent_overrides`.
- `delete_identity_cascades_personal_secrets`.
- `put_personal_records_audit_event` + delete + restore audit + plaintext-leak smoke (`!metadata.contains(value)`).
- `put_personal_unknown_identity_rejected` (FK → `Invalid`).

### Client e2e (`cryptal-client/tests/e2e_tcp_personal.rs`, new)

- Daemon `--listen-tcp` + cert. Mint token for identity A.
- TCP (A): put shared `host=shared-val`; put personal `host=A-override`; `get_secret_resolved` → `A-override`, `is_personal=true`.
- Mint token for identity B; TCP (B): `get_secret_resolved` for `host` → `shared-val`, `is_personal=false`.
- UDS: `put_personal_secret` → 400.
- TCP (A): `delete_personal_secret` → resolved now returns `shared-val`.
- Audit: `personal_secret:put` rows attributed to A; no plaintext (`metadata_json LIKE '%A-override%'` count = 0).

### Python pytest (`tests/python/test_personal_secrets_e2e.py`, new)

- TCP fixture (mint root token): `personal_secrets.put/get/list/delete/restore` round-trips.
- `secrets.get(..., resolve=True)` returns personal override; after delete, returns shared.
- UDS client `personal_secrets.put` → `ValueError` (400).

### Existing-test sweep

None. Shared methods' public signatures are untouched (internal WHERE-clause change only).

### Not tested / out of scope

- Personal secret tags (cut).
- Personal overrides through folder imports (follow-up).
- `GET /v1/audit` for personal events (deferred #34).

---

## 8. Deferred items

| Item | Tracking |
|---|---|
| Personal overrides propagating through folder imports | new issue (file at impl time) |
| Personal secret tags | new issue (file at impl time) |
| AI-agent-safe secrets (handle / materialize / redaction) | #26 |
| `GET /v1/audit` query endpoint | #34 |
