# cryptal — Phase 1.B Design

> Builds on [Phase 1.A vertical skeleton](2026-04-22-cryptal-design.md) and the
> shipped vertical-slice plan (`2026-04-22-cryptal-phase-1a-vertical-skeleton-plan.md`).
> Phase 1.A only covered Project CRUD. Phase 1.B adds **environments**,
> **folders** (full tree), and **secret values** (encrypted, versioned-from-day-1).

---

## Goal

Make cryptal usable as a real-but-minimal secrets store. After 1.B you can:

```python
import cryptal
c = cryptal.Client()
proj = c.projects.create("myapp", "My App")           # auto-creates dev/staging/prod
c.folders.create("myapp", "dev", path="/", name="db")
c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
c.secrets.get("myapp", "dev", path="/db", name="host")
# {'name': 'host', 'value': 'localhost', 'version': 1, ...}
c.secrets.list("myapp", "dev", path="/", recursive=True)
# [{'path': '/db', 'name': 'host', 'value': 'localhost', 'version': 1, ...}]
```

## In scope

- **Environment CRUD** + auto-create `dev`/`staging`/`prod` on project create
- **Folder CRUD** with full tree (create/list/rename/move/delete, recursive cascade)
- **Secret CRUD** (`put` upsert / `get` / `list` with `recursive` flag / `delete`)
- **Versioning rows written on every put** — `secret_version` row per change, `secret.current_version` bumped. Read-history API defers to 1.C.
- **Path-based addressing** in HTTP API and Python SDK (URLs and arguments use slugs + paths, never internal IDs)
- **PDK cache**: lazy LRU 256 entries inside `Storage`

## Out of scope (deferred)

| Feature | Defer to | Why |
|---|---|---|
| `personal` secrets (per-identity overrides) | 1.D | requires identity / actor IDs |
| Tags / `secret_tag` | 1.C | folder hierarchy enough for grouping in 1.B |
| Folder imports (`folder_import`) | 1.C or later | adds resolver complexity, not blocking |
| Reference expansion `${ENV.NAME}` | 2.x | full resolver + cycle detection |
| Bulk operations (set-many / get-many) | 2.x | endpoint sugar, not load-bearing |
| Audit log writes | 1.D | needs identity |
| Secret comments + `skip_multiline_encoding` flag | keep DB columns, omit from API |

---

## 1. Architecture (delta from 1.A)

Same 5-crate layout. No new crates.

- `cryptal-core/src/domain.rs` adds `Environment`, `Folder`, `Secret` structs (+ `SecretWithValue` for read-back)
- `cryptal-core/src/path.rs` (new) — path parsing, normalization, segment validation, walk helpers
- `cryptal-core/src/storage/` becomes a directory module:
  - `storage/mod.rs` — `Storage` struct + `open()` + `with_conn()` + PDK cache
  - `storage/projects.rs` — moved from `storage.rs`; same `impl Storage` block
  - `storage/environments.rs` — new
  - `storage/folders.rs` — new
  - `storage/secrets.rs` — new
  - All split files keep adding methods to the same `impl Storage` — callers do not change shape (`storage.create_environment(...)` etc).
- `cryptal-proto/src/lib.rs` adds DTOs for envs/folders/secrets
- `cryptal-daemon/src/{environments,folders,secrets}.rs` — three new files, each exposing `pub fn router() -> Router<AppState>`. `main.rs` merges all four routers.
- `cryptal-client` extends with `EnvironmentsAPI`, `FoldersAPI`, `SecretsAPI`. Existing `Client` struct gets accessor methods to return them.
- `cryptal-py` extends `Client` PyO3 class with `environments_*`, `folders_*`, `secrets_*` methods returning `PyDict`.
- `python/cryptal/__init__.py` adds `EnvironmentsAPI`, `FoldersAPI`, `SecretsAPI` Python wrappers and `client.environments` / `client.folders` / `client.secrets` accessors.

**Daemon still owns crypto.** PDKs and KK never leave the daemon process. Plaintext secret values cross the UDS boundary in clear; this is justified because the socket lives at user-only filesystem perms (0600 directory or socket) and anyone who can connect can already read `root.key`.

---

## 2. Schema (V001 from 1.A + new V002 migration in 1.B)

V001 already defines the shapes 1.B writes to. 1.B adds **V002** to backfill timestamps on `environment` and add `updated_at` on `folder`, since the API exposes them.

**V001 (already shipped):**

```sql
environment(id, project_id, slug, name, position)
  -- UNIQUE(project_id, slug)
  -- on project create, INSERT 3 rows: ('dev', 'Development', 0), ('staging', 'Staging', 1), ('prod', 'Production', 2)

folder(id, environment_id, parent_id NULL, name, path, created_at)
  -- UNIQUE(environment_id, path)             -- covers root case (NULL parent_id)
  -- root row: name='', path='/', parent_id=NULL, auto-inserted on env create
  -- non-root: name matches [a-z0-9_-]+, length 1..=64, case-sensitive
  -- path is the materialized absolute path, e.g. '/db/postgres/prod'

secret(id, folder_id, name, value_ct, value_nonce, comment, type='shared',
       skip_multiline_encoding=0, current_version, created_at, updated_at)
  -- value_ct = AES-GCM(PDK, plaintext, aad_secret_value(secret_id, current_version))
  -- comment NULL, skip_multiline_encoding=0 in 1.B (columns kept; API does not expose)
  -- UNIQUE(folder_id, name, type)

secret_version(id, secret_id, version, value_ct, value_nonce, comment, actor_id NULL, created_at)
  -- one row INSERTED per put (initial create + every update)
  -- actor_id NULL until 1.D
  -- UNIQUE(secret_id, version)
```

**V002 (new, ships in 1.B):**

```sql
ALTER TABLE environment ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environment ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folder      ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
-- Backfill: existing rows get 0 sentinel timestamps (only relevant if DBs from
-- 1.A made it into use; in practice phase-1a-done is dev-only).
UPDATE environment SET created_at = (CAST(strftime('%s','now') AS INTEGER) * 1000),
                       updated_at = (CAST(strftime('%s','now') AS INTEGER) * 1000)
  WHERE created_at = 0;
UPDATE folder      SET updated_at = created_at WHERE updated_at = 0;
```

Tables unused in 1.B: `tag`, `secret_tag`, `folder_import`, `identity`, `access_token`, `audit_log`. Already created by V001.

**Folder lookup:** materialized `path` column means one indexed query per resolve:

```sql
SELECT id FROM folder WHERE environment_id=? AND path=?
```

The UNIQUE index on `(environment_id, path)` makes this O(log n).

**Folder rename / move:** updates the row's own `path` + cascades to descendants:

```sql
UPDATE folder
   SET path = ?new_prefix || substr(path, length(?old_prefix) + 1),
       updated_at = ?now
 WHERE environment_id = ?
   AND (path = ?old_prefix OR path LIKE ?old_prefix || '/%')
```

Wrapped in a single SQLite transaction. All affected rows (the moved folder and its subtree) update atomically. Trade-off: slightly more expensive moves than adjacency-list-only (have to touch every descendant), much cheaper reads (one query vs depth-walk). For typical secrets-manager workloads (writes rare, reads constant) this is the right shape.

**Cascades:** existing FKs already cascade `project → environment → folder → secret → secret_version`.

---

## 3. Cryptography path

Two new uses of existing primitives. No new constants beyond what `T6` shipped (`aad_project_dek`, `aad_secret_value`).

**On secret create (`put_secret`, version=1):**

```text
project_id = lookup folder.env.project
PDK = pdk_cache.get_or_insert(project_id, || {
    wrapped = SELECT dek_wrapped FROM project WHERE id=project_id
    unwrap_key(KK, wrapped, aad_project_dek(project_id))
})
secret_id = Ulid::new()
nonce = random 12 bytes
aad = aad_secret_value(secret_id, 1)              // "cryptal:v1:secret:{id}:v1"
ct = AES-GCM(PDK).encrypt(plaintext, nonce, aad)
INSERT secret(..., value_ct=ct, value_nonce=nonce, current_version=1)
INSERT secret_version(secret_id, version=1, value_ct=ct, value_nonce=nonce)
```

**On secret update:**

```text
existing = SELECT id, current_version FROM secret WHERE folder_id=? AND name=? AND type='shared'
new_version = existing.current_version + 1
nonce = random 12 bytes
aad = aad_secret_value(existing.id, new_version)
ct = AES-GCM(PDK).encrypt(plaintext, nonce, aad)
UPDATE secret SET value_ct=ct, value_nonce=nonce, current_version=new_version, updated_at=now WHERE id=existing.id
INSERT secret_version(secret_id=existing.id, version=new_version, value_ct=ct, value_nonce=nonce)
```

Both writes happen in a single SQLite transaction (`Storage::with_tx(...)` — added in 1.B alongside the new code).

**On secret get:**

```text
row = SELECT id, value_ct, value_nonce, current_version FROM secret WHERE folder_id=? AND name=? AND type='shared'
PDK = pdk_cache.get(project_id)
plaintext = AES-GCM(PDK).decrypt(row.value_ct, row.value_nonce, aad_secret_value(row.id, row.current_version))
```

**Why `aad_secret_value(id, version)`:** binds ciphertext to row identity. Defends against ciphertext-swap attacks (copy ct from secret X v3 into secret Y v1) and replay (paste old version's ciphertext into new row).

**Folders + envs are not encrypted.** They store only metadata (names, slugs, positions, parent links).

**PDK cache invalidation.** No PDK rotation in 1.B. Cache only evicts on LRU pressure (capacity 256). Project deletion clears cache entry for that project_id. Daemon restart drops the whole cache (re-populated lazily).

---

## 4. HTTP API

All paths under `/v1/projects/{slug}`. Body is JSON. Errors stay RFC 7807 Problem+JSON, mapped from `CoreError`:

| Variant | HTTP | `type` |
|---|---|---|
| `NotFound` | 404 | `/errors/not-found` |
| `AlreadyExists` | 409 | `/errors/already-exists` |
| `Invalid` | 400 | `/errors/invalid` |
| `Crypto` | 500 | `/errors/crypto` |
| other | 500 | `/errors/internal` |

### Environments

```
POST   /v1/projects/{slug}/environments
       body: {slug, name, position?}     -- position default = current max + 1
       → 200 EnvironmentDto
GET    /v1/projects/{slug}/environments
       → 200 {environments: [EnvironmentDto, ...]}     -- ordered by position then slug
GET    /v1/projects/{slug}/environments/{env}
       → 200 EnvironmentDto
PATCH  /v1/projects/{slug}/environments/{env}
       body: {name?, position?}
       → 200 EnvironmentDto
DELETE /v1/projects/{slug}/environments/{env}
       → 204     -- cascades folders + secrets
```

`{env}` in the URL is the env slug (`dev`, `staging`, `qa`, etc).

### Folders

Path identifies the folder (string, leading `/`, root is `/`).

```
POST   /v1/projects/{slug}/environments/{env}/folders
       body: {parent_path, name}                  -- creates `name` under `parent_path`
       → 200 FolderDto
GET    /v1/projects/{slug}/environments/{env}/folders?path=/db
       → 200 {folders: [FolderDto, ...]}          -- IMMEDIATE CHILDREN of `path`
PATCH  /v1/projects/{slug}/environments/{env}/folders
       body: {path, new_name?, new_parent_path?}  -- rename and/or move
       → 200 FolderDto                            -- with new path
DELETE /v1/projects/{slug}/environments/{env}/folders?path=/db
       → 204     -- recursive cascade
```

You cannot delete or move root (`/`). Attempting either returns 400.

### Secrets

```
PUT    /v1/projects/{slug}/environments/{env}/secrets
       body: {path, name, value}
       → 200 SecretDto                            -- upsert: create or version+1 + update
GET    /v1/projects/{slug}/environments/{env}/secrets/{name}?path=/db/postgres
       → 200 SecretWithValueDto
GET    /v1/projects/{slug}/environments/{env}/secrets?path=/db&recursive=false
       → 200 {secrets: [SecretWithValueDto, ...]}
       -- recursive=true walks subtree, each row carries full path
DELETE /v1/projects/{slug}/environments/{env}/secrets/{name}?path=/db/postgres
       → 204
```

### DTOs

```rust
struct EnvironmentDto      { id, project_id, slug, name, position: i64, created_at, updated_at }
struct FolderDto           { id, environment_id, parent_id: Option<String>, name, path, created_at, updated_at }
struct SecretDto           { id, folder_id, path, name, current_version: i64, created_at, updated_at }
struct SecretWithValueDto  { id, folder_id, path, name, value: String, current_version: i64, created_at, updated_at }
```

`path` on folder DTOs is the materialized `folder.path` column. `path` on secret DTOs is the parent folder's path (one extra column join on read).

### Path normalization (server side, applied to every input path)

- empty / missing / `""` / `null` → `/`
- collapse `//` to `/`, drop trailing `/` (except root)
- reject `.`, `..`, non-`[a-z0-9_-/]` characters
- reject paths > 256 chars or > 16 segments
- reject names > 64 chars or empty
- case-sensitive throughout

### HTTP idempotency

`PUT /secrets` is idempotent on `(path, name)` — second call with the same body produces version+1 + same value. Real REST would split create vs replace; ergonomics win here.

---

## 5. Python SDK shape

Add three accessor classes mirroring `ProjectsAPI` (renamed in 1.A from `ProjectsApi` per PEP 8):

```python
class Client:
    def __init__(self, *, socket=None, auto_spawn=True): ...
    self.projects:     ProjectsAPI
    self.environments: EnvironmentsAPI    # NEW
    self.folders:      FoldersAPI         # NEW
    self.secrets:      SecretsAPI         # NEW

class EnvironmentsAPI:
    def create(self, project: str, slug: str, name: str, *, position: int | None = None) -> dict: ...
    def get(self, project: str, env: str) -> dict: ...
    def list(self, project: str) -> list[dict]: ...
    def update(self, project: str, env: str, *, name: str | None = None, position: int | None = None) -> dict: ...
    def delete(self, project: str, env: str) -> None: ...

class FoldersAPI:
    def create(self, project: str, env: str, *, parent_path: str, name: str) -> dict: ...
    def list(self, project: str, env: str, *, path: str = "/") -> list[dict]: ...
    def update(self, project: str, env: str, *, path: str,
               new_name: str | None = None,
               new_parent_path: str | None = None) -> dict: ...
    def delete(self, project: str, env: str, *, path: str) -> None: ...

class SecretsAPI:
    def put(self,    project: str, env: str, *, path: str, name: str, value: str) -> dict: ...
    def get(self,    project: str, env: str, *, path: str, name: str) -> dict: ...
    def list(self,   project: str, env: str, *, path: str = "/", recursive: bool = False) -> list[dict]: ...
    def delete(self, project: str, env: str, *, path: str, name: str) -> None: ...
```

Errors map (set in PyO3 layer, not Python):
- 404 → `KeyError`
- 400 / 409 → `ValueError`
- other → `RuntimeError`

PyO3 method signatures use `#[pyo3(signature = (...))]` so kwargs survive the boundary.

---

## 6. Path resolution semantics

Single canonical helper in `cryptal-core/src/path.rs`:

```rust
/// Owned, normalized, absolute folder path.
/// Invariants: starts with '/', no trailing '/' (except root), no '..',
/// no '.', no '//', all segments match [a-z0-9_-]+, ≤16 segments, ≤256 chars total.
pub struct FolderPath(String);

impl FolderPath {
    pub fn root() -> Self;                                  // returns "/"
    pub fn parse(input: &str) -> Result<Self>;              // CoreError::Invalid on failure
    pub fn segments(&self) -> impl Iterator<Item = &str>;
    pub fn is_root(&self) -> bool;
    pub fn parent(&self) -> Option<FolderPath>;             // None for root
    pub fn join(&self, name: &str) -> Result<Self>;         // validates `name`
    pub fn as_str(&self) -> &str;
}
```

All HTTP route handlers parse incoming path strings into `FolderPath` at the boundary; `Storage` methods take `&FolderPath` so invalid paths cannot reach SQL.

Folder lookup is one query (materialized `path` column):

```rust
fn resolve_folder(conn: &Connection, environment_id: &str, path: &FolderPath) -> Result<String> {
    SELECT id FROM folder WHERE environment_id = ? AND path = ?
    -- NotFound if missing
}
```

Path rendering for read responses just reads `folder.path` directly — no walk needed.

---

## 7. Testing

Per layer:

- **`cryptal-core` unit tests** (`src/storage/{environments,folders,secrets}.rs`): each tests its own concern against an in-memory SQLite. Use `tempfile::tempdir` + `Storage::open`.
- **`cryptal-core` integration test** (`tests/secrets.rs`): full project → env → folder tree → secret put/get/update/list/delete + AAD-tamper test (corrupt one byte of `value_ct`, expect `Crypto` error).
- **`cryptal-core` integration test** (`tests/folders.rs`): create tree, move subtree, list children, recursive delete.
- **`cryptal-daemon` route tests**: HTTP smoke via `axum::Router::oneshot()` (no socket needed) — covers handler/extractor wiring + Problem+JSON shapes.
- **`cryptal-client` E2E** (`tests/e2e_secrets.rs`): spawns the actual binary, exercises the full secret lifecycle including recursive list and 404 / 409 / 400 paths.
- **Python E2E** (`tests/python/test_secrets_e2e.py`, `test_folders_e2e.py`, `test_environments_e2e.py`): same pattern as 1.A's `test_projects_e2e.py` — `subprocess.Popen(daemon)` + per-test fresh socket.

Acceptance gate (T-final):

```bash
cargo test --workspace --exclude cryptal-py
cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings
cargo fmt --check
./scripts/bundle-daemon.sh && maturin develop --release && pytest tests/python -v
git tag phase-1b-done
```

---

## Risks

- **Folder path resolution.** O(1) per resolve via `UNIQUE(environment_id, path)`. Move/rename costs O(descendants) due to materialized path. Acceptable for write-rare workload.
- **PDK cache + multi-instance daemon.** Two daemons against the same DB would each hold their own LRU. No issue today (single-daemon model), but a future "daemon replicas" idea would need a refresh signal.
- **Plaintext over UDS.** Documented justification (filesystem perms = auth). Phase 2 TCP listener will require bearer tokens + TLS.
- **Path injection via SQL.** Mitigated by `FolderPath::parse` rejecting any non-`[a-z0-9_-/]` character before the value reaches a query. Plus all queries are parameterized.

---

## License

Same as 1.A — MIT OR Apache-2.0.
