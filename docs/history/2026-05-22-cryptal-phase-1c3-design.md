# cryptal — Phase 1.C3 Design

> Builds on [1.A](2026-04-22-cryptal-design.md), [1.B](2026-04-25-cryptal-phase-1b-design.md), [1.C](2026-05-21-cryptal-phase-1c-design.md), [1.C2](2026-05-21-cryptal-phase-1c2-design.md).
> 1.C3 closes the original 1.C bracket: **folder imports**. A folder can list `(source_env, source_path, recursive)` imports. When a caller reads secrets with `include_imports=true`, the daemon resolves transitively, merges with local-wins precedence, and tags each returned row with its source.

---

## Goal

Let users share secrets across envs without copying:

```python
import cryptal
c = cryptal.Client()
c.projects.create("myapp", "My App")              # auto: dev/staging/prod
c.folders.create("myapp", "staging", parent_path="/", name="shared")
c.secrets.put("myapp", "staging", path="/shared", name="db_url", value="staging-db")

c.folders.create("myapp", "dev", parent_path="/", name="api")
c.imports.create(
    "myapp", "dev",
    parent_path="/api",
    source_env="staging",
    source_path="/shared",
    recursive=False,
)

c.secrets.list("myapp", "dev", path="/api", include_imports=True)
# [{'name': 'db_url', 'value': 'staging-db',
#   'imported_from': {'env': 'staging', 'path': '/shared'}, ...}]
```

## In scope

- **Folder import CRUD** on `(project, env, parent_path)` — create / list / update / delete. Each import = `{id, folder_id, source_env_id, source_path, source_recursive, position}`.
- **V003 migration**: add `folder_import.source_recursive INTEGER NOT NULL DEFAULT 0`.
- **`include_imports=true` opt-in** on `get_secret`/`list_secrets`. Default false preserves 1.C2 wire shape.
- **Resolution** at read time:
  - Transitive walk through import graph (BFS) with cycle detection
  - Per-hop `source_recursive` flag (false = single folder, true = subtree)
  - Precedence: local wins; among imports, **last-position wins** (descending iteration with first-writer-wins semantics)
- **`SecretWithValue.imported_from: Option<ImportSource>`** + same on DTO. Local rows → `None`; imported rows → `Some({env, path})` showing the **direct** edge that delivered the secret.
- **Same-project guard**: `create_folder_import` rejects cross-project sources with `Invalid("cross-project import not supported")`. Crypto requires one PDK per resolution; mixing projects breaks the invariant. Cross-project tracked under issue #17 / 2.x.

## Out of scope (deferred — all tracked as GitHub issues)

| Feature | Issue | Why |
|---|---|---|
| Cross-project imports | #17 / 2.x | needs per-project PDK switching during resolve |
| Bulk import management (`import_many`) | #17 / 2.x | YAGNI for 1.C3 |
| Import diff / visualization API | #19 / 2.x | UI concern |
| Reference expansion `${ENV.NAME.KEY}` | #14 / 2.x | independent feature, separate spec |
| Audit log writes on import ops | #7 / 1.D | needs identity |
| `actor_id` on `folder_import` | #8 / 1.D | schema column doesn't exist; add in 1.D if needed |

---

## 1. Architecture (delta from 1.C2)

- `cryptal-core/migrations/V003__import_recursive.sql` (new) — adds `source_recursive` column.
- `cryptal-core/src/storage/imports.rs` (new) — CRUD + resolver.
- `cryptal-core/src/storage/mod.rs` — `mod imports;`.
- `cryptal-core/src/storage/secrets.rs` — `get_secret`/`list_secrets` grow `include_imports: bool`. Local fast path unchanged when false. When true, call resolver helper.
- `cryptal-core/src/domain.rs` — add `FolderImport`, `ImportSource`. `SecretWithValue` gains `imported_from: Option<ImportSource>`. Manual `Debug` impl updated to render the field (safe — no plaintext).
- `cryptal-core/src/lib.rs` re-exports `FolderImport`, `ImportSource`.
- `cryptal-proto/src/lib.rs` — `FolderImportDto`, `CreateFolderImportRequest`, `UpdateFolderImportRequest`, `ListFolderImportsResponse`, `ImportSourceDto`. `SecretWithValueDto` gains `imported_from: Option<ImportSourceDto>` with `#[serde(default)]`. Manual Debug renders the field.
- `cryptal-daemon/src/imports.rs` (new) — 4 CRUD routes nested under `/folders/imports`.
- `cryptal-daemon/src/secrets.rs` — `GetQuery`/`ListQuery` gain `include_imports: bool`. `get_one`/`list` handlers thread it through.
- `cryptal-daemon/src/main.rs` — merge `imports::router()`.
- `cryptal-client/src/lib.rs` — 4 new methods + `get_secret`/`list_secrets` sigs grow `include_imports`.
- `cryptal-client/tests/e2e_imports.rs` (new).
- `cryptal-py/src/lib.rs` — 4 new PyO3 methods + 2 new dict converters + extend get/list.
- `python/cryptal/__init__.py` — new `ImportsAPI` + extend `SecretsAPI.get`/`.list`.
- `tests/python/test_imports_e2e.py` (new).
- New core integration test: `crates/cryptal-core/tests/imports.rs`.

**Signature break for in-tree callers (3rd time, same pattern):** every `get_secret(...)` and `list_secrets(...)` call updates to pass `false` for the new `include_imports` param. Mechanical, caught by `cargo build`.

---

## 2. Storage layer

### V003 migration

```sql
ALTER TABLE folder_import ADD COLUMN source_recursive INTEGER NOT NULL DEFAULT 0;
```

### Storage signatures

```rust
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
    ) -> Result<FolderImport>;

    pub fn list_folder_imports(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
    ) -> Result<Vec<FolderImport>>;

    pub fn update_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&FolderPath>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> Result<FolderImport>;

    pub fn delete_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
    ) -> Result<()>;
}
```

### Validation rules

- `parent_path` must resolve to an existing folder in `(project, env)`.
- `source_env` must exist in the same project as the importer's env (else `Invalid("cross-project import not supported")`).
- `source_path` must resolve to an existing folder in `(project, source_env)`.
- `position` defaults to `MAX(position)+1` over this folder's existing imports.
- **Self-loop prevention:** at create/update time, reject if `(source_env, source_path)` resolves to the same folder as `parent_path`. This is a fast precheck; real cycle detection still runs at resolve time for indirect cycles.

### Resolution algorithm

`resolve_secrets_at(project, env, folder_id, visited)` — returns `Vec<(SecretWithValue, Option<ImportSource>)>`.

```text
function resolve_at(project, env, folder_id, visited):
    if (env_id, folder_id) in visited:
        return Err(Invalid("folder import cycle: ..."))
    visited.insert((env_id, folder_id))

    out = HashMap<name, (SecretWithValue, Option<ImportSource>)>

    # 1. Local secrets — local-wins seed
    for secret in list_local_secrets(folder_id):
        out.insert(secret.name, (secret, None))

    # 2. Imports — DESCENDING position so later-position is processed
    #    first and wins via `entry().or_insert()` semantics
    imports = list_folder_imports(folder_id) ORDER BY position DESC
    for imp in imports:
        try:
            source_folder_id = resolve_path(imp.source_env_id, imp.source_path)
        except NotFound:
            continue  # deleted source is not a hard error

        if imp.source_recursive:
            descendants = list_descendants(imp.source_env_id, source_folder_id)
            target_folders = [source_folder_id] + descendants
        else:
            target_folders = [source_folder_id]

        for tf in target_folders:
            # Recursive resolve at each target folder. visited is shared.
            sub = resolve_at(project, imp.source_env_slug, tf, visited)
            source_env_slug = lookup_env_slug(imp.source_env_id)
            rendered_source_path = lookup_folder_path(tf)
            for (name, (sub_secret, sub_origin)) in sub:
                origin = ImportSource {
                    env: source_env_slug,
                    path: rendered_source_path,
                }
                out.entry(name).or_insert((sub_secret, Some(origin)))

    return out.into_values()
```

**Key behaviors:**
- `entry(name).or_insert(...)` — first writer wins. Locals seed first → locals always win. Imports walk DESC, so first-iterated = highest position = winner among imports.
- `imported_from` records the **immediate edge**, not the transitive root. Matches "where do I edit this".
- Recursive imports expand to a list of `target_folders` (source + descendants). Each is resolved independently (via the same algorithm), so transitive chains under recursive imports work.
- `visited` is a single `HashSet<(env_id, folder_id)>` passed through the whole BFS. Cycle = revisit any folder.
- Missing source (deleted env/folder/import-target) is **silently skipped** (`continue`), not a hard error. Lets stale imports linger gracefully. Documented behavior.

### Cycle detection details

Cycle examples:
- Direct: A's /a imports A's /a → caught by self-loop precheck at create time.
- Indirect: A's /a imports B's /b; B's /b imports A's /a → caught at resolve time when visiting A's /a again.
- Recursive chain: A's /a imports B's /b (recursive=true); B's /b/x imports A's /a → caught at resolve time when visiting A's /a.

Cycle error: `CoreError::Invalid("folder import cycle: <chain>")` where `<chain>` lists `(env_slug, path)` of each step. Daemon maps to 400.

### Tag-aware resolution

When `include_imports=true` and `include_tags=true` together:
- Each visited folder's local secrets get their own tags JOIN (as in 1.C2).
- Imported secrets carry their **source folder's** tags. The tag set "travels with the secret" — tag IS metadata about the secret, not about the folder.

When `filter_tags` is also set:
- Local secrets filter as in 1.C2.
- Imported secrets filter independently at each visited folder using the same SQL form.
- Result: only secrets carrying all filter_tags appear, regardless of whether local or imported.

### Same-project enforcement

`create_folder_import` and `update_folder_import` both call:

```rust
fn assert_same_project(conn, project_id, source_env_id) -> Result<()> {
    let source_project_id: String = conn.query_row(
        "SELECT project_id FROM environment WHERE id = ?",
        [source_env_id], |r| r.get(0))?;
    if source_project_id != project_id {
        return Err(CoreError::Invalid(
            "cross-project import not supported".into()));
    }
    Ok(())
}
```

---

## 3. Cryptography path

Same primitives, no new constants. Resolution decrypts each visited folder's secrets using that folder's project PDK. Because of the same-project guard, **one PDK per resolution chain** — the cache hits on every step.

AAD unchanged: each secret still seals + opens under `aad_secret_value(secret_id, current_version)`. Imports are pure metadata layered on top; they don't touch AAD.

`imported_from` is **not** in AAD. Moving a secret via re-importing doesn't break its AEAD verification. (You can't actually "move" a secret via imports — imports are read-only references.)

---

## 4. HTTP API

All routes under `/v1/projects/{project}/environments/{env}/folders/imports`. Errors via existing `ApiError` → Problem+JSON.

### CRUD

```
POST   /v1/projects/{project}/environments/{env}/folders/imports?path=/a
       body: {source_env, source_path, recursive, position?}
       → 200 FolderImportDto

GET    /v1/projects/{project}/environments/{env}/folders/imports?path=/a
       → 200 {imports: [FolderImportDto, ...]}   -- ASC by position

PATCH  /v1/projects/{project}/environments/{env}/folders/imports/{id}
       body: {new_source_env?, new_source_path?, new_recursive?, new_position?}
       → 200 FolderImportDto

DELETE /v1/projects/{project}/environments/{env}/folders/imports/{id}
       → 204
```

`{id}` URL segment is the import's ULID. Path-as-query is for create/list because folder is identified by path; update/delete identify the import directly by id (a folder may have many imports).

### Secret reads gain `include_imports`

```
GET .../secrets/{name}?path=/a&include_imports=true&include_tags=true
GET .../secrets?path=/a&recursive=true&include_imports=true&tag=db
```

Both flags compose. `recursive` flag on the list URL still controls "list secrets recursively at the importing path" (1.B semantics); `include_imports` adds the resolution layer on top. Resolution itself uses per-import `recursive` flags inside `folder_import`.

### DTOs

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
    #[serde(default)] pub new_source_env: Option<String>,
    #[serde(default)] pub new_source_path: Option<String>,
    #[serde(default)] pub new_recursive: Option<bool>,
    #[serde(default)] pub new_position: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFolderImportsResponse {
    pub imports: Vec<FolderImportDto>,
}
```

`SecretWithValueDto` gains `pub imported_from: Option<ImportSourceDto>` with `#[serde(default)]`. Manual Debug renders it (non-sensitive).

### Errors

| Condition | HTTP | `detail` |
|---|---|---|
| Import target env not in same project | 400 | `cross-project import not supported` |
| Cycle detected at resolve time | 400 | `folder import cycle: ...` |
| Self-loop at create | 400 | `import target equals parent folder` |
| Source env / path missing at create | 404 | `environment:{slug}` or `folder:{path}` |
| Import id missing on update/delete | 404 | `folder_import:{id}` |

---

## 5. Python SDK

New accessor:

```python
class ImportsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(
        self, project: str, env: str, *,
        parent_path: str, source_env: str, source_path: str,
        recursive: bool = False, position: int | None = None,
    ) -> dict[str, Any]: ...

    def list(
        self, project: str, env: str, *, parent_path: str,
    ) -> list[dict[str, Any]]: ...

    def update(
        self, project: str, env: str, import_id: str, *,
        new_source_env: str | None = None,
        new_source_path: str | None = None,
        new_recursive: bool | None = None,
        new_position: int | None = None,
    ) -> dict[str, Any]: ...

    def delete(self, project: str, env: str, import_id: str) -> None: ...
```

Extended `SecretsAPI`:

```python
class SecretsAPI:
    def get(
        self, project: str, env: str, *,
        path: str, name: str,
        include_tags: bool = False,
        include_imports: bool = False,
    ) -> dict[str, Any]: ...

    def list(
        self, project: str, env: str, *,
        path: str = "/", recursive: bool = False,
        include_tags: bool = False,
        include_imports: bool = False,
        tags: list[str] | None = None,
    ) -> list[dict[str, Any]]: ...
```

`Client` adds `self.imports = ImportsAPI(self.native)`.

PyO3 layer mirrors. New dict converters `folder_import_dto_to_dict`, `import_source_dto_to_dict`. Existing `secret_value_dto_to_dict` extended with `"imported_from"` key (None or dict).

Error mapping unchanged: cycle / cross-project / self-loop → `ValueError`; missing → `KeyError`.

---

## 6. Testing

### `cryptal-core` integration `tests/imports.rs` (~14 tests)

**CRUD + validation:**
- `import_crud_round_trip`
- `import_position_defaults_to_max_plus_one`
- `delete_folder_cascades_imports` — FK cascade via `folder_import.folder_id`
- `delete_source_env_cascades_imports` — FK cascade via `folder_import.source_env_id`
- `cross_project_import_rejected`
- `self_loop_import_rejected`
- `update_to_invalid_source_404`

**Resolution:**
- `local_secret_wins_over_imported`
- `last_position_wins_among_imports`
- `import_recursive_false_pulls_single_folder`
- `import_recursive_true_pulls_subtree`
- `transitive_chain_resolves`
- `cycle_returns_invalid`
- `imported_from_populated_with_direct_source`

### Daemon curl smoke (in T-final)

Create staging env with /shared + secret; create dev env folder /api; POST import; GET /api secrets with `include_imports=true` returns merged set; POST a second import creating a cycle → HTTP 400.

### `cryptal-client` Rust E2E `tests/e2e_imports.rs`

One test, full lifecycle through spawned daemon: create import, resolve, verify `imported_from` populated, delete import, re-resolve returns local-only.

### Python E2E `tests/python/test_imports_e2e.py` (~7 tests)

- `test_import_crud_round_trip`
- `test_local_wins_over_import`
- `test_position_orders_imports`
- `test_recursive_import_pulls_subtree`
- `test_transitive_chain`
- `test_cycle_raises_value_error`
- `test_imported_from_metadata`

### Acceptance gate (T-final)

```bash
~/.cargo/bin/cargo test --workspace --exclude cryptal-py
~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings
~/.cargo/bin/cargo fmt --check
./scripts/bundle-daemon.sh && maturin develop --release && pytest tests/python -v
git tag phase-1c3-done
```

Full PR commit-by-commit review pass before opening PR (project rule).

---

## Risks

- **N+1 resolution cost.** Each visited folder = local list + tag JOIN (if requested) + per-secret tag fetch (if requested). Mitigated by cycle detection capping depth at unique-folders-in-project and the PDK cache making decrypt-key load free after the first secret. Profile and consider single-CTE query in 2.x if deep chains become common.
- **Same-project enforcement is code-level, not schema-level.** A direct DB edit could insert a cross-project import; resolver would then surface a PDK-mismatch as `Crypto` error. Acceptable: local-only deployment, user-only filesystem access. Schema CHECK constraint requires triggers or a generated `source_project_id` column — defer.
- **Stale-import silent-skip behavior.** If a source folder is deleted, the import row lingers (no FK to folder_id of source — only to env_id). Resolver silently skips. Users may be confused by "where did my imported secrets go?". Future UX: nightly cleanup job (2.x).
- **`imported_from` direct-edge semantics.** A → B → C transitive: a secret originally at C, surfaced via B → A, gets `imported_from = {env: B's env, path: B's source_path}`. Not C. Documented in spec; UI consumers may want full chain — issue #19 in 2.x covers diff/visualization.
- **Cycle detection key uses folder IDs.** If folders are deleted mid-resolution (race), visited set could miss. Acceptable: per-call lifetime, racy edge.

---

## License

Same as 1.A — MIT OR Apache-2.0.
