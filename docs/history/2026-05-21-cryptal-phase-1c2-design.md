# cryptal — Phase 1.C2 Design

> Builds on [1.A](2026-04-22-cryptal-design.md), [1.B](2026-04-25-cryptal-phase-1b-design.md), [1.C](2026-05-21-cryptal-phase-1c-design.md).
> Adds **tags** — project-scoped labels you can attach to secrets, with optional color, filterable on list. Originally bundled with versioning + folder imports under "1.C"; split during 1.C brainstorm to keep PRs reviewable. Folder imports defer to 1.C3.

---

## Goal

Let users label secrets and find them by label:

```python
import cryptal
c = cryptal.Client()
c.projects.create("myapp", "My App")
c.folders.create("myapp", "dev", parent_path="/", name="db")
c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")

# Create tags with optional color
c.tags.create("myapp", "db", color="#3aa")
c.tags.create("myapp", "prod")

# Attach
c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
c.tags.attach("myapp", "dev", path="/db", name="host", tag="prod")

# Read with tags inline (opt-in to preserve 1.B/1.C shape)
c.secrets.get("myapp", "dev", path="/db", name="host", include_tags=True)
# {'value': 'localhost', 'tags': [{'slug': 'db', 'color': '#3aa', ...},
#                                  {'slug': 'prod', 'color': None, ...}], ...}

# Filter list (single tag or repeated for AND match)
c.secrets.list("myapp", "dev", path="/", recursive=True, tags=["db", "prod"])
# returns secrets carrying BOTH "db" AND "prod"
```

## In scope

- **Tag CRUD** scoped to `(project, slug)`: create / list / get / update (rename + recolor) / delete.
- **Attach / detach** on `(project, env, path, secret_name, tag_slug)`. Both idempotent (second attach = ok, detach when absent = ok).
- **`include_tags=true` opt-in** on `get_secret` and `list_secrets` — returns inline `tags: [TagDto, ...]`. Default `false` preserves 1.B/1.C wire shape.
- **`tag` filter** on `list_secrets` — single or repeated; repeated = AND match (`?tag=db&tag=prod` returns secrets carrying BOTH).
- **Color validation**: optional, format `^#[0-9a-fA-F]{3,8}$` (3-, 4-, 6-, 8-digit hex) or null.

## Out of scope (deferred)

| Feature | Defer to | Why |
|---|---|---|
| Tags on environments / folders / projects | won't ship | schema's `secret_tag` table only links secrets |
| Tag analytics (secrets-per-tag counts) | 2.x | UI concern, derivable from existing data |
| Bulk attach (`attach_many`) | 2.x | YAGNI — one call per attach for 1.C2 |
| `actor_id` on secret_tag | 1.D | needs identity / auth |
| Folder imports | 1.C3 | independent subsystem |

---

## 1. Architecture (delta from 1.C)

No new crates, no schema migration. V001 already has:

```sql
CREATE TABLE tag (
  id         TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug       TEXT NOT NULL,
  color      TEXT,
  UNIQUE(project_id, slug)
);

CREATE TABLE secret_tag (
  secret_id TEXT NOT NULL REFERENCES secret(id) ON DELETE CASCADE,
  tag_id    TEXT NOT NULL REFERENCES tag(id)    ON DELETE CASCADE,
  PRIMARY KEY(secret_id, tag_id)
);
```

Both cascades already enforce: delete a secret or tag → join rows go too.

Files added/touched:

- `crates/cryptal-core/src/storage/tags.rs` (new) — all 7 tag-related Storage methods
- `crates/cryptal-core/src/storage/mod.rs` — `mod tags;`
- `crates/cryptal-core/src/storage/secrets.rs` — `get_secret`, `list_secrets` grow `include_tags: bool` + (for list) `filter_tags: &[String]`
- `crates/cryptal-core/src/domain.rs` — add `Tag` struct; `SecretWithValue` gains `tags: Vec<Tag>`
- `crates/cryptal-core/src/lib.rs` — re-export `Tag`
- `crates/cryptal-core/tests/tags.rs` (new) — integration tests for the full tag surface
- `crates/cryptal-proto/src/lib.rs` — `TagDto`, `CreateTagRequest`, `UpdateTagRequest`, `ListTagsResponse`. `SecretWithValueDto` gains `tags: Vec<TagDto>` with `#[serde(default)]` for backward compat.
- `crates/cryptal-daemon/src/tags.rs` (new) — tag routes (5) + attach/detach routes (2)
- `crates/cryptal-daemon/src/secrets.rs` — `get_one`, `list` handlers accept `include_tags` + `tag` query params
- `crates/cryptal-daemon/src/main.rs` — `mod tags;` + merge router
- `crates/cryptal-daemon/Cargo.toml` — add `axum-extra` dep (for repeated-query-param extractor)
- `crates/cryptal-client/src/lib.rs` — 7 new tag methods; `get_secret`/`list_secrets` signatures extended
- `crates/cryptal-client/tests/e2e_tags.rs` (new)
- `crates/cryptal-py/src/lib.rs` — 7 new PyO3 methods; `get_secret`/`list_secrets` PyO3 sigs grow `include_tags` (+ `tags` for list); new `tag_dto_to_dict` converter; `secret_value_dto_to_dict` adds `tags` key
- `python/cryptal/__init__.py` — new `TagsAPI` class; `SecretsAPI.get`/`.list` accept `include_tags` + `tags` kwargs
- `tests/python/test_tags_e2e.py` (new)

**Signature break for in-tree callers:** `get_secret` and `list_secrets` grow positional args. All 1.B/1.C tests must be updated to pass `false`/`&[]` (Rust) or `include_tags=False`/`tags=None` (Python). This is mechanical — the existing tests don't use tags, so the behavior is unchanged.

---

## 2. Storage layer

### `crates/cryptal-core/src/storage/tags.rs`

```rust
impl Storage {
    pub fn create_tag(
        &self,
        project_slug: &str,
        slug: &str,
        color: Option<&str>,
    ) -> Result<Tag>;

    pub fn list_tags(&self, project_slug: &str) -> Result<Vec<Tag>>;     // ORDER BY slug

    pub fn get_tag(&self, project_slug: &str, slug: &str) -> Result<Tag>;

    pub fn update_tag(
        &self,
        project_slug: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> Result<Tag>;

    pub fn delete_tag(&self, project_slug: &str, slug: &str) -> Result<()>;

    pub fn attach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()>;

    pub fn detach_tag(
        &self,
        project_slug: &str,
        env_slug: &str,
        path: &FolderPath,
        secret_name: &str,
        tag_slug: &str,
    ) -> Result<()>;
}
```

**Validation:**

- `validate_tag_slug(slug)` — same shape as `validate_secret_name`: `[A-Za-z0-9_.-]+`, length 1..=64.
- `validate_tag_color(color: Option<&str>)` — if `Some`, must match regex `^#[0-9a-fA-F]{3,8}$`. Implemented manually (no regex crate); valid prefix `#` + 3/4/6/8 hex chars. Rejects `#a`, `#xyz`, `red`, `rgb(...)`, etc.

**Idempotency contracts:**

- `attach_tag` — uses `INSERT OR IGNORE INTO secret_tag(secret_id, tag_id) VALUES (?, ?)`. Second attach silently succeeds. Returns `Ok(())`.
- `detach_tag` — plain `DELETE`. Zero rows affected is still `Ok(())` — no 404.

**404 contracts (NotFound on the missing thing, not silent):**

- `get_tag`, `update_tag`, `delete_tag` with missing slug → `NotFound("tag:{slug}")`.
- `attach_tag` with missing tag → `NotFound("tag:{tag_slug}")`.
- `attach_tag` with missing secret → `NotFound("secret:{path}/{name}")`.
- `attach_tag` with missing folder/env/project → propagates existing `NotFound("folder:...")` / `NotFound("environment:...")` / `NotFound("project:...")` from helpers.

**409 contract:**

- `create_tag` with duplicate `(project_id, slug)` → `AlreadyExists("tag:{slug}")` via constraint mapping.

**Transactions:**

- `create_tag`, `update_tag`, `delete_tag` — single statement, no `with_tx` needed.
- `attach_tag` runs two reads (resolve secret, resolve tag) + one insert. Wrap in `with_tx` so the secret/tag pair is consistent even if a concurrent delete races (loser hits FK violation on insert, mapped to NotFound).
- `detach_tag` — same shape, in `with_tx` for symmetry + cheap atomicity.

### Tag-aware secret reads (`storage/secrets.rs`)

```rust
pub fn get_secret(
    &self,
    project_slug: &str,
    env_slug: &str,
    path: &FolderPath,
    name: &str,
    include_tags: bool,
) -> Result<SecretWithValue>;

pub fn list_secrets(
    &self,
    project_slug: &str,
    env_slug: &str,
    path: &FolderPath,
    recursive: bool,
    include_tags: bool,
    filter_tags: &[String],
) -> Result<Vec<SecretWithValue>>;
```

`SecretWithValue.tags` defaults to empty `Vec<Tag>` and is populated only when `include_tags == true`.

**Single-secret tag fetch (when `include_tags=true` in `get_secret`):**

```sql
SELECT t.id, t.project_id, t.slug, t.color
  FROM tag t
  JOIN secret_tag st ON st.tag_id = t.id
 WHERE st.secret_id = ?
 ORDER BY t.slug
```

**List filter + tag join (in `list_secrets`):**

When `filter_tags.is_empty()`, behavior matches 1.B: original `secret JOIN folder` query.

When `filter_tags` non-empty, restrict via:

```sql
SELECT s.id, ...
  FROM secret s
  JOIN folder f ON f.id = s.folder_id
  JOIN secret_tag st ON st.secret_id = s.id
  JOIN tag t ON t.id = st.tag_id
 WHERE f.environment_id = ?
   AND s.type = 'shared'
   AND (<path predicate from 1.B>)
   AND t.slug IN (?, ?, ...)
 GROUP BY s.id
HAVING COUNT(DISTINCT t.slug) = ?      -- N = filter_tags.len()
 ORDER BY f.path, s.name
```

`HAVING COUNT(DISTINCT t.slug) = N` enforces AND: a secret carrying only one of the requested tags is excluded.

When `include_tags=true`, populate `tags` on each returned secret via the per-secret query (Section 2 first query). N+1, but tag counts are tiny (typically ≤5 per secret) and `list_secrets` is bounded by folder/env. Acceptable for 1.C2.

**Default behavior preserved:** `include_tags=false` + `filter_tags=&[]` runs the exact 1.B query, no extra JOINs, no overhead. The new params are pay-for-what-you-use.

---

## 3. Cryptography path

None. Tags + secret_tag rows are pure metadata — id, slug, color, FK links. No ciphertext, no AAD, no PDK access.

`include_tags=true` doesn't change decryption — the tag JOIN runs inside the same `with_conn` block but after the secret row's plaintext is recovered. AEAD failure modes unchanged.

`filter_tags` query is metadata-only — runs before any decryption, then the decrypted set is whatever passed the filter.

---

## 4. HTTP API

All under `/v1/projects/{project}/...`. Existing `ApiError` → Problem+JSON mapping unchanged.

### Tag CRUD (new file `crates/cryptal-daemon/src/tags.rs`)

```
POST   /v1/projects/{project}/tags
       body: {slug, color?}                      -- color must match ^#[0-9a-fA-F]{3,8}$ or be null
       → 200 TagDto

GET    /v1/projects/{project}/tags
       → 200 {tags: [TagDto, ...]}               -- ordered by slug

GET    /v1/projects/{project}/tags/{tag}
       → 200 TagDto

PATCH  /v1/projects/{project}/tags/{tag}
       body: {new_slug?, new_color?}
       → 200 TagDto

DELETE /v1/projects/{project}/tags/{tag}
       → 204                                     -- FK cascade removes secret_tag rows
```

### Attach / detach (nested under existing secrets path)

```
PUT    /v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path=/db
       → 204     -- idempotent: second attach still 204

DELETE /v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path=/db
       → 204     -- idempotent: detach absent still 204
```

### Secret read extensions

`GET /secrets/{name}` and `GET /secrets` gain two query params:

```
GET .../secrets/{name}?path=/db&include_tags=true
   → 200 SecretWithValueDto with `tags` array populated

GET .../secrets?path=/db&recursive=true&include_tags=true&tag=db&tag=prod
   → 200 {secrets: [...]} filtered + tag-populated
```

Defaults: `include_tags=false`, no `tag` param (no filter). Old 1.B/1.C clients see no behavior change.

### DTOs

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TagDto {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTagRequest {
    pub slug: String,
    #[serde(default)]
    pub color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTagRequest {
    #[serde(default)]
    pub new_slug: Option<String>,
    #[serde(default)]
    pub new_color: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListTagsResponse {
    pub tags: Vec<TagDto>,
}
```

`SecretWithValueDto` gains `pub tags: Vec<TagDto>` with `#[serde(default)]`. Old daemons returning the DTO without `tags` are still deserializable by new clients (defaults to `[]`); old clients deserializing new DTOs ignore the unknown-to-them `tags` field.

### `axum-extra` for repeated `?tag=` extraction

`axum 0.8`'s default `Query<T>` uses `serde_urlencoded`, which doesn't deserialize repeated keys into `Vec`. Add `axum-extra = { version = "0.10", features = ["query"] }` and use `axum_extra::extract::Query` for the secrets list handler. Single tag, repeated tags, and zero tags all parse cleanly.

### Color validation as a 400 error

Invalid color → `CoreError::Invalid(format!("invalid input: color must match ^#[0-9a-fA-F]{{3,8}}$: {raw:?}"))` → daemon emits 400 with `detail` populated (4xx errors keep `detail`; 5xx do not, per 1.B harden commit).

---

## 5. Python SDK

New accessor class:

```python
class TagsAPI:
    def __init__(self, native: NativeClient) -> None:
        self.native = native

    def create(self, project: str, slug: str, *,
               color: str | None = None) -> dict[str, Any]: ...
    def get(self, project: str, slug: str) -> dict[str, Any]: ...
    def list(self, project: str) -> list[dict[str, Any]]: ...
    def update(self, project: str, slug: str, *,
               new_slug: str | None = None,
               new_color: str | None = None) -> dict[str, Any]: ...
    def delete(self, project: str, slug: str) -> None: ...

    def attach(self, project: str, env: str, *, path: str,
               name: str, tag: str) -> None: ...
    def detach(self, project: str, env: str, *, path: str,
               name: str, tag: str) -> None: ...
```

Extended `SecretsAPI`:

```python
class SecretsAPI:
    # ...existing methods...

    def get(self, project: str, env: str, *, path: str, name: str,
            include_tags: bool = False) -> dict[str, Any]: ...

    def list(self, project: str, env: str, *,
             path: str = "/",
             recursive: bool = False,
             include_tags: bool = False,
             tags: list[str] | None = None) -> list[dict[str, Any]]: ...
```

`Client` adds `self.tags = TagsAPI(self.native)`.

PyO3 layer mirrors:

- 7 new methods on `#[pyclass] Client`: `create_tag`, `get_tag`, `list_tags`, `update_tag`, `delete_tag`, `attach_tag`, `detach_tag`. All use `#[pyo3(signature = (...))]` for `Option`-typed defaults.
- `get_secret(..., include_tags=False)` and `list_secrets(..., include_tags=False, tags=None)` extended.
- New module-scope dict converter `tag_dto_to_dict(py, t)` returning `{id, project_id, slug, color}`.
- Existing `secret_value_dto_to_dict` extended to populate `"tags"` key from `dto.tags` (always present, defaults to `[]`).

Error mapping unchanged: 404 → `KeyError`, 400/409 → `ValueError`, 5xx → `RuntimeError`.

---

## 6. Testing

### `cryptal-core` integration `tests/tags.rs` (~12 tests)

- `tag_crud_round_trip` — create / get / list / update name / update color / delete
- `duplicate_slug_rejected_with_already_exists`
- `invalid_slug_rejected_with_invalid`
- `valid_colors_accepted` — `#fff`, `#fff0`, `#ffffff`, `#ffffff00`
- `invalid_colors_rejected` — `red`, `#xyz`, `#ff`, `rgb(1,2,3)`, missing `#`
- `delete_tag_cascades_secret_tag` — raw SQL check after delete
- `attach_idempotent` — second attach returns Ok
- `detach_idempotent_when_absent` — Ok, not NotFound
- `attach_missing_tag_404`
- `attach_missing_secret_404`
- `get_secret_with_tags_returns_them`
- `list_secrets_filter_tags_and_match` — secret with only `["db"]` excluded when filter is `["db", "prod"]`

### Daemon curl smoke (in T-final)

Create tag, attach, get secret with `include_tags=true`, list with `?tag=...&tag=...`, delete tag, re-get returns empty tags.

### `cryptal-client` Rust E2E `tests/e2e_tags.rs`

Single test covering: create tag, attach to secret, get secret (`include_tags=true`) returns tags, list with `&tags=&["db"]` finds it, delete tag, re-get returns empty `tags` Vec.

### Python E2E `tests/python/test_tags_e2e.py` (~6 tests)

- `test_tag_crud_round_trip`
- `test_attach_get_with_include_tags`
- `test_detach_then_get_tags_empty`
- `test_list_filter_by_tag_and_match`
- `test_delete_tag_cascades`
- `test_duplicate_tag_value_error`

### Acceptance gate (T-final)

```bash
~/.cargo/bin/cargo test --workspace --exclude cryptal-py
~/.cargo/bin/cargo clippy --workspace --all-targets --exclude cryptal-py -- -D warnings
~/.cargo/bin/cargo fmt --check
./scripts/bundle-daemon.sh && maturin develop --release && pytest tests/python -v
git tag phase-1c2-done
```

Full PR commit-by-commit review pass before opening PR (project rule, `memory/feedback_phase_review_before_pr.md`).

---

## Risks

- **N+1 query when `include_tags=true` on large recursive lists.** For each returned secret we run a 3-row-typical `SELECT t.id, ... FROM tag JOIN secret_tag WHERE secret_id=?`. Acceptable up to a few hundred secrets per list; a single-query approach (group-concat or one big JOIN) is a perf optimization deferred until profiling says so. YAGNI.
- **Concurrent `attach` + `delete_tag`.** Race: thread A reads tag.id, thread B deletes the tag, thread A's INSERT into secret_tag hits FK violation. With `with_tx` wrapping, the FK error maps to `Storage(...)` and surfaces as 500. Acceptable per spec since the request raced with a destructive op. Could map to a friendlier 404 by detecting the FK error code; deferred.
- **Tag rename race with concurrent attach.** Same window. `update_tag` SET slug = new under tx; concurrent attach reads old slug → resolves to id → inserts. Safe (slug change doesn't break the id). The user-facing impact: attach call says "tag:old-slug" succeeded but the tag is now under new-slug. Acceptable.
- **Color column not encrypted.** Same as the comment column in 1.C — server-side plaintext, observable by anyone with DB read. Documented caveat. Colors are presentation metadata, not sensitive.
- **`#[serde(default)]` on `SecretWithValueDto.tags`** allows old daemons to feed new clients. Backward compat is by design, but means a new client can't tell "tags weren't requested" from "tags=[] because none attached". Acceptable — the request explicitly opted in via `include_tags=true`, so the client knows context.

---

## License

Same as 1.A — MIT OR Apache-2.0.
