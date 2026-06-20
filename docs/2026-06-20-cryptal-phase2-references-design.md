# Cryptal Phase 2.B — Secret references (`${...}` expansion) Design + Plan

> **Status:** Approved (autonomous, best-judgment). 2026-06-20. Adds opt-in reference expansion in secret values at read time, with cycle detection.

## Goal

Let a secret value reference other secrets in the same project, e.g. `DB_URL = postgres://${/db/HOST}:${/db/PORT}/app`, and expand them on demand at read time. Stored values keep the literal `${...}`; expansion is opt-in (`expand=true`).

## Reference grammar

A reference is `${ SPEC }`. `SPEC` (whitespace-trimmed) resolves to a target `(env, folder_path, name)` within the **same project** (references never cross projects):

- `${NAME}` — current env, the **referrer's folder**, secret `NAME`.
- `${/a/b/NAME}` — current env, absolute folder `/a/b`, secret `NAME` (leading `/` ⇒ absolute path; last segment is the name).
- `${env:NAME}` — environment `env`, the referrer's folder, secret `NAME`.
- `${env:/a/b/NAME}` — environment `env`, folder `/a/b`, secret `NAME`.

Parsing: if `SPEC` contains `:`, the part before the first `:` is `env`; the remainder is the **locator**. If the locator starts with `/`, split its last `/`-segment as `NAME` and the prefix as the folder path; otherwise the whole locator is `NAME` in the referrer's folder. `NAME` must match `[A-Za-z_][A-Za-z0-9_.-]*` and `env` `[a-z0-9-]+`.

- **Escape:** `$${...}` expands to a literal `${...}` (no expansion).
- **Non-matching `${...}`** (SPEC doesn't parse as a valid reference) is left **literal** — values may legitimately contain `${` (e.g. shell snippets). Only grammar-valid references expand.
- A grammar-valid reference to a **missing** secret → error (`CoreError::Invalid`, "unresolved reference ${...}"). A **cycle** → error. Depth is capped at **32** (deeper → error).

## Resolution semantics

- Expansion uses the **shared** value of the target secret (`get_secret`), recursively expanded. Composability with personal overrides / imports is **deferred** (documented): `expand` resolves references against shared secrets; combining with `resolve=true` (personal) and import resolution is future work (relates to #39).
- Expansion is opt-in per read; it never mutates stored values.

## API surface

- **core** (`crates/cryptal-core/src/storage/secrets.rs` + a new `references.rs` module for the parser/expander):
  - `fn parse_reference(spec: &str) -> Option<Reference>` (+ `Reference { env: Option<String>, path: Option<FolderPath>, name: String }`).
  - `fn expand_value(&self, project, env, folder: &FolderPath, raw: &str, visited: &mut HashSet<(String,String,String)>, depth: usize) -> Result<String>` — scans `raw`, handles `$$` escapes, substitutes each valid `${...}` by recursively fetching + expanding the target's value. Cycle via `visited` (canonical env/path/name); depth cap 32.
  - `pub fn get_secret_expanded(&self, project, env, path, name, resolve: bool) -> Result<SecretWithValue>` — fetch the base value (`get_secret_resolved` if `resolve` else `get_secret`), then `expand_value` on it; returns the secret with the expanded value.
- **daemon**: add `?expand=true` to the secret GET (`crates/cryptal-daemon/src/secrets.rs`, alongside `?resolve=true`); compose: base = resolved-or-shared, then expand if requested. (No new route.)
- **client**: `get_secret_expanded(project, env, path, name, resolve: bool) -> SecretWithValueDto` (hits the GET with `expand=true` and the given `resolve`).
- **python**: `secrets.get(..., expand=False)` (when `expand=True`, call the expanded native path; composes with `resolve`).
- **CLI**: `cryptal secrets get --expand`; `cryptal run --expand` / `cryptal export --expand` (expand the injected/exported values).

## Decomposition (subagent-driven; each gated by clippy/fmt/tests)

1. **REF-1 core + daemon**: `references.rs` (parser + expander, cycle + depth + escape) + `get_secret_expanded` + `?expand=true` on the daemon GET. Core unit tests (grammar, escape, nesting, cycle, missing→error, literal-passthrough) + a client TCP e2e for `expand=true`.
2. **REF-2 surfaces + docs**: client `get_secret_expanded`; Python `secrets.get(expand=...)`; CLI `secrets get --expand` + `run/export --expand`; `docs/` (references section in cli.md/python-sdk.md + a short `references.md`); CHANGELOG + roadmap. Full gate; commit-by-commit review; PR; merge.

## Testing

- Parser: each grammar form + invalid specs (left literal) + escape `$$`.
- Expander: single ref, nested (`A→B→C`), missing target → error, **cycle (`A→B→A`) → error**, depth cap, literal `${notaref}` passthrough, multiple refs in one value, cross-env + absolute-path refs.
- e2e: set `HOST=db.internal`, `URL=${/svc/HOST}` (or same-folder), `get --expand` returns the substituted value; CLI `run --expand` injects the expanded value.
- Security: expansion only reads secrets the caller is already authorized to read **through the same enforced GET path** (the expander calls the storage read which the daemon already gates by RBAC at the top-level request; note: nested fetches happen in core under the original request's authorization — document that expansion does not escalate: it resolves within the same project the caller can read). No plaintext leakage in errors (error names the reference token, not other secrets' values).

## Out of scope

Cross-project references; expansion combined with personal/import resolution (#39); list-level bulk expansion (get-level only this cut); default-value syntax (`${NAME:-default}`).
