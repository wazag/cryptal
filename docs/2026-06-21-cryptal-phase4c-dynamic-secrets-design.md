# Cryptal Phase 4.C — Dynamic secrets (Postgres ephemeral credentials): Design + Plan

> **Status:** Approved (autonomous + user scope decision). 2026-06-21. Third Phase 4 sub-project. **Narrow Postgres-first, trait-mocked tests** (user-chosen scope).

## Goal

Issue **short-lived database credentials on demand** instead of storing long-lived ones. An operator registers a Postgres "dynamic provider" for a project (admin DSN + create/revoke SQL templates + default TTL); clients request a credential; the daemon creates a time-bounded Postgres role and returns `{username, password, expires_at}` **once**; the credential is tracked as a *lease* and auto-revoked (DROP ROLE) when it expires.

This cut ships **one provider kind (`postgres`)** behind a `DynamicProvider` trait so additional backends (MySQL, etc.) can be added later without reworking the surface. All lease-lifecycle logic is tested against a **mock provider** — no live database in the local gate.

## Architectural constraint (drives the whole shape)

`Storage` wraps a single synchronous `Mutex<rusqlite::Connection>`; its `with_tx` closures cannot `.await`. Therefore:

- **`cryptal-core` (`Storage`)** owns only the **SQLite + crypto** side: the encrypted provider config and the lease records. No DB driver, no async.
- **`cryptal-daemon`** owns the **async provider** side: the `DynamicProvider` trait, the `PostgresProvider` (`tokio-postgres`), and the orchestration that (1) loads+decrypts config from `Storage`, (2) calls the async provider, (3) records/updates the lease in `Storage`. The mock provider lives here for tests.

The live Postgres connection is **per-operation** (connect → run DDL → drop) — credential issuance is low-frequency, so no pool is needed in this cut.

## Data model (migration V009)

```sql
-- A registered dynamic-secret provider, scoped to a project.
-- Admin connection material (DSN incl. password) is sealed under the project DEK.
CREATE TABLE dynamic_provider_config (
    id                      TEXT PRIMARY KEY,                 -- ulid
    project_id              TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,                    -- unique per project
    kind                    TEXT NOT NULL,                    -- 'postgres' (only kind this cut)
    default_ttl_secs        INTEGER NOT NULL,
    -- Sealed JSON { "dsn": "postgres://admin:pw@host/db" }. nonce || ct in `sealed`.
    sealed_connection       BLOB NOT NULL,
    -- Operator-provided SQL templates (NOT secret). Placeholders:
    --   {{username}} {{password}} {{expiration}}  (expiration = RFC3339 UTC)
    creation_sql            TEXT NOT NULL,
    revocation_sql          TEXT NOT NULL,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_dynamic_provider_config_project_name
    ON dynamic_provider_config(project_id, name);

-- One issued credential. The password is NEVER stored (returned once, like a minted token).
CREATE TABLE dynamic_lease (
    id            TEXT PRIMARY KEY,                            -- ulid
    config_id     TEXT NOT NULL REFERENCES dynamic_provider_config(id) ON DELETE CASCADE,
    project_id    TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    username      TEXT NOT NULL,                               -- generated role name
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    revoked_at    INTEGER,                                     -- NULL = active
    revoke_error  TEXT                                         -- set if revocation failed
);
CREATE INDEX idx_dynamic_lease_expiry ON dynamic_lease(revoked_at, expires_at);
```

### Sealing
New AAD helper in `crypto.rs`:
```rust
pub fn aad_dynamic_config(config_id: &str) -> Vec<u8> // b"cryptal:v1:dynamic-config:{id}"
```
Seal/unseal the connection JSON with `Aead256::new(&project_dek)` exactly as secret values are sealed (`storage/mod.rs` PDK pattern). The `sealed_connection` blob stores `nonce || ciphertext` (same convention as `wrap_key`).

## Core API (`cryptal-core/src/storage/dynamic_secrets.rs`, `impl Storage`)

```rust
pub struct DynamicProviderConfig {
    pub id: String, pub project_id: String, pub name: String, pub kind: String,
    pub default_ttl_secs: i64, pub creation_sql: String, pub revocation_sql: String,
    pub created_at: i64, pub updated_at: i64,
}
pub struct DynamicLease {
    pub id: String, pub config_id: String, pub project_id: String, pub username: String,
    pub created_at: i64, pub expires_at: i64, pub revoked_at: Option<i64>, pub revoke_error: Option<String>,
}

impl Storage {
    /// Create or replace a provider config; seals `connection_json` under the project DEK.
    pub fn put_provider_config(&self, project_slug: &str, name: &str, kind: &str,
        default_ttl_secs: i64, connection_json: &[u8], creation_sql: &str, revocation_sql: &str,
        actor_id: Option<&str>) -> Result<DynamicProviderConfig>;

    pub fn list_provider_configs(&self, project_slug: &str) -> Result<Vec<DynamicProviderConfig>>;
    pub fn get_provider_config(&self, project_slug: &str, name: &str) -> Result<DynamicProviderConfig>;
    pub fn delete_provider_config(&self, project_slug: &str, name: &str, actor_id: Option<&str>) -> Result<()>;

    /// Decrypt and return the connection JSON bytes for a config (by id). Daemon-only use.
    pub fn open_provider_connection(&self, config_id: &str) -> Result<Vec<u8>>;

    /// Record a freshly-issued lease (password is NOT passed in — never stored).
    pub fn record_lease(&self, config_id: &str, project_id: &str, username: &str,
        created_at: i64, expires_at: i64, actor_id: Option<&str>) -> Result<DynamicLease>;

    pub fn list_leases(&self, project_slug: &str, include_revoked: bool) -> Result<Vec<DynamicLease>>;
    pub fn get_lease(&self, lease_id: &str) -> Result<DynamicLease>;

    /// Active leases past `expires_at` (revoked_at IS NULL AND expires_at <= now). For the sweeper.
    pub fn list_expired_unrevoked_leases(&self, now: i64, limit: u32) -> Result<Vec<DynamicLease>>;

    /// Mark a lease revoked (revoked_at = now). On failure path, set revoke_error instead.
    pub fn mark_lease_revoked(&self, lease_id: &str, revoked_at: i64) -> Result<()>;
    pub fn mark_lease_revoke_error(&self, lease_id: &str, error: &str) -> Result<()>;
}
```

`project_slug` → `project_id` resolution reuses the existing helper used across `storage/secrets.rs`. Audit each mutation via `record_event` inside the `with_tx` (actions: `dynamic:config-put`, `dynamic:config-delete`, `dynamic:lease-issue`, `dynamic:lease-revoke` — metadata carries config name / lease id / username, **never** passwords or the DSN).

## Provider abstraction (`cryptal-daemon/src/dynamic/`)

```rust
// dynamic/mod.rs
#[async_trait::async_trait]
pub trait DynamicProvider: Send + Sync {
    /// Create a login role `username` with `password`, valid until `expiration` (RFC3339 UTC).
    async fn create_credential(&self, username: &str, password: &str, expiration: &str) -> anyhow::Result<()>;
    /// Revoke (DROP) the role `username`. Must be idempotent (IF EXISTS).
    async fn revoke_credential(&self, username: &str) -> anyhow::Result<()>;
}

pub struct CredentialRequest<'a> { pub username: &'a str, pub password: &'a str, pub expiration: &'a str }
```

```rust
// dynamic/postgres.rs
pub struct PostgresProvider { dsn: String, creation_sql: String, revocation_sql: String }
```
- Connects per call with `tokio_postgres::connect(&dsn, NoTls)`, spawns the connection driver task, runs the template-substituted SQL via `client.batch_execute(&sql)`, drops the connection.
- **Template substitution:** replace `{{username}}`, `{{password}}`, `{{expiration}}`. Generated `username`/`password` are constrained to `[A-Za-z0-9_]` (see below), so plain substitution is injection-safe; document that SQL templates are operator-trusted. (DDL/role names can't be bound parameters in Postgres anyway.)

**Default templates** (used when the operator doesn't supply one):
```sql
-- creation
CREATE ROLE "{{username}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';
-- revocation
DROP ROLE IF EXISTS "{{username}}";
```
(Grants are deployment-specific; operators extend the creation template with the `GRANT`s they need.)

### Credential generation (daemon helper, provider-agnostic — the unit-tested core)
```rust
// dynamic/mod.rs
pub struct IssuedCredential { pub username: String, pub password: String, pub expires_at: i64 }

/// Generate names, call the provider, and record the lease. Generic over the provider
/// so tests inject a MockProvider — NO live database needed.
pub async fn issue_lease(
    storage: &Storage, provider: &dyn DynamicProvider,
    config: &DynamicProviderConfig, ttl_secs: i64, actor_id: Option<&str>,
) -> Result<IssuedCredential, ApiError>;

/// Load lease + config, call provider.revoke, mark revoked (or record revoke_error). Reusable
/// by the revoke route AND the sweeper.
pub async fn revoke_lease(
    storage: &Storage, provider: &dyn DynamicProvider, lease: &DynamicLease, actor_id: Option<&str>,
) -> Result<(), ApiError>;
```
- `username = format!("cryptal_{}", short_id)` where `short_id` is a lowercased ULID truncated to keep the role name ≤ 63 chars and `[a-z0-9_]`.
- `password` = 24 random bytes → URL-safe base64 stripped to `[A-Za-z0-9_]` (≥ 32 chars entropy).
- `expires_at = now_ms() + ttl_secs*1000`; `expiration` string = RFC3339 UTC (reuse a small formatter; `tokio-postgres` accepts `VALID UNTIL '<rfc3339>'`).
- Order: call `provider.create_credential` FIRST; only on success `storage.record_lease`. (If recording fails after creation, best-effort `provider.revoke_credential` and return the error — documented edge.)

## Daemon routes (`cryptal-daemon/src/dynamic_secrets.rs`)

New `Domain::DynamicSecrets`; paths under `/v1/projects/{slug}/dynamic-secrets/...`. `infer_domain` gets a `/dynamic-secrets` branch **before** the `/v1/projects` catch-all.

| Method & path | Action | Handler |
|---|---|---|
| `PUT  /v1/projects/{slug}/dynamic-secrets/providers/{name}` | Write | upsert config (body: kind, default_ttl_secs, connection{dsn}, creation_sql?, revocation_sql?) |
| `GET  /v1/projects/{slug}/dynamic-secrets/providers` | Read | list configs (no secrets in response) |
| `DELETE /v1/projects/{slug}/dynamic-secrets/providers/{name}` | Delete | delete config |
| `POST /v1/projects/{slug}/dynamic-secrets/providers/{name}/creds` | Write | issue a lease → `{username, password, expires_at}` (password once) |
| `GET  /v1/projects/{slug}/dynamic-secrets/leases` | Read | list leases (never includes password) |
| `POST /v1/projects/{slug}/dynamic-secrets/leases/{id}/revoke` | Write | revoke a lease |

Handler for `creds`/`revoke`: load config → build `PostgresProvider` from the decrypted DSN + templates → call `issue_lease` / `revoke_lease`. Errors from the DB surface as `ApiError` (502-ish via `Core(Invalid)`/a new variant → map to 502 `Bad Gateway` for upstream-DB failures; keep it simple: map provider errors to 502).

## RBAC

Issuing DB credentials and registering provider admin-DSNs are both privileged. The capability model can't cleanly separate "issue creds" (POST→write) from "manage provider config" (PUT→write) by verb alone, and the known `RouteCapabilityTable` limitation (per-route `(Domain,Action)` overrides don't fire for **parameterised** paths) makes a resource-segment split unreliable here. So this cut uses the **verb-default-safe** model:

- **Admin / Owner** — full `dynamic-secrets:*:*` (manage providers, issue creds, revoke, list).
- **Member / Viewer** — `dynamic-secrets:*:read` only (list providers + leases; never the sealed DSN/password).

Concretely in `role_capabilities`: add `dynamic-secrets:*:*` to Admin; `dynamic-secrets:*:read` to Member and Viewer (Owner already has `*:*:*`). All mutating routes (PUT/POST/DELETE) then resolve to write/delete actions only Admin/Owner satisfy — **no dependence on the override path**. A machine identity that must issue credentials is given the **Admin** role (or a future custom role). Finer-grained "members may issue but not configure" is deferred until the route-override limitation is fixed.

e2e must prove: Member/Viewer get 403 on `creds` POST and provider `PUT`/`DELETE`; Admin/Owner get 200; Member/Viewer 200 on the `GET` list routes.

## Scheduler — lease sweep

Extend `RotationPolicy` (rename concept stays; add field) with `lease_sweep_interval: Option<Duration>` (env `CRYPTAL_LEASE_SWEEP_SECS`, default **off** in this cut — opt-in, like rotation). `is_disabled()` also considers it. In `spawn`, add a second `tokio::time::interval` ticker. New `run_sweep(state)`:
1. `storage.list_expired_unrevoked_leases(now, 100)`.
2. For each: load its config, build `PostgresProvider`, `revoke_lease(...)`. On provider error → `mark_lease_revoke_error` (logged; retried next sweep). On success → `mark_lease_revoked`.
3. Log a count. Audit `dynamic:lease-revoke` (actor `scheduler`) per revoked lease.

Because revocation is async + per-config, `run_sweep` is `async` and lives in the daemon (it already has provider access), calling back into sync `Storage` between awaits.

## Client + CLI

- client (`cryptal-client`): `dynamic_put_provider`, `dynamic_list_providers`, `dynamic_delete_provider`, `dynamic_issue_creds`, `dynamic_list_leases`, `dynamic_revoke_lease`.
- CLI `cryptal dynamic-secrets` (`commands/dynamic_secrets.rs`):
  - `provider set <name> --kind postgres --dsn <url> --ttl <secs> [--creation-sql <file>] [--revocation-sql <file>]`
  - `provider list` / `provider delete <name>`
  - `creds <provider-name> [--ttl <secs>]` → prints `username`/`password`/`expires_at` (password to stdout once; `--json` supported)
  - `leases list [--all]` / `leases revoke <id>`
  - Honors `--project`/`--env` context, `--json`, `--quiet`; reuse `print_table`/`print_json`/`fmt_timestamp`.

## Dependencies (new)

| Crate | Version | License | Why |
|---|---|---|---|
| `tokio-postgres` | `0.7` | MIT | async Postgres client (pure Rust, crates.io — passes `deny.toml`) |
| `async-trait` | `0.1` | MIT/Apache-2.0 | `dyn DynamicProvider` (AFIT isn't dyn-safe) |

Run `cargo audit` + `cargo deny check` after adding. **No TLS to the database in this cut** (`NoTls`) — documented limitation: register providers only over trusted/loopback DB networks; TLS-to-DB is a follow-up.

## Testing (all trait-mocked — no live DB)

`MockProvider` (in `dynamic/mod.rs` `#[cfg(test)]` or a test module): records `create`/`revoke` calls in a `Mutex<Vec<..>>`, can be configured to fail.

- **Core (SQLite + crypto):** put/get provider config round-trips; `open_provider_connection` decrypts to the original JSON; wrong project DEK fails; unique (project,name); `record_lease` + `list_leases` (+ `include_revoked`); `list_expired_unrevoked_leases` boundary (expired vs not, revoked excluded); `mark_lease_revoked` / `mark_lease_revoke_error`.
- **`issue_lease` (mock):** generates a `[a-z0-9_]` username + strong password, calls `provider.create_credential` exactly once with a valid RFC3339 expiration, records a lease with `expires_at == now + ttl`, returns the password; provider-create failure → NO lease recorded and error propagated.
- **`revoke_lease` (mock):** calls `provider.revoke_credential(username)`, marks revoked; provider failure → `revoke_error` set, `revoked_at` stays NULL; idempotent on already-revoked.
- **`run_sweep` (mock):** seed 2 expired + 1 active lease; after sweep, the 2 expired are revoked (mock saw 2 revokes), the active is untouched; a provider failure marks `revoke_error` and leaves the lease for retry.
- **Daemon e2e (mock provider injected, or UDS happy-path with a config whose DSN points nowhere → expect a 502 on `creds`):** RBAC — Member AND Viewer get 403 on `creds` POST and provider `PUT`/`DELETE`; Member/Viewer get 200 on `GET providers`/`GET leases`; non-member 403 everywhere. `GET providers`/`leases` never leak DSN/password (assert response JSON has no `dsn`/`password` fields).
- **CLI:** `provider set` then `provider list` shows it (no secret); `creds --json` round-trips `{username,password,expires_at}` against a mock-backed daemon (or assert the 502 path if no mock injection in the binary — prefer injecting a mock via a test-only env/feature; if that's too invasive, test the no-DB error path and cover happy-path at the `issue_lease` unit level).
- **Security:** no password/DSN in audit metadata, logs, or list responses; password appears only in the `creds` POST response (documented one-time transit).
- **PostgresProvider itself** is integration-only (needs a real DB) — **not** in the local gate; covered by the trait contract + a `#[ignore]` integration test documenting how to run it against a local Postgres.

## Decomposition

1. **4.C.1 core** — V009 migration + `storage/dynamic_secrets.rs` (config seal/unseal + lease CRUD + sweep query) + `aad_dynamic_config` + audit + core tests.
2. **4.C.2 provider + routes + RBAC** — `dynamic/{mod,postgres}.rs` (trait, PostgresProvider, MockProvider, `issue_lease`/`revoke_lease`), `Domain::DynamicSecrets` + `infer_domain` + `role_capabilities`, `dynamic_secrets.rs` routes wired into `main.rs`, `tokio-postgres`/`async-trait` deps, unit (mock) + daemon e2e tests.
3. **4.C.3 sweep + client + CLI + docs** — scheduler `run_sweep` + `lease_sweep_interval`/`CRYPTAL_LEASE_SWEEP_SECS`, client methods, `cryptal dynamic-secrets` CLI, docs (new `docs/dynamic-secrets.md` + operations/roadmap/CHANGELOG/security-model note on trusted-DB-network/NoTls limitation), full gate (`cargo audit`/`deny`) + review + PR + merge.

## Out of scope (this cut)

MySQL/other providers; TLS to the database (`NoTls` only); connection pooling (connect-per-op); credential renewal/extension; max-leases quotas; per-lease scoped grants beyond the operator template; storing/rotating the admin DSN via the rotation subsystem; surfacing leases in the SSE event stream.

## Roadmap

`4.C` Dynamic secret generation — **this** (Postgres-first). After it: Phase 4 complete; Phase 3 (Web UI) remains deferred.
