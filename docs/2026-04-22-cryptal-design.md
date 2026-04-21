# cryptal — Design Spec

**Date:** 2026-04-22
**Status:** Draft for user review
**Author:** cryptal design session

## Summary

`cryptal` is a local, infrastructure-free secrets manager modeled on Infisical. It ships as a Rust core library, a long-running daemon, and thin clients (Python SDK phase 1; CLI phase 2; Web UI phase 3). Python users `pip install cryptal` and the daemon auto-spawns on first call. Secrets are stored in an encrypted SQLite database under the user's data dir.

Goals:
- Drop-in dev-time replacement for Infisical for single-developer and single-machine workflows.
- Zero external infrastructure (no Postgres, no Redis, no Docker).
- One primary language (Rust) for the core; Python via PyO3 bindings to a thin HTTP client.
- Cross-platform: Linux, macOS, Windows.
- Cloneable feature surface over several phases up to full parity (excluding cloud-only features).

Non-goals (phase 1):
- Multi-tenant / multi-user collaboration over network.
- SSO, SCIM, SAML, PKI.
- External KMS, HSM, cloud integrations.
- FIPS compliance.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│ Clients (phase-added)                                   │
│  • Python SDK (phase 1)                                 │
│  • CLI `cryptal` (phase 2)                              │
│  • Web UI (phase 3, React SPA)                          │
└──────────┬──────────────────────────────────────────────┘
           │ HTTP/JSON
           │ Unix socket (macOS/Linux)
           │ Named pipe (Windows)
           │ optional localhost TCP + token (opt-in)
┌──────────▼──────────────────────────────────────────────┐
│ cryptal-daemon  (axum + tokio-listener)                 │
│  • REST routes, auth middleware, audit middleware       │
│  • Background tasks (audit flush, future rotation)      │
└──────────┬──────────────────────────────────────────────┘
           │ in-process calls
┌──────────▼──────────────────────────────────────────────┐
│ cryptal-core  (pure Rust library, no PyO3, no axum)     │
│  • Domain types (Project/Env/Folder/Secret/Version)     │
│  • Crypto: root key → KMS key → project DEK → value     │
│  • Storage trait + SQLite impl (rusqlite bundled, WAL)  │
│  • Reference + import expansion                         │
│  • Audit log writer                                     │
└──────────┬──────────────────────────────────────────────┘
           │
       SQLite file at the per-user data directory:
         Linux:   $XDG_DATA_HOME/cryptal/cryptal.db
         macOS:   ~/Library/Application Support/cryptal/cryptal.db
         Windows: %LOCALAPPDATA%\cryptal\cryptal.db
```

### Key architectural decisions

**Daemon-first, not dual-mode.** All clients talk to one long-running daemon over HTTP. Python does not link the Rust core directly for secret operations — it talks HTTP over a Unix socket / named pipe. This matches real Infisical's shape, scales to CLI and Web UI without protocol changes, and isolates crypto keys to a single process.

**Auto-spawn.** On first call, the Python SDK checks for the daemon socket. If absent, it forks `cryptal-daemon` (shipped inside the Python wheel), waits up to 3 seconds for the socket to appear, then connects. Users never manually start a daemon.

**Socket discovery.** Deterministic per-user path:
- Unix: `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `$TMPDIR/cryptal-<uid>.sock`)
- Windows: `\\.\pipe\cryptal-<user>`

**Optional TCP.** `cryptal-daemon --listen 127.0.0.1:PORT` exposes localhost TCP for cases where a socket won't work (some containers, some Windows setups). TCP **always** requires bearer token auth. Sockets do not (filesystem perms = auth).

**Root key source.** Environment variable `CRYPTAL_ROOT_KEY` (base64 of 32 bytes). If unset at first start, daemon generates a random key, writes it to the per-user config directory with mode `0600` (Linux: `$XDG_CONFIG_HOME/cryptal/root.key`; macOS: `~/Library/Application Support/cryptal/root.key`; Windows: `%APPDATA%\cryptal\root.key`), and prints the path. Path resolution uses the `dirs` crate. User is responsible for backup. Later phases add OS keychain / external KMS backends.

**No Redis, no external queue.** SQLite WAL handles concurrent readers + a single writer. Background jobs run inside the daemon as `tokio::spawn` tasks.

## Data model (SQLite schema)

All IDs are ULIDs. All timestamps are unix milliseconds stored as `INTEGER`.

```sql
CREATE TABLE project (
  id            TEXT PRIMARY KEY,
  slug          TEXT UNIQUE NOT NULL,
  name          TEXT NOT NULL,
  dek_wrapped   BLOB NOT NULL,              -- project DEK wrapped by KMS key
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE environment (
  id             TEXT PRIMARY KEY,
  project_id     TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug           TEXT NOT NULL,              -- dev / staging / prod
  name           TEXT NOT NULL,
  position       INTEGER NOT NULL,
  UNIQUE(project_id, slug)
);

CREATE TABLE folder (
  id             TEXT PRIMARY KEY,
  environment_id TEXT NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
  parent_id      TEXT REFERENCES folder(id) ON DELETE CASCADE,  -- NULL = root
  name           TEXT NOT NULL,              -- "" for root
  path           TEXT NOT NULL,              -- denormalized: "/api/db"
  created_at     INTEGER NOT NULL,
  UNIQUE(environment_id, path)
);

CREATE TABLE secret (
  id                      TEXT PRIMARY KEY,
  folder_id               TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  value_ct                BLOB NOT NULL,     -- AES-GCM ciphertext
  value_nonce             BLOB NOT NULL,     -- 12 bytes
  comment                 TEXT,
  type                    TEXT NOT NULL DEFAULT 'shared',  -- 'shared' | 'personal'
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
  kind       TEXT NOT NULL,                 -- 'user' | 'service'
  created_at INTEGER NOT NULL
);

CREATE TABLE access_token (
  id           TEXT PRIMARY KEY,
  identity_id  TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  token_hash   BLOB NOT NULL UNIQUE,        -- argon2id(token)
  scope        TEXT NOT NULL,               -- JSON: project/env/path globs
  expires_at   INTEGER,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE audit_log (
  id             TEXT PRIMARY KEY,
  ts             INTEGER NOT NULL,
  actor_id       TEXT,
  action         TEXT NOT NULL,             -- e.g. 'secret.read', 'secret.write'
  project_id     TEXT,
  environment_id TEXT,
  resource_path  TEXT,                      -- "/api/db/DB_URL"
  metadata_json  TEXT
);
CREATE INDEX audit_ts ON audit_log(ts);
CREATE INDEX audit_project_ts ON audit_log(project_id, ts);

CREATE TABLE kms_key (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  key_wrapped BLOB NOT NULL,                -- KMS key wrapped by root key
  created_at  INTEGER NOT NULL
);

CREATE TABLE schema_meta (
  version    INTEGER NOT NULL,
  applied_at INTEGER NOT NULL
);
```

Storage configuration:
- `PRAGMA journal_mode=WAL;`
- `PRAGMA synchronous=NORMAL;`
- `PRAGMA foreign_keys=ON;`
- Migrations managed by `refinery` crate; SQL files embedded in the `cryptal-core` binary.

RBAC (roles, permissions, role assignments) is deferred to Phase 2. Phase 1 has a single auto-created owner identity.

## Cryptography

Three-layer key hierarchy. AES-256-GCM via the `aes-gcm` crate (pure Rust, constant-time). No `ring` (pulls BoringSSL C dep, not needed).

```
Root Key (RK) — 32 bytes
  source: CRYPTAL_ROOT_KEY env var (base64) OR
          file $XDG_CONFIG_HOME/cryptal/root.key (mode 0600, auto-generated first run)
  Never persisted by daemon. Held in daemon memory only.

KMS Key (KK) — 32 bytes
  generated once on first boot
  stored in DB `kms_key` table, wrapped: AES-GCM(RK, KK)
  unwrapped on daemon start, held in memory

Project DEK (PDK) — 32 bytes, one per project
  generated on project create
  stored in `project.dek_wrapped`, wrapped: AES-GCM(KK, PDK)
  unwrapped on demand, cached in daemon memory (LRU, capacity 256 projects)

Secret value
  AES-GCM(PDK, plaintext) → (ciphertext, 12-byte nonce)
  nonce = random per write, drawn from `getrandom`
  AAD = secret.id || version  (binds ciphertext to row identity, prevents swap attacks)
```

**Token hashing.** Access tokens hashed with Argon2id before DB insert. On auth, hash the incoming token with the same parameters and look up by hash. Tokens are 32 random bytes, base64url-encoded, prefixed `cryp_`. Token value shown to user exactly once at creation.

**Memory hygiene.**
- `zeroize` on drop for key material.
- `subtle` for constant-time comparison.
- Documented limit: Rust cannot guarantee no copies made by compiler, allocator, or OS swap. Best-effort.

**Rotation support.** Schema supports per-layer rotation:
- Rotate RK → re-wrap KK, atomic.
- Rotate KK → re-wrap all PDKs, atomic.
- Rotate PDK → re-encrypt all secrets in that project, atomic per secret.
Rotation commands ship in Phase 4.

**Out of scope.** FIPS compliance. Formal third-party audit. Both documented as caveats.

## Filesystem footprint

Everything cryptal writes lives under two per-user directories plus one runtime socket. Resolved via the `dirs` crate; overridable with `cryptal-daemon --data-dir`, `--socket`, or the `CRYPTAL_SOCKET` / `CRYPTAL_ROOT_KEY` env vars.

**Data directory** (`dirs::data_dir().join("cryptal")`):
- `cryptal.db` — SQLite database (projects, wrapped DEKs, later secrets and audit log)
- `cryptal.db-wal` — SQLite write-ahead log. Present while WAL mode is active; drained on clean shutdown
- `cryptal.db-shm` — SQLite shared-memory index for WAL readers. Auto-managed

Locations:
- Linux: `$XDG_DATA_HOME/cryptal/` (default `~/.local/share/cryptal/`)
- macOS: `~/Library/Application Support/cryptal/`
- Windows: `%LOCALAPPDATA%\cryptal\`

**Config directory** (`dirs::config_dir().join("cryptal")`):
- `root.key` — base64-encoded 32-byte Root Key, mode 0600 on Unix, auto-generated on first boot if `CRYPTAL_ROOT_KEY` is unset. Must be backed up out-of-band; losing it makes the database unreadable.

Locations:
- Linux: `$XDG_CONFIG_HOME/cryptal/` (default `~/.config/cryptal/`)
- macOS: `~/Library/Application Support/cryptal/` (same as data dir on macOS — `dirs` collapses them per Apple convention)
- Windows: `%APPDATA%\cryptal\`

**Runtime socket:**
- Linux: `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `/tmp/cryptal-<uid>.sock`)
- macOS: `/tmp/cryptal-<uid>.sock` (macOS does not set `XDG_RUNTIME_DIR`)
- Windows: `\\.\pipe\cryptal-<user>` (Phase 1.E)

Socket file is re-bound on every daemon start; stale sockets from crashed daemons are removed automatically (`bind_unix` in `cryptal-daemon/src/listener.rs`).

**Python-side footprint.** None beyond the installed wheel. The `cryptal` Python package ships `cryptal-daemon` inside `site-packages/cryptal/bin/cryptal-daemon`; removed by `pip uninstall cryptal`.

**Uninstall.** To remove all state:
1. `pkill -f cryptal-daemon`
2. `rm -f "${XDG_RUNTIME_DIR:-/tmp}/cryptal.sock" "/tmp/cryptal-$(id -u).sock"`
3. Delete the data and config directories above (single directory on macOS).
4. `pip uninstall cryptal`

Step 3 is irreversible: once `root.key` is deleted, any backup of `cryptal.db` is ciphertext that no one can decrypt.

## HTTP API (phase 1)

REST over HTTP/1.1. JSON request/response bodies. RFC 7807 `application/problem+json` errors.

Auth rules:
- Unix socket / named pipe: no auth (filesystem permissions act as auth).
- TCP listener (opt-in via `--listen`): `Authorization: Bearer cryp_<base64>` required on every request.

### Routes

```
GET    /v1/health
         → {status, version, uptime_ms}

POST   /v1/projects                                  {slug, name}
GET    /v1/projects
GET    /v1/projects/{slug}
PATCH  /v1/projects/{slug}                           {name?}
DELETE /v1/projects/{slug}

POST   /v1/projects/{slug}/environments              {slug, name, position?}
GET    /v1/projects/{slug}/environments
PATCH  /v1/projects/{slug}/environments/{env_slug}
DELETE /v1/projects/{slug}/environments/{env_slug}

POST   /v1/projects/{slug}/folders                   {environment, path, name}
GET    /v1/projects/{slug}/folders?environment=dev&path=/
DELETE /v1/projects/{slug}/folders?environment=dev&path=/api

GET    /v1/projects/{slug}/secrets/raw
       ?environment=dev&path=/&recursive=false&expand=true&include_imports=true
         → {secrets: [{name, value, comment, version, tags[], updated_at}]}
GET    /v1/projects/{slug}/secrets/raw/{name}
       ?environment=dev&path=/&expand=true
         → {name, value, comment, version, tags[], updated_at}
POST   /v1/projects/{slug}/secrets/raw               {environment, path, name, value, comment?, tags?}
PATCH  /v1/projects/{slug}/secrets/raw/{name}        {environment, path, new_name?, value?, comment?, tags?}
DELETE /v1/projects/{slug}/secrets/raw/{name}        ?environment=dev&path=/

GET    /v1/projects/{slug}/secrets/raw/{name}/versions   ?environment=dev&path=/
POST   /v1/projects/{slug}/secrets/raw/{name}/rollback   {environment, path, version}

POST   /v1/projects/{slug}/tags                      {slug, color?}
GET    /v1/projects/{slug}/tags

POST   /v1/identities                                {name, kind}
POST   /v1/identities/{id}/tokens                    {scope, expires_at?}
         → {token: "cryp_..."}   (shown once only)
GET    /v1/identities/{id}/tokens                    (metadata only, no token values)
DELETE /v1/tokens/{token_id}

GET    /v1/audit?project=...&since=...&action=...&limit=100

GET    /v1/openapi.json                              (auto-generated by utoipa)
GET    /v1/events                                    (SSE, stub in phase 1)
```

### Python SDK surface (phase 1)

```python
import cryptal

c = cryptal.Client()   # auto-spawns daemon, connects over socket

c.secrets.get("DB_URL", project="myapp", environment="dev", path="/")
c.secrets.list(project="myapp", environment="dev", path="/", recursive=True, expand=True)
c.secrets.create("API_KEY", "sk-...", project="myapp", environment="dev", path="/api")
c.secrets.update("API_KEY", value="sk-new", project="myapp", environment="dev", path="/api")
c.secrets.delete("API_KEY", project="myapp", environment="dev", path="/api")
c.secrets.versions("DB_URL", project="myapp", environment="dev", path="/")
c.secrets.rollback("DB_URL", version=3, project="myapp", environment="dev", path="/")

cryptal.inject_env(project="myapp", environment="dev", path="/")   # populates os.environ
```

Verb parity with the official Infisical Python SDK so muscle memory transfers.

## Repo layout

Cargo workspace + Python package, single monorepo. No leading underscores on file or directory names except where Python spec or PEP 561 requires them (`__init__.py`, `py.typed`) or where an internal-underscore avoids a name collision between package and compiled module (`cryptal_rust`).

```
cryptal/
├── Cargo.toml                    # workspace manifest
├── rust-toolchain.toml           # pin stable (1.80+)
├── README.md
├── LICENSE
├── pyproject.toml                # maturin build backend
├── .github/
│   └── workflows/
│       ├── ci.yml                # cargo test, clippy, fmt, python tests
│       ├── wheels.yml            # maturin-action: manylinux/macos/win wheels
│       └── release.yml           # tag → crates.io + pypi
│
├── crates/
│   ├── cryptal-core/             # pure Rust lib, no PyO3, no axum
│   │   ├── Cargo.toml
│   │   ├── migrations/           # refinery SQL files
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── domain/           # Project, Environment, Folder, Secret, Version
│   │       ├── crypto/           # RK/KK/PDK, AEAD, zeroize wrappers
│   │       ├── storage/
│   │       │   ├── mod.rs        # Storage trait
│   │       │   └── sqlite/       # rusqlite impl
│   │       ├── references.rs     # ${ENV.PATH.KEY} expander (phase 2)
│   │       ├── imports.rs        # folder_import resolver (phase 2)
│   │       ├── audit.rs
│   │       └── error.rs
│   │
│   ├── cryptal-proto/            # shared request/response types
│   │   └── src/lib.rs
│   │
│   ├── cryptal-daemon/           # binary: axum server
│   │   └── src/
│   │       ├── main.rs
│   │       ├── listener.rs       # tokio-listener (UDS / pipe / TCP)
│   │       ├── routes/
│   │       ├── middleware/       # auth, audit, error mapping
│   │       ├── openapi.rs        # utoipa wiring
│   │       └── tasks/            # background jobs
│   │
│   ├── cryptal-client/           # Rust HTTP client
│   │   └── src/lib.rs            # reqwest over UDS/pipe/TCP
│   │
│   ├── cryptal-cli/              # binary: `cryptal` command (phase 2)
│   │   └── src/main.rs
│   │
│   └── cryptal-py/               # PyO3 cdylib + rlib
│       ├── Cargo.toml
│       └── src/lib.rs            # thin wrapper over cryptal-client
│
├── python/
│   └── cryptal/
│       ├── __init__.py           # re-exports + sugar (dunder required)
│       ├── auto_daemon.py        # socket discovery + daemon spawn
│       ├── env.py                # context managers, inject_env
│       ├── py.typed              # PEP 561 marker
│       ├── cryptal_rust.pyi      # stubs for compiled module
│       └── bin/
│           └── cryptal-daemon    # daemon binary shipped inside wheel
│
├── docs/
│   └── 2026-04-22-cryptal-design.md
│
└── tests/
    ├── rust/                     # per-crate tests live in-crate
    └── python/                   # pytest against built wheel
```

### Crate dependencies

```
core    → (leaf)
proto   → (leaf)
daemon  → core + proto
client  → proto
cli     → client + proto
py      → client + proto    (NOT core — daemon boundary enforced)
```

The Python extension talks HTTP over a socket. It does not link `cryptal-core` and therefore never holds crypto keys in the Python process.

### Distribution

- `maturin develop` for local Python dev.
- Wheels via `maturin-action` GitHub workflow: `manylinux2014_x86_64`, `manylinux2014_aarch64`, `macos universal2`, `windows x86_64`.
- `abi3-py310` → one wheel per platform covers Python 3.10 through 3.14.
- Daemon binary lives inside the Python wheel at `cryptal/bin/cryptal-daemon[.exe]`; Python locates it via `importlib.resources`.
- Rust users: `cargo install cryptal-daemon`, `cargo install cryptal-cli`.

## Phasing

### Phase 1 — MVP core (weeks 1–3)

Crates: `cryptal-core`, `cryptal-proto`, `cryptal-daemon`, `cryptal-client`, `cryptal-py`.

Features:
- Projects / environments / folders / secrets CRUD.
- Secret versioning (history + rollback).
- Tags.
- Audit log.
- Single auto-created owner identity; static bearer tokens for TCP.
- Three-layer AES-256-GCM crypto (RK → KK → PDK → value).
- UDS + named pipe transports; optional TCP with token.
- Python SDK: `Client()`, `secrets.{get,list,create,update,delete,versions,rollback}`, `inject_env`, daemon auto-spawn.

Exit criteria:
- `pip install cryptal` works on Linux, macOS, Windows.
- Python roundtrip integration test passes on all three platforms.
- `cryptal-core` ≥ 80% line coverage; fuzz target on AAD tamper detection passes.
- OpenAPI spec served at `/v1/openapi.json` and matches implementation.
- Docs cover all public Python APIs.

### Phase 2 — CLI + refs/imports + RBAC (weeks 4–6)

- `cryptal-cli` crate: `login`, `init`, `project`, `env`, `secrets get/set/list`, `run -- cmd`, `export --format dotenv/json`.
- Secret references: `${dev.api.DB_URL}` expansion in values.
- Folder imports: resolve `folder_import` rows into effective secret sets.
- RBAC: roles (owner / admin / member / viewer), per-route permission checks, multi-identity tokens with scope patterns.

Exit: `cryptal run -- node server.js` injects env vars; cross-environment references resolve; scoped tokens reject out-of-scope reads.

### Phase 3 — Web UI (weeks 7–10)

- React + Vite + TypeScript SPA under `web/`. TS client generated from OpenAPI.
- axum serves static build at `/`, API at `/v1`. SSE events wired.
- Auth: bearer token or "local unlock" prompt for RK.

Exit: Browser can CRUD secrets, view version history, rollback, view audit log.

### Phase 4 — Rotation + dynamic secrets (weeks 11–14)

- Reminders (date-based notifications).
- Scheduled rotation (tokio cron inside daemon).
- Dynamic secret providers (Postgres, MySQL ephemeral creds) via plugin trait in `cryptal-core`.

Exit: One built-in rotator (Postgres password); dynamic creds are created and expired on schedule.

### Phase 5+ — Integrations, KMS backends, SSO, PKI, approval workflows, webhooks

Open-ended. Each feature gets its own design doc.

## Testing strategy

- **Unit tests** per module in each crate. Crypto module runs AES-GCM known-answer test vectors.
- **Integration tests** spin up the daemon on a temporary socket; hit it from `cryptal-client` (Rust) and pytest (Python). Fresh SQLite per test.
- **Property tests** via `proptest` on reference expansion and import resolution (no infinite loops, idempotent).
- **Fuzz tests** via `cargo-fuzz` on API JSON parsing and AAD tamper detection.
- **Cross-platform CI matrix**: Linux, macOS, Windows × stable Rust × Python 3.10, 3.11, 3.12, 3.13, 3.14. Wheels built and smoke-tested on each row.
- **Security smoke test**: a test opens the raw SQLite file with a wrong RK and asserts AEAD failure across all rows.

## Known risks

1. **Daemon auto-spawn race.** Two Python processes import `cryptal` concurrently and both try to start the daemon. Mitigated with a `flock`-protected lock file next to the socket; the losing process waits up to 3 s for the socket to appear and then connects.
2. **Root key loss = data loss.** Ship `cryptal recovery-export` (Phase 2) that dumps encrypted DB plus wrapped KK to a single file for user-managed backup.
3. **Unsigned daemon binary inside wheel.** macOS Gatekeeper / Windows SmartScreen may warn on first run. Plan: codesign macOS (developer cert), Authenticode-sign Windows in release workflow. Phase 1 ships unsigned with a documented warning.
4. **SQLite WAL on network filesystems** (NFS, SMB) is unsafe. Daemon detects network FS on startup and refuses to run; override with an explicit flag. Docs state "local disk only."
5. **Zeroize is best-effort.** Rust cannot prevent compiler, allocator, or OS swap from making copies of key material. Documented as an accepted risk.
6. **FFI boundary ≠ security boundary.** The Python extension is a thin HTTP client; the daemon process is the real security boundary.
7. **Windows UDS requires Windows 10 1803+.** `tokio-listener` falls back to named pipes below that; documented as minimum supported Windows version.

## Open questions

None blocking Phase 1. Phase 2 decisions (exact RBAC role matrix, CLI command naming) deferred to their own future design docs.
