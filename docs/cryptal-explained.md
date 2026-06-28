# Cryptal, end to end

A complete tour of the project — what it is, why it's built the way it is, how every part fits together, and how to run and extend it. If you read one document to understand cryptal, read this one. Deeper topic-specific docs are linked throughout and indexed at the end.

---

## 1. What cryptal is

**Cryptal is a local, infrastructure-free secrets manager.** It stores secrets (API keys, database passwords, config values) encrypted at rest in a single SQLite database, and serves them to you through a local daemon over a Unix socket — no servers to run, no cloud account, no root privileges, no network exposure by default. It is modelled on the developer experience of Infisical (projects → environments → folders → secrets, with versioning, references, and RBAC) but collapsed into a self-contained, auditable, single-user-first tool.

You interact with it through four front ends, all talking to the same daemon and the same encrypted store:

- a native **CLI** (`cryptal`),
- a **Python SDK** (`import cryptal`),
- an interactive **terminal UI** (`cryptal-tui`), and
- a browser **web dashboard** (served by the daemon itself).

On top of static secrets it also does **versioning**, **secret references** (`${OTHER_SECRET}`), **personal per-identity overrides**, **folder imports**, **RBAC** with scoped access tokens, an **audit log**, a live **event stream**, **key rotation**, and **dynamic secrets** (on-demand, expiring database credentials).

### Design principles

- **Local-first, infra-free.** The default mode is a per-user daemon on a Unix socket. No ports are opened unless you explicitly ask for the TCP listener.
- **Encrypted at rest, always.** Every secret value is sealed with AES-256-GCM under a layered key hierarchy rooted in a single 0600 key file. The database on disk is useless without that root key.
- **Fail closed.** Authorization is the intersection of role and token scope; anything ambiguous is denied.
- **Auditable & small.** A tight set of Rust crates, an audited dependency policy (`cargo-deny`, MIT/Apache allow-list, no wildcards, `unsafe_code` denied), and an append-only audit log. The browser dashboard deliberately ships as a tiny React app with a strict CSP rather than a heavy framework, precisely to keep the supply chain small for a security tool.
- **One store, many faces.** The CLI, SDK, TUI, and web UI are thin clients over one HTTP/JSON API and one storage layer — there is no second source of truth.

---

## 2. The big picture

```
        ┌──────────┐   ┌────────────┐   ┌──────────────┐   ┌──────────────────┐
        │ cryptal  │   │ Python SDK │   │ cryptal-tui  │   │ Web dashboard    │
        │  (CLI)   │   │ (cryptal)  │   │ (ratatui)    │   │ (React, in-browser)│
        └────┬─────┘   └─────┬──────┘   └──────┬───────┘   └────────┬─────────┘
             │  HTTP/JSON over UDS (local) or TCP+TLS+token (remote) │
             └───────────────┬───────────────────────────────┬──────┘
                             ▼                                ▼
                    ┌───────────────────────────────────────────────┐
                    │            cryptal-daemon (axum)               │
                    │  transports · auth · RBAC · routes · SSE       │
                    │  scheduler (rotation reminders, lease sweep)   │
                    │  embedded web assets (web-ui feature)          │
                    └───────────────────────┬───────────────────────┘
                                            ▼
                    ┌───────────────────────────────────────────────┐
                    │              cryptal-core (storage)            │
                    │  SQLite (WAL) · crypto · key hierarchy · RBAC  │
                    └───────────────────────┬───────────────────────┘
                                            ▼
                    cryptal.db  (every value AES-256-GCM sealed)
                    root.key    (0600, wraps the whole key tree)
```

A request flows: **client → daemon transport → (auth middleware on TCP) → route handler → `Storage` → encrypted SQLite**, and back. Mutations also append an **audit event** and publish a metadata-only **server event** to any SSE subscribers.

---

## 3. The crate map

The workspace is eight Rust crates (edition 2024, Rust 1.96) plus the web frontend.

| Crate | Kind | Responsibility |
|---|---|---|
| **cryptal-core** | lib | The heart: SQLite storage (`Storage`), the crypto primitives and key hierarchy, the data model (`domain`), RBAC (`rbac`), folder paths (`path`), reference expansion (`references`), and the SQL migrations. Knows nothing about HTTP. |
| **cryptal-proto** | lib | The shared DTOs (request/response types) used on the wire by the daemon and every client. Single definition of `ProjectDto`, `SecretWithValueDto`, `ServerEvent`, etc. Derives `serde` + `utoipa::ToSchema`. |
| **cryptal-daemon** | bin | The axum HTTP server. Owns the transports (UDS / named pipe / TCP+TLS), the auth + RBAC middleware, every route module, the SSE event bus, the background scheduler, the OpenAPI spec, and (optionally) the embedded web UI. |
| **cryptal-client** | lib | An async HTTP client (`hyper`) used by the CLI, TUI, and Python SDK. Speaks UDS or TCP+TLS, attaches the bearer token, exposes a typed method per endpoint, and includes the SSE consumer. |
| **cryptal-connect** | lib | Connection/config/context resolution shared by the CLI and TUI: where the daemon is, which token to use, the `cli.toml` config, the `.cryptal` directory-context file, and auto-spawning a local daemon. |
| **cryptal-cli** | bin | The `cryptal` binary — a clap CLI over `cryptal-client` + `cryptal-connect`. |
| **cryptal-tui** | bin | The `cryptal-tui` terminal UI — a ratatui app (Elm-style model/update/view/runtime) over `cryptal-client` + `cryptal-connect`. |
| **cryptal-py** | lib (PyO3) | The Python SDK — `import cryptal; cryptal.Client()`. Wraps `cryptal-client`. |
| **web/** | React+Vite+TS | The browser dashboard. Built to static assets and embedded into the daemon binary (behind the `web-ui` cargo feature) so it is served same-origin. |

The strict layering (`core` knows no HTTP; `proto` is pure data; clients never touch storage) is what keeps the system auditable.

---

## 4. Security and cryptography

This is a secrets manager, so the crypto model is the foundation. It lives in `cryptal-core/src/crypto.rs` and the storage layer.

### Primitives

- **AEAD:** `Aead256` = AES-256-GCM. `Key32` is a 32-byte key. `seal(plaintext, aad) → (ciphertext, nonce)` and `open(ciphertext, nonce, aad)`. On disk the convention is `nonce ‖ ciphertext` (12-byte nonce prefix).
- **Key wrapping:** `wrap_key(kek, dek, aad)` / `unwrap_key(kek, wrapped, aad)` seal one key under another.
- **AAD binding:** every seal is bound to *Additional Authenticated Data* so ciphertext can't be moved between contexts — `AAD_KMS_KEY`, `aad_project_dek(project_id)`, `aad_secret_value(secret_id, version)`, `aad_dynamic_config(config_id)`. Tampering with, or relocating, a ciphertext fails decryption.
- **Token hashing:** access tokens are random `cryp_` + base64url(32 bytes) strings; only an **Argon2id PHC hash** is stored (`hash_token` / `verify_token_hash`). The plaintext is shown once at mint time and never recoverable.

### The key hierarchy

Three layers, so that high-level rotations are cheap and the on-disk database is inert without the root key:

```
Root Key (RK)            root.key file, base64 32 bytes, mode 0600
   │ wraps
KMS Key (KK)             kms_key table (wrapped blob)
   │ wraps
Per-project DEK          one Data Encryption Key per project (wrapped under KK)
   │ encrypts
Secret values            each value sealed under its project's DEK, AAD-bound to (secret_id, version)
```

- **Losing `root.key` = losing all data.** It is the only thing that isn't derivable; back it up.
- **The RK can also be supplied by environment** (`CRYPTAL_ROOT_KEY`) instead of the file, for ephemeral/CI use.
- **Rotation is layered and cheap:** rotating the **KMS key** re-wraps every project DEK (no secret is re-encrypted); rotating the **root key** re-wraps only the KMS key. Secret ciphertext is never touched, so rotation is O(projects), not O(secrets). See §10.

### Threat model in one line

An attacker with the database file but not the root key gets nothing. An attacker who can connect to the local Unix socket is trusted as the local user (that's the local-first tradeoff — see §16). Over TCP, every request needs a valid bearer token whose scope ∩ role allows the action.

More detail: [security-model.md](security-model.md).

---

## 5. The data model

Everything is one SQLite database (`cryptal.db`, WAL mode), accessed through a single serialized `Storage` connection. The schema is built by ordered migrations `V001`–`V009`:

| Migration | Adds |
|---|---|
| V001 initial | `project`, `environment`, `folder`, `secret`, `secret_version`, `tag`, `secret_tag`, `folder_import`, `identity`, `access_token`, `audit_log`, `kms_key` |
| V002 | timestamps hardening |
| V003 | recursive folder imports |
| V004 | `identity_kind` (+ seeded `user` kind) |
| V005 | actor attribution on secret/tag changes |
| V006 | `personal_secret` (per-identity overrides) |
| V007 | `role_assignment` (RBAC, instance + per-project) |
| V008 | `key_rotation` (per-key last-rotated + count) |
| V009 | `dynamic_provider_config` + `dynamic_lease` |

The core resource tree:

```
project ─┬─ environment ─┬─ folder (/ tree) ─┬─ secret ── secret_version (history)
         │               │                   └─ personal_secret (per identity)
         │               └─ folder_import (overlay another folder's secrets)
         └─ tag ── secret_tag (labels)
identity ── access_token (scoped, hashed)
role_assignment (identity → role, instance or per-project)
audit_log (append-only)
```

Timestamps are stored in **milliseconds** everywhere (`now_ms()`); this is a deliberate, load-bearing convention. (Display layers that use a seconds formatter must divide by 1000 — a past bug; see the epoch-units note in project memory.)

---

## 6. Core concepts

- **Projects → environments → folders → secrets.** A secret lives at a folder path (e.g. `/db/PASSWORD`) within an environment (e.g. `prod`) within a project. Environments are ordered (`dev`, `staging`, `prod`, …).
- **Versioning.** Every write creates a new `secret_version`; you can list history, fetch a specific version, restore an old one, and prune.
- **References.** A secret value can interpolate others at **read time**: `${NAME}`, `${/path/NAME}`, `${env:NAME}`, `${env:/path/NAME}`, with `$$` to escape a literal `$`. Expansion is same-project, cycle-detected, depth-capped (32). See [references.md](references.md).
- **Personal secrets.** An identity can set a private override for a secret without changing the shared value; reads resolve with precedence **local-personal > local-shared > imported**.
- **Folder imports.** A folder can import another folder's secrets as an overlay (local entries win), enabling shared base config with per-folder overrides. Imports compose with personal overrides.
- **Tags.** Labels attachable to secrets for organization/filtering.
- **Audit log.** Every mutation and auth decision is appended with actor, action, resource, and timestamp; queryable via the API/CLI/TUI/web.

---

## 7. Access control (RBAC)

Defined in `cryptal-core/src/rbac.rs` and enforced in the daemon's `auth::layer`.

- **Roles:** `owner` (`*:*:*`), `admin`, `member`, `viewer`. `role_capabilities(role)` is the single source of truth.
- **Capabilities** use the form `<domain>:<resource>:<action>` (e.g. `secrets:*:read`, `members:*:admin`).
- **Role assignments** live in `role_assignment`, scoped either to the whole instance or to a single project. New identities get **no role by default** (deny-by-default); the bootstrap identity that predates RBAC is granted `owner`.
- **Access tokens carry a scope** (a capability list). The effective permission for a request is **role capabilities ∩ token scope** — both must allow the action. An empty token scope inherits the role's full capabilities.
- **Fail closed:** anything unresolved → denied. A `401` means the token didn't authenticate; a `403` means it authenticated but lacks the capability.
- **Transport asymmetry (important):** over the **Unix socket there is no auth layer at all** — connecting locally is implicit local-user trust. Over **TCP every protected route requires a bearer token.** This is why the first identity/token is bootstrapped over the socket (no chicken-and-egg) and why the browser dashboard (which can only use TCP) always needs a minted token.

More detail: [rbac.md](rbac.md).

---

## 8. The daemon

`cryptal-daemon` is an axum 0.8 server. It is the only component that does I/O beyond the storage file.

### Transports

- **Unix domain socket** (default, all platforms but Windows) — `cryptal.sock`, mode 0600, no auth. This is the local-first path.
- **Windows named pipe** — the equivalent on Windows (implemented but **unverified** — there is no CI to run it; see §16).
- **TCP**, optional (`--listen-tcp <addr>`), **TLS on by default** via `axum_server` + rustls with an auto-generated self-signed ECDSA P-256 cert (SANs for loopback + the bind IP), or `--no-tls` for loopback-only plaintext. Only the TCP path attaches the auth middleware.

A **singleton lock** (`cryptal.lock` flock) ensures one daemon per user owns the default socket; a second instance refuses to start.

### Request pipeline

1. **Auth middleware** (`auth.rs`, TCP only): parse `Authorization: Bearer`, verify the token (Argon2id, expiry, scope), resolve the identity's effective role caps for the target project, intersect with the token scope, inject the `Identity` into request extensions or reject (401/403). Every failure is audited.
2. **Route handler**: validates input, calls `Storage`, returns a typed proto DTO.
3. **Side effects**: mutations append to the audit log and publish a `ServerEvent` to the broadcast bus.

### API surface (all under `/v1`)

Health, OpenAPI, projects, environments, folders, secrets (+ versions, restore, prune, tags), personal-secrets, tags, imports, identity-kinds, identities, tokens, members (RBAC), audit, events (SSE), admin (key rotation + status), dynamic-secrets (providers + leases). The full reference is [http-api.md](http-api.md); the machine-readable spec is served unauthenticated at **`GET /v1/openapi.json`** (utoipa-generated, now covering admin + dynamic-secrets too).

### Live events (SSE)

`GET /v1/events` is a Server-Sent Events stream over the broadcast bus. Each `ServerEvent` carries only **metadata** (`kind`, `project`, `env`, `path`, `name`, `ts`) — never a secret value — so it's safe to fan out. `secret.put`, `secret.delete`, `secret.restore`, and the personal-secret variants are emitted. The TUI and web feed consume it (the web uses a fetch-based reader because the browser's native `EventSource` can't set the auth header).

### Scheduler

An opt-in background task (`scheduler.rs`) that, when enabled by env/flags: auto-rotates the KMS key when it's older than a threshold, emits a reminder when the root key is overdue, and **sweeps expired dynamic-secret leases** (revoking the upstream DB role). All off by default.

### Embedded web UI

Behind the `web-ui` cargo feature, the built React app (`web/dist`) is embedded via `rust-embed` and served same-origin with a strict CSP and an SPA fallback that never shadows `/v1/*`. Off by default so a plain `cargo build` needs no Node.

More detail: [architecture.md](architecture.md).

---

## 9. The HTTP API in brief

- **Base:** `/v1`, JSON in/out, errors as RFC-7807 `ProblemDetails`.
- **Auth:** `Authorization: Bearer cryp_…` over TCP; nothing over UDS.
- **Shape:** REST resource tree mirroring §5 (`/v1/projects/{slug}/environments/{env}/secrets…`), with `mask=true` on list endpoints to omit plaintext for browse-only views.
- **Discoverability:** `/v1/openapi.json`.

The CLI, SDK, TUI, and web client are all thin wrappers over this one API.

---

## 10. Key management & rotation

- **`POST /v1/admin/rotate-kms-key`** (owner) — generates a new KMS key and re-wraps every project DEK under it. Secrets are untouched.
- **`POST /v1/admin/rotate-root-key`** (owner) — re-wraps the KMS key under a new root key. If the root key is file-backed it's persisted to `root.key`; if env-backed, the new key is returned **once** and you must set `CRYPTAL_ROOT_KEY` and restart.
- **`GET /v1/admin/rotation-status`** — per-key age, policy, due-ness, rotation count.
- **Scheduled** (opt-in): the daemon can auto-rotate the KMS key on an age policy and remind about an overdue root key.

CLI: `cryptal admin rotate-kms-key | rotate-root-key | rotation-status`. Also exposed in the TUI (Rotation screen) and web dashboard (Admin → Rotation).

---

## 11. Dynamic secrets

On-demand, expiring credentials instead of long-lived stored ones. Current provider: **PostgreSQL**.

- **Register a provider** (`PUT …/dynamic-secrets/providers/{name}`): kind `postgres`, a default TTL, an **admin DSN** (sealed at rest under the project DEK, never returned), and optional creation/revocation SQL templates. Defaults: `CREATE ROLE "{{username}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';` and `DROP ROLE IF EXISTS "{{username}}";`.
- **Issue credentials** (`POST …/providers/{name}/creds`): the daemon connects to Postgres with the admin DSN, creates a short-lived role, and returns a **one-time** `{username, password, expires_at}`. The password is never stored; a `dynamic_lease` row tracks the issuance.
- **Revoke** (`POST …/leases/{id}/revoke`) runs the revocation SQL (drops the role) and marks the lease revoked. The optional **lease-sweeper** (`--lease-sweep-secs N`) auto-revokes expired leases.
- **Caveat:** the Postgres provider connects with `NoTls` today — use it only against trusted/loopback databases.

To exercise it you need a real reachable Postgres whose admin DSN can `CREATE ROLE`. More detail: [dynamic-secrets.md](dynamic-secrets.md).

---

## 12. The interfaces

### CLI — `cryptal`

Local-first: with no remote configured it resolves the local socket and **auto-spawns the daemon** if needed (via `cryptal-connect`). Command groups: `status`, `login`/`logout`, `init`, `secrets` (get/set/list/delete), `run` (exec a command with secrets injected as env vars), `export` (dotenv/json/shell), `projects`, `environments`, `folders`, `tags`, `imports`, `identities`, `identity-kinds`, `tokens`, `members`, `admin` (rotation), `audit`, `dynamic-secrets`. A `.cryptal` file pins the project/env/path context for a directory. Remote daemons via `--url/--token` + TLS trust flags. More: [cli.md](cli.md).

### Python SDK — `cryptal`

A PyO3 wrapper over `cryptal-client`: `c = cryptal.Client(); c.projects.create("demo", "Demo"); c.secrets.get(...)`, including `inject_env` to populate `os.environ`. More: [python-sdk.md](python-sdk.md).

### Terminal UI — `cryptal-tui`

A ratatui app (Elm-style, panic-safe terminal restore). Browse projects → environments → folders → secrets; reveal a value on demand (held only in memory, cleared on navigation); edit/create/delete secrets and folders; restore versions; an **Admin hub** (`m`) for members, identities, tokens, key rotation, and dynamic-secrets — including the mint-token / issue-creds / rotate-root flows that show a secret **once** in a copy-now modal. A live SSE feed pane, audit screen, and filtering. More: [tui.md](tui.md).

### Web dashboard

A small React + Vite + TypeScript SPA, **served by the daemon** over its TCP/TLS port (the browser can't use the socket). Security posture matching the rest of cryptal:

- **Token in memory only** — you paste a minted `cryp_…` token; it lives in React state, never `localStorage`/cookie, cleared on Lock/reload.
- **Strict CSP** (`default-src 'self'`), no inline scripts; the live feed uses a fetch-based SSE reader so it can send the auth header.
- **Reveal-on-demand** — browse uses `mask=true` so plaintext is never shipped until you explicitly reveal one secret.
- Full surface: browse + reveal, writes (set/delete/restore/create-folder), and Admin (members, identities, tokens, rotation, dynamic-secrets) with one-time-secret modals.

Bring-up: `npm ci && npm run build` in `web/`, build the daemon `--features web-ui`, run it with `--listen-tcp`, mint a token, open the URL. More: [web-ui.md](web-ui.md).

---

## 13. End-to-end flows

**Write then read a secret (local):**
`cryptal secrets set DB_PASS hunter2` → CLI → daemon over UDS → `Storage` seals the value under the project DEK (AAD-bound), writes a `secret_version`, appends an audit event, publishes `secret.put` → later `cryptal secrets get DB_PASS` reads, unseals, expands any `${refs}`, returns plaintext.

**Remote access with a token:**
Mint over the socket (`cryptal tokens mint --identity <id> --scope 'secrets:*:read'`) → start the daemon with `--listen-tcp` (TLS) → a remote client sends `Authorization: Bearer cryp_…` → `auth::layer` verifies the token, intersects scope ∩ role, allows the read.

**Issue dynamic DB credentials:**
Register a Postgres provider (admin DSN sealed) → `POST …/creds` → daemon connects to Postgres, `CREATE ROLE … VALID UNTIL …`, returns one-time `{username, password}` → app connects to Postgres with them → at expiry the sweeper (or a manual revoke) `DROP ROLE`s them.

**Rotate keys with zero downtime:**
`cryptal admin rotate-kms-key` → new KMS key, re-wrap all project DEKs (secrets untouched) → reads/writes continue working immediately.

---

## 14. Running it

**Build & local quickstart:**
```bash
cargo build --release -p cryptal-daemon          # the daemon
cargo run -p cryptal-cli -- status               # CLI auto-spawns the daemon over UDS
cargo run -p cryptal-cli -- projects create demo "Demo"
cargo run -p cryptal-cli -- secrets set --project demo --env dev API_KEY s3cr3t
cargo run -p cryptal-cli -- secrets get --project demo --env dev API_KEY
```

**Web dashboard:**
```bash
cd web && npm ci && npm run build && cd ..
cargo build --release -p cryptal-daemon --features web-ui
# stop any auto-spawned daemon holding the default socket first, then:
./target/release/cryptal-daemon --listen-tcp 127.0.0.1:8443 --no-tls
# bootstrap if the store is empty, then mint a token over the socket:
cargo run -p cryptal-cli -- identities create --name admin --kind user
cargo run -p cryptal-cli -- members assign --identity <id> --role owner
cargo run -p cryptal-cli -- tokens mint --identity <id> --scope '*:*:*'
# open http://127.0.0.1:8443/ and paste the cryp_… secret (not the token id)
```

**Files on disk** (resolved via the `dirs` crate; no system-wide files, no root):

| File | Purpose |
|---|---|
| `cryptal.db` (+`-wal`/`-shm`) | the encrypted SQLite store |
| `root.key` (0600) | base64 32-byte root key — **back this up; losing it loses everything** |
| `cryptal.sock` / named pipe | the daemon's local listener |
| TLS cert/key | auto-generated self-signed material for the TCP listener |

Per-platform paths and operational notes: [operations.md](operations.md).

---

## 15. Project status & roadmap

**Shipped:**
- **Backend** complete through Phase 4: full storage/crypto, references, personal secrets, imports, RBAC, audit, SSE, OpenAPI, key rotation, scheduled rotation, and dynamic secrets (Postgres).
- **CLI** + **Python SDK** — full management surface.
- **Terminal UI** — phases 5.A–5.D: browse, secret writes, admin read, admin writes (incl. one-time-secret flows). Feature-complete.
- **Web dashboard** — phases 3.A–3.C: browse + reveal, writes, admin surfaces (incl. one-time-secret reveals). Feature-complete.
- OpenAPI coverage extended to the admin + dynamic-secrets routes.

**Known limitations / future work** (none planned, all open):
- The Postgres dynamic provider connects with `NoTls` (trusted/loopback only) — a TLS-to-DB option is future work.
- Only PostgreSQL dynamic secrets today (MySQL/others are future work).
- The Windows named-pipe transport is implemented but **unverified** (no hosted CI).
- There is **no hosted CI**; checks run locally via the `justfile` (`just lint`, `just test`).
- Personal-secret writes are exposed in the CLI but not yet in the TUI/web write surfaces.

Live roadmap: [roadmap.md](roadmap.md).

---

## 16. Security model & caveats (read before trusting it with real secrets)

- **The root key is everything.** `root.key` (0600) wraps the whole hierarchy. Back it up securely; lose it and the data is unrecoverable by design.
- **The Unix socket is implicit local trust.** Anyone who can connect to your socket can read your secrets — that's the local-first model. Don't expose the socket; don't run the daemon as a shared user.
- **TCP needs tokens and (by default) TLS.** Scoped, expiring, revocable `cryp_…` tokens; a self-signed cert you trust once. Use `--no-tls` only on loopback.
- **The browser holds the token in memory**, behind a strict CSP, with reveal-on-demand — but a token in JS is XSS-exposed if the CSP is ever weakened, so keep the dashboard same-origin and loopback/trusted-network only.
- **Dynamic-secrets DB connection is `NoTls`** today — trusted/loopback databases only.
- **Windows transport is provisional/unverified.**

Full treatment: [security-model.md](security-model.md).

---

## 17. Repository layout & contributing

```
crates/
  cryptal-core/      storage, crypto, rbac, references, migrations
  cryptal-proto/     wire DTOs
  cryptal-daemon/    axum server, transports, routes, scheduler, web embed
  cryptal-client/    async HTTP client + SSE
  cryptal-connect/   connect/config/context resolution (CLI + TUI)
  cryptal-cli/       the `cryptal` binary
  cryptal-tui/       the `cryptal-tui` binary
  cryptal-py/        Python SDK (PyO3)
web/                 React + Vite + TS dashboard (embedded into the daemon)
docs/                this document + topic docs + per-phase design records
justfile             local checks: `just lint`, `just test`, web-* recipes
deny.toml            supply-chain policy (cargo-deny)
```

- **Quality bar:** clippy `-D warnings` clean (not just passing tests), `cargo fmt`, `cargo-deny` advisories + licenses clean, `cargo audit`. The web app: `tsc --noEmit`, ESLint, Vitest, `npm audit --omit=dev`, no inline scripts.
- **No hosted CI** — run `just lint` and `just test` locally; `cryptal-py` is built/tested via `maturin` (it can't link `libpython` under a plain `cargo build`).
- **Development style:** each feature has a design record under `docs/`, is implemented in small reviewed commits, and is reviewed end-to-end before merge.

---

## 18. Where to go next

| Topic | Doc |
|---|---|
| Architecture & subsystems | [architecture.md](architecture.md) |
| Security & key hierarchy | [security-model.md](security-model.md) |
| RBAC, roles, capabilities | [rbac.md](rbac.md) |
| HTTP API reference | [http-api.md](http-api.md) |
| Secret references (`${…}`) | [references.md](references.md) |
| Dynamic secrets | [dynamic-secrets.md](dynamic-secrets.md) |
| CLI usage | [cli.md](cli.md) |
| Python SDK | [python-sdk.md](python-sdk.md) |
| Terminal UI | [tui.md](tui.md) |
| Web dashboard | [web-ui.md](web-ui.md) |
| Operations / file locations | [operations.md](operations.md) |
| Roadmap & status | [roadmap.md](roadmap.md) |
| Doc index | [index.md](index.md) |

Per-feature design records (the "why" behind each phase) are the dated `docs/*-design.md` files.
