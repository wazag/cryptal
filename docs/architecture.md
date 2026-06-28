# Architecture

## Crates

| Crate | Responsibility |
|---|---|
| `cryptal-core` | SQLite storage layer, all crypto primitives + key hierarchy, RBAC, references, domain structs, schema migrations |
| `cryptal-proto` | Shared serde-annotated request/response DTOs (+ utoipa schemas), no logic |
| `cryptal-daemon` | Axum HTTP server. Registers routes, auth/RBAC middleware, UDS / named-pipe / optional TCP+TLS listeners, single-instance lock, scheduler, embedded web UI |
| `cryptal-client` | Async Hyper-based HTTP client (UDS + TCP/TLS) and SSE consumer. Used by the CLI, TUI, and Python binding |
| `cryptal-connect` | Connection / config / context resolution shared by the CLI and TUI (target, `cli.toml`, `.cryptal` context, daemon auto-spawn) |
| `cryptal-cli` | The `cryptal` command-line binary (clap) |
| `cryptal-tui` | The `cryptal-tui` terminal UI binary (ratatui) |
| `cryptal-py` | PyO3 extension module (`cryptal.cryptal_rust`). Bridges `cryptal-client` into Python |

The browser web dashboard lives in `web/` (React + Vite + TypeScript) and is embedded into the daemon binary behind the `web-ui` cargo feature.

The Python package (`python/cryptal/`) wraps `cryptal-py` with thin API classes (`ProjectsAPI`, `SecretsAPI`, …) and the `auto_daemon` module that transparently launches the daemon binary if it is not already running.

## Data model

```mermaid
flowchart TB
    P1["project"]
    E1["environment<br/>(ordered by position)"]
    F1["folder<br/>(hierarchical, slash-separated path)"]
    SS["secret (type=shared)<br/>shared secrets"]
    SV1["secret_version<br/>version history"]
    SP["secret (type=personal, owner_identity_id=X)<br/>personal secrets"]
    SV2["secret_version"]
    P1 --> E1 --> F1
    F1 --> SS --> SV1
    F1 --> SP --> SV2

    P2["project"]
    T["tag<br/>project-scoped labels; attached to secrets via secret_tag"]
    P2 --> T

    P3["project"]
    E2["environment"]
    F2["folder"]
    FI["folder_import<br/>points to another (env, path) within the same project"]
    P3 --> E2 --> F2 --> FI

    IK["identity_kind<br/>user-defined categories (e.g. 'human', 'ci-bot')"]
    I["identity<br/>named principal with a kind"]
    AT["access_token<br/>bearer token (argon2id hash stored); carries scope list"]
    I --> AT
    IK -.- I

    KMS["kms_key<br/>single-row table; wrapped KMS key"]
    AL["audit_log<br/>append-only event log"]
```

### IDs

All domain object IDs are ULIDs (monotonic, lexicographically sortable, URL-safe). Timestamps are Unix milliseconds (`INTEGER`).

## Crypto hierarchy

cryptal uses three key layers. Every encryption operation uses AES-256-GCM with a unique random nonce. The AAD (Additional Authenticated Data) binds each ciphertext to its structural position, preventing swapping or transplantation attacks.

```mermaid
flowchart TB
    RK["Root Key (RK)<br/>32 random bytes, stored as base64 in root.key (mode 0600)<br/>Loaded at daemon start. Env override: CRYPTAL_ROOT_KEY"]
    KK["KMS Key (KK)<br/>encrypted under RK<br/>AAD: cryptal:v1:kms-key<br/>Stored as nonce||ciphertext in kms_key table (single row)"]
    PDK["Project DEK (PDK)<br/>encrypted under KK, one per project<br/>AAD: cryptal:v1:project-dek:&lt;project_id&gt;<br/>Stored as dek_wrapped BLOB on the project row<br/>Cached in memory (PdkCache) after first use"]
    SV["Secret value<br/>encrypted under PDK<br/>AAD: cryptal:v1:secret:&lt;secret_id&gt;:v&lt;version&gt;<br/>Stored as (value_ct, value_nonce) on secret and secret_version rows"]
    RK -->|"wraps"| KK
    RK -->|"wraps"| PDK
    PDK -->|"wraps"| SV
```

The version number in the secret-value AAD means that restoring a version re-encrypts it under a new nonce but the AAD still binds to the original version number, preventing version-swap attacks.

### Token hashing

Access token plaintexts are `cryp_` + base64url-no-pad(32 random bytes) — 48 characters, 256 bits of entropy. Only the argon2id PHC hash is stored in the database (`access_token.token_hash`). The plaintext is shown once at mint time and never stored.

## Transports

### Event bus

The daemon maintains a `tokio::sync::broadcast` channel (capacity 256) shared via `AppState`. After every successful secret mutation (put, delete, restore — shared and personal), the handler publishes a `ServerEvent { kind, project, env, path, name, ts }` on this bus. `GET /v1/events` subscribes to the channel and streams events to the client as Server-Sent Events. Consumers that fall more than 256 events behind receive a `Lagged` skip but remain connected.

### OpenAPI spec

`GET /v1/openapi.json` (no auth) serves the utoipa-generated OpenAPI 3.x document at runtime. The spec is registered on the public router alongside `/v1/health`. All route groups are covered: projects, environments, folders, secrets (shared + personal), tags, imports, identities, tokens, members, audit, events, **admin** (key rotation), and **dynamic-secrets** (providers and leases).

### Unix-domain socket (always active)

The daemon binds a Unix-domain socket (Linux/macOS) or a Windows named pipe at startup. Default paths:

| Platform | Default path |
|---|---|
| Linux | `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `/tmp/cryptal-<uid>.sock`) |
| macOS | `$TMPDIR/cryptal-<uid>.sock` |
| Windows | `\\.\pipe\cryptal-<USERNAME>` (named pipe; **provisional — implemented but not yet validated; no CI / Windows runner**) |

UDS/named-pipe connections are considered locally trusted. **No authentication middleware is applied on the UDS/pipe path.** All protected routes are reachable without a bearer token over these local transports.

The singleton guarantee on Windows is enforced by `ServerOptions::first_pipe_instance(true)` instead of the advisory lock file used on Unix.

Override with `--socket <path>` or `CRYPTAL_SOCKET`.

### TCP + TLS (optional)

Enabled with `--listen-tcp <addr:port>` or `CRYPTAL_LISTEN_TCP`. TLS is required for non-loopback binds; `--no-tls` is accepted only for loopback addresses.

On the TCP path, all protected routes are wrapped in `auth::layer` middleware that:
1. Extracts the `Authorization: Bearer <token>` header.
2. Verifies the token against the argon2id hash in the database.
3. Checks the token's scope list against the required `(domain, action)` for the route.
4. Records the auth outcome in `audit_log`.

TLS certificate material:
- User-supplied: `--tls-cert <path> --tls-key <path>` (PEM).
- Auto-generated: self-signed ECDSA cert persisted at `<config_dir>/tls/server.cert.pem`. SANs include `127.0.0.1`, `::1`, `localhost`, and the bind IP if non-loopback.

Clients pin the server using either the certificate file path or the SHA-256 fingerprint printed at daemon startup.

## Auth and capability model

Capabilities follow the format `<domain>:<resource>:<action>`. Each segment is `[a-z0-9_*-]+`, max 64 chars. Wildcards (`*`) are allowed in any segment:

```
secrets:*:read       — read any secret
projects:myapp:write — write to project myapp
*:*:*                — full access
```

**Domains:** `projects`, `environments`, `folders`, `secrets`, `tags`, `imports`, `identity-kinds`, `identities`, `tokens`, `members`, `audit`, `admin`, `dynamic-secrets`.

**Actions:** `read`, `write`, `delete`, `admin`.

Route → required action mapping:
- `GET`, `HEAD` → `read`
- `POST`, `PUT`, `PATCH` → `write`
- `DELETE` → `delete`
- Certain sensitive routes override the default: `POST /v1/identities`, `PATCH /v1/identities/{id}`, `DELETE /v1/identities/{id}`, `POST /v1/identity-kinds`, `DELETE /v1/identity-kinds/{slug}`, `POST /v1/identities/{id}/tokens`, `DELETE /v1/tokens/{id}` all require `admin`.

The resource segment of a capability is **not enforced** at the route level (coarse domain+action enforcement) — `token_scope_allows` matches on `(domain, action)` and ignores the resource segment. Fine-grained per-resource scoping is possible future work; the current model is fail-closed and correct for the registered routes.

### Personal secrets

Personal secrets are owned by the authenticated identity (`owner_identity_id`) and are isolated at the storage level. On TCP, personal-secret routes require a valid bearer token so the daemon knows who the owner is. On UDS the actor identity is determined by the token in the request body where present, otherwise nil (personal-secret routes that require ownership return **HTTP 400 Bad Request** on UDS without a token, because the daemon cannot determine the owner).

## Single-instance lock

The daemon acquires an advisory file lock (`<socket-path>.lock`) on startup. A second daemon instance attempting to start on the same socket will fail with a clear error. The OS releases the lock on process exit (clean or crash).

## Web dashboard

When the daemon is compiled with `--features web-ui`, it embeds the React SPA (`web/dist/`) via `rust-embed` and serves it as a fallback handler registered after all `/v1/…` API routes. The SPA is served at every path that does not match an API route — enabling client-side routing — while all existing API endpoints continue to resolve normally.

**Serving model:**

- `/assets/<hash>.*` — content-hashed Vite bundles; served with `cache-control: public, max-age=31536000, immutable`.
- `index.html` and all unrecognised paths — SPA shell; served with `cache-control: no-cache`.
- `../` path traversal segments — rejected (return `None`).

**Security headers** (applied to every response via `security_headers` Axum middleware):

```
content-security-policy: default-src 'self'; object-src 'none'; base-uri 'self';
                         frame-ancestors 'none'; form-action 'self'; connect-src 'self'
x-content-type-options: nosniff
referrer-policy: no-referrer
x-frame-options: DENY
cross-origin-opener-policy: same-origin
```

The CSP's `connect-src 'self'` means the SPA can only make fetch/SSE requests back to the same origin — no external data exfiltration is possible even if a dependency were compromised.

**Frontend architecture:** Vite + React 19 + React Router 7, written in TypeScript. Token lives in React context (`useState`), never in browser storage. All SSE is via `fetch` + `ReadableStream` rather than the native `EventSource` API (which cannot set an `Authorization` header). See [docs/web-ui.md](web-ui.md) for the full operational guide.
