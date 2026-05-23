# Cryptal Phase 1.D5 — Auth Gate + TCP/TLS Listener (Design)

**Date:** 2026-05-23
**Issue:** [#9](https://github.com/wazag/cryptal/issues/9)
**Status:** Approved
**Predecessor:** Phase 1.D (identity + access tokens, PR #25 merged)
**Successors:** 1.D2 (`actor_id` plumbing, #8) · 1.D3 (audit log writes, #7) · 1.D4 (personal secrets, #5) · future: per-endpoint fine-grained capability enforcement (to be filed) · future: rate limiting (to be filed) · future: TLS hot reload (to be filed).

---

## 1. Goal

Add an authenticated TCP+TLS listener to cryptal so the daemon is usable beyond the local UDS. After 1.D5:

- Daemon optionally binds a TCP listener (`--listen-tcp <addr:port>`) in addition to the UDS.
- TCP requests require a valid bearer token; UDS requests do not.
- TLS is on by default for TCP (auto-generated self-signed cert) and can be overridden with user-supplied PEM.
- Coarse-domain capability enforcement at the gate (`<domain>:<resource>:<action>`, resource ignored, action checked).
- Per-route capability annotations recorded for future fine-grained enforcement.
- Failed auth attempts write minimal audit rows.

**Out of scope (issues filed or to be filed):** fine-grained per-route capability enforcement, rate limiting, `actor_id` plumbing on writes (#8 / 1.D2), full audit log writes on mutations (#7 / 1.D3), TLS hot reload, mTLS / client-cert auth, ACME / Let's Encrypt cert provisioning, token expiry refresh on the client side.

---

## 2. Architecture (delta from 1.D)

New / modified files:

| File | Change |
|---|---|
| `cryptal-daemon/src/tls.rs` | new — load-or-generate self-signed cert + key, return `rustls::ServerConfig`. |
| `cryptal-daemon/src/auth.rs` | new — axum middleware: bearer parse → `verify_token` → coarse scope check → attach `Identity` to request extensions. |
| `cryptal-daemon/src/capability.rs` | new — `Domain` enum, `Action` enum, HTTP-method default mapping, path-prefix → domain inference, `token_scope_allows` matcher, `RouterCapExt` annotation API. |
| `cryptal-daemon/src/listener.rs` | extend with `bind_tcp_tls(addr, rustls_config) -> impl Stream`. Keep existing `bind_unix`. |
| `cryptal-daemon/src/main.rs` | new CLI flags + run two `axum::serve` instances when `--listen-tcp` is set. |
| `cryptal-daemon/src/error.rs` | extend `ApiError` with `Unauthorized` + `Forbidden { detail }` variants (RFC 7807 mapping). |
| `cryptal-daemon/src/*.rs` (every route file) | add `.require_cap(Domain::X, Action::Y)` annotations on the routes that deviate from the HTTP-verb default. |
| `cryptal-core/src/storage/audit.rs` | new — single method `record_auth_event(...)`. Writes to existing `audit_log` table (V001). |
| `cryptal-core/src/domain.rs` | add `Action` and `AuthOutcome` enums + re-export from `lib.rs`. |
| `cryptal-client/src/lib.rs` | refactor `Client` to enum over `Uds` / `Tcp`. New `tcp(url)` constructor + `TcpClientBuilder`. Auth header injection on TCP. `ClientError` adds `Tls`, `Unauthorized`, `Forbidden`. |
| `cryptal-py/src/lib.rs` + `python/cryptal/__init__.py` | extend `Client.__init__` with TCP kwargs + env-var fallback + refusal cases. New `PermissionError` mapping for 401/403. |

**No new storage migrations.** `audit_log` table exists since V001.

**New dependencies:**

- `rcgen = "0.13"` — pure-Rust self-signed cert + key generator.
- `rustls = "0.23"` + `tokio-rustls = "0.26"` — TLS termination on server and client.
- `axum-server = "0.7"` with `tls-rustls` feature — `bind_rustls(addr, RustlsConfig)` server compatible with axum 0.8.
- `hyper-rustls = "0.27"` — client side TLS layer for `cryptal-client` (already uses `hyper`).

None of these touch the pinned `time = 0.3.36` / `url = 2.4.1` constraints.

UDS path **unchanged**: no middleware applied to the UDS router, same trust model (filesystem perms `0600`).

---

## 3. CLI + configuration

### New `cryptal-daemon` flags

```
--listen-tcp <addr:port>    Optional. e.g. 127.0.0.1:8443 or 0.0.0.0:8443.
                            Omit = UDS only (current behaviour).
--tls-cert <path>           Optional. PEM-encoded cert chain. Override auto-gen.
--tls-key <path>            Optional. PEM-encoded private key. Override auto-gen.
                            Both must be present together; one without the other = startup error.
--no-tls                    Disable TLS on TCP listener (plaintext HTTP).
                            REFUSED if --listen-tcp address is non-loopback.
                            Useful only for testing behind a reverse proxy.
```

Existing flags (`--data-dir`, `--socket`) are untouched.

### Env-var equivalents (precedence: CLI > env)

`CRYPTAL_LISTEN_TCP`, `CRYPTAL_TLS_CERT`, `CRYPTAL_TLS_KEY`, `CRYPTAL_NO_TLS=1`.

### Auto-gen cert storage

Default location: `$XDG_CONFIG_HOME/cryptal/tls/server.cert.pem` + `server.key.pem`. Same config dir that holds `root.key` today. Key file mode `0600`, cert file mode `0644`.

Generated on first `--listen-tcp` invocation when both files are absent. Reused on subsequent starts. Subject `CN=cryptal-daemon`. SAN list `["127.0.0.1", "::1", "localhost"]` plus the bind address if it isn't loopback. Validity 10 years. ECDSA P-256.

Partial-state (one PEM exists, the other doesn't) = startup error. We don't regenerate to avoid masking a deletion mistake.

### Startup log line (printed once when TLS is on)

```
TCP listener: https://127.0.0.1:8443
TLS fingerprint (SHA-256): a1:b2:c3:...:ff
Trust this server with: cryptal-client --tls-server-cert /path/to/server.cert.pem
                        (or pin fingerprint a1b2c3...ff)
```

### Refusal matrix

| Combo | Result |
|---|---|
| `--listen-tcp` absent | UDS only, no TLS code paths exercised. |
| `--listen-tcp 127.0.0.1:8443` (no cert flags) | TLS, auto-gen cert. |
| `--listen-tcp 127.0.0.1:8443 --tls-cert X --tls-key Y` | TLS, user-supplied cert. |
| `--listen-tcp 127.0.0.1:8443 --tls-cert X` (no key) | Startup error: "tls-cert and tls-key must be provided together". |
| `--listen-tcp 127.0.0.1:8443 --no-tls` | Plaintext HTTP on TCP. WARN logged. |
| `--listen-tcp 0.0.0.0:8443 --no-tls` | Startup error: "--no-tls refused for non-loopback bind". |
| `--listen-tcp 0.0.0.0:8443` (no cert flags) | TLS, auto-gen cert with public IP in SANs. |

`--no-tls` on loopback is a deliberate dev-only escape hatch.

---

## 4. Auth middleware

Applied **only** to the TCP router, and on the TCP router only to the *protected* sub-routes. Public routes (currently just `GET /v1/health`) are merged into a separate sub-router without the auth layer, then both sub-routers are merged together before being served:

```rust
// inside main.rs for the TCP listener:
let public   = Router::new().route("/v1/health", get(health::get_health));
let protected = Router::new()
    .merge(projects::router())
    .merge(/* ... all other resource routers ... */)
    .layer(axum::middleware::from_fn_with_state(state.clone(), auth::layer));
let tcp_app  = public.merge(protected).with_state(state);
```

The UDS router omits the auth layer entirely.

### Token presentation

- `Authorization: Bearer cryp_<base64url>` — RFC 6750 form.
- No alternative cookie / query-param paths.
- Missing or malformed header → 401.

### Per-request flow

1. Extract `Authorization` header. Absent → 401 + audit row (`AuthOutcome::Missing`).
2. Strip `Bearer ` prefix. Anything else → 401 + audit row (`AuthOutcome::Malformed`).
3. Call `storage.verify_token(plaintext)` (already exists from 1.D). On error → 401 + audit row (`AuthOutcome::Invalid`).
4. Look up route-required `(domain, action)` from the per-route annotation table (§5). Public routes never reach this middleware (they're on the un-layered sub-router); inside the middleware every route has a `(domain, action)`.
5. Call `capability::token_scope_allows(identity.scopes, domain, action)`. False → 403 + audit row (`AuthOutcome::Forbidden`). True → continue.
6. Insert `Identity` into request extensions so handlers can `Extension(identity): Extension<Identity>` it. Not used by any 1.D5 handler; pre-wired for 1.D2.
7. Pass through to the inner handler.

### Audit row shape (auth events only)

```
audit_log row written for any outcome != Success:
  id:             ulid
  ts:             now_ms
  actor_id:       Some(identity.id) if step 3 succeeded; None otherwise
  action:         "auth:<outcome>"  e.g. "auth:missing", "auth:forbidden"
  project_id:     NULL
  environment_id: NULL
  resource_path:  route path (e.g. "/v1/secrets")
  metadata_json:  {"remote_addr": "...", "method": "GET"}
```

Successful auths are **not** audited at the gate — too noisy. 1.D3 will record per-action audit on the storage operations themselves.

### Error body shape

- **401:** `ProblemDetails { type: "/errors/unauthorized", title: "Unauthorized", status: 401, detail: None }`. `detail` is `None` to avoid leaking which sub-case (missing vs malformed vs invalid). Audit log holds the precise reason.
- **403:** `ProblemDetails { type: "/errors/forbidden", title: "Forbidden", status: 403, detail: Some("token scope does not permit <domain>:<action>") }`. The detail is non-secret and useful for debugging.

### Performance note

Every authenticated TCP request pays one Argon2 verify (~50ms at default params). For local dev, fine; for production-ish loads, this WILL bite. The SHA-256 prefilter optimization called out in the 1.D design is the proper fix and will be filed as a follow-up.

---

## 5. Capability matcher + per-route annotations

### Domain enumeration

```rust
pub enum Domain {
    Projects,
    Environments,
    Folders,
    Secrets,
    Tags,
    Imports,
    IdentityKinds,
    Identities,
    Tokens,
    Audit,    // forward-looking; no routes today
}

pub enum Action { Read, Write, Delete, Admin }
```

Wire form in token scopes is lowercase kebab: `"projects"`, `"identity-kinds"`, `"identities"`, …

### HTTP-method → action default

| Method | Action |
|---|---|
| `GET`, `HEAD` | `Read` |
| `POST`, `PUT`, `PATCH` | `Write` |
| `DELETE` | `Delete` |

`Admin` is never inferred. Explicit annotation only.

### Path-prefix → domain inference

| Prefix | Domain |
|---|---|
| `/v1/projects/{p}/environments/{e}/folders/imports/...` | `Imports` |
| `/v1/projects/{p}/environments/{e}/secrets/...` | `Secrets` |
| `/v1/projects/{p}/environments/{e}/folders/...` | `Folders` |
| `/v1/projects/{p}/environments/...` | `Environments` |
| `/v1/projects/{p}/tags/...` | `Tags` |
| `/v1/projects/...` | `Projects` |
| `/v1/identity-kinds/...` | `IdentityKinds` |
| `/v1/identities/...` | `Identities` |
| `/v1/tokens/...` | `Tokens` |
| `/v1/health` | _no annotation, public_ |

Prefix matching is longest-prefix-wins. Inference table is the fallback when a route lacks an explicit annotation.

### Per-route annotation API

```rust
trait RouterCapExt {
    fn require_cap(self, domain: Domain, action: Action) -> Self;
}
```

Stored as a `HashMap<(Method, PathTemplate), (Domain, Action)>` built at router construction time. The middleware consults this table at request time; absence falls through to inferred default.

### Routes that need explicit annotation

| Route | HTTP | Inferred | Annotation | Why |
|---|---|---|---|---|
| `POST /v1/identities/{id}/tokens` | POST | `(identities, write)` | `(tokens, admin)` | Minting tokens is admin-grade on the tokens domain. |
| `DELETE /v1/tokens/{id}` | DELETE | `(tokens, delete)` | `(tokens, admin)` | Revocation is management. |
| `POST /v1/identity-kinds` | POST | `(identity-kinds, write)` | `(identity-kinds, admin)` | Governance. |
| `DELETE /v1/identity-kinds/{slug}` | DELETE | `(identity-kinds, delete)` | `(identity-kinds, admin)` | Governance. |
| `POST /v1/identities` | POST | `(identities, write)` | `(identities, admin)` | Identity create. |
| `DELETE /v1/identities/{id}` | DELETE | `(identities, delete)` | `(identities, admin)` | Identity delete. |
| `PATCH /v1/identities/{id}` | PATCH | `(identities, write)` | `(identities, admin)` | Identity update. |
| `GET /v1/health` | GET | n/a | **public** | Liveness probe (no annotation, middleware skips auth + scope). |

All other routes (projects / env / folder / secret / tag / import CRUD plus identity READ + token READ) use the HTTP-verb default.

### Matcher algorithm

```rust
pub fn token_scope_allows(
    scopes: &[Capability],
    required_domain: &str,
    required_action: Action,
) -> bool {
    for cap in scopes {
        if cap.domain != "*" && cap.domain != required_domain {
            continue;
        }
        // resource segment intentionally ignored in coarse enforcement
        let action_str = required_action.as_str();
        if cap.action == "*" || cap.action == action_str {
            return true;
        }
    }
    false
}
```

Wildcards:
- `*:*:*` = root.
- `secrets:*:*` = full access on the secrets domain.
- `*:*:read` = read everywhere (monitoring identity).
- Resource segment is ignored; annotations record the resource so a later phase can enable resource matching without re-annotating.

Method handling:
- `OPTIONS` → no required cap; passes through (CORS preflight).
- `HEAD` → `Read` (consistent with `GET`).

---

## 6. TLS cert lifecycle

### Generation path

Triggered when `--listen-tcp` is set, `--no-tls` is not, and `--tls-cert/--tls-key` were not provided.

```
1. If both files exist at $CRYPTAL_CONFIG_DIR/tls/server.{cert,key}.pem → load + use.
2. If neither exists → generate via rcgen:
   - ECDSA P-256 key
   - Subject CN=cryptal-daemon
   - SANs: ["127.0.0.1", "::1", "localhost"] + <bind-addr if non-loopback>
   - Validity: not-before=now, not-after=now+10 years
   - Extensions: KeyUsage(DigitalSignature, KeyEncipherment), ExtKeyUsage(ServerAuth)
3. Write key with mode 0600, cert with mode 0644.
4. Log the fingerprint line (§3).
5. If one file exists but not the other → startup error.
```

### User-supplied path

`--tls-cert <pem> --tls-key <pem>`. Both required together. `rustls` validates key/cert pair at `ServerConfig` build. No filesystem writes; user manages rotation.

### Rotation

No in-process rotation in 1.D5. Restart picks up new files. Document the restart story; file a follow-up issue for hot reload.

### Validity rationale

10 years on the auto-gen cert. This is a pinning cert, not a CA-issued cert. Browsers and CAs cap validity at ~13 months; pinning relationships don't care.

### Client trust modes

Exactly one of:
- **Cert path** (`--tls-server-cert <pem>` / `trust_cert_file=...`) — load PEM as the only trust anchor.
- **Fingerprint pin** (`--tls-server-fingerprint sha256:...` / `trust_fingerprint=...`) — strict SHA-256 leaf check.
- **System trust** (`--tls-system-roots` / `trust_system_roots=True`) — useful when user supplied a CA-issued cert via `--tls-cert`.

`insecure-skip-verify` is intentionally not offered.

### Library choices

- `rcgen = "0.13"` — pure Rust, ~25 KB compiled, ECDSA P-256 + PEM output.
- `rustls = "0.23"` + `tokio-rustls = "0.26"`.
- `axum-server = "0.7"` with `tls-rustls` feature.
- `hyper-rustls = "0.27"` for the client side.

ECDSA P-256 chosen over RSA: smaller, faster, universally supported by modern clients.

### Fingerprint encoding

- Startup log: lowercase hex with colons (`a1:b2:c3:...:ff`).
- Config files / env vars: either with-colons or `sha256:...` prefix without colons. Both forms parse identically client-side.

---

## 7. Client + Python SDK

### `cryptal-client` (Rust)

```rust
impl Client {
    pub fn unix(socket_path: impl AsRef<Path>) -> Self;       // existing, unchanged
    pub fn tcp(url: &str) -> TcpClientBuilder;                // new
}

pub struct TcpClientBuilder {
    url: Url,
    token: Option<String>,
    trust: Option<TlsTrust>,
}

pub enum TlsTrust {
    PinnedCert(PathBuf),
    PinnedFingerprint([u8; 32]),
    SystemRoots,
}

impl TcpClientBuilder {
    pub fn token(self, plaintext: &str) -> Self;
    pub fn trust_cert_file(self, path: impl AsRef<Path>) -> Self;
    pub fn trust_fingerprint_sha256(self, fp: [u8; 32]) -> Self;
    pub fn trust_system_roots(self) -> Self;
    pub fn build(self) -> Result<Client>;
}
```

`Client` becomes `enum Client { Uds { … }, Tcp { url, token, rustls_config } }`. `raw()` dispatches on the variant. The TCP variant adds `Authorization: Bearer <token>` to every request; UDS never adds it. Per-resource methods (`create_project`, `mint_token`, …) call `raw()` and are transport-agnostic.

### `ClientError` additions

- `Tls(rustls::Error)`
- `Unauthorized`
- `Forbidden { detail: Option<String> }`

### `cryptal-py` (Python SDK)

`Client.__init__` extended:

```python
client = cryptal.Client(
    # Existing UDS modes (unchanged):
    socket="/path/to/cryptal.sock",
    auto_spawn=True,

    # New TCP mode (mutually exclusive with socket/auto_spawn):
    url="https://127.0.0.1:8443",
    token="cryp_...",
    trust_cert_path="/path/to/cert.pem",   # exactly one of these three:
    trust_fingerprint="a1b2...ff",
    trust_system_roots=True,
)
```

Env-var fallbacks (read when the corresponding kwarg is `None`): `CRYPTAL_URL`, `CRYPTAL_TOKEN`, `CRYPTAL_TRUST_CERT`, `CRYPTAL_TRUST_FINGERPRINT`, `CRYPTAL_TRUST_SYSTEM=1`.

### Refusals at construction

- `url` set AND `socket` set → `ValueError`.
- `url` set AND no token → `ValueError`.
- `url` set AND zero trust modes → `ValueError`.
- `url` set AND >1 trust modes → `ValueError`.
- `url` set without `https://` AND host is non-loopback → `ValueError`.

### Error mapping

- 401 → `PermissionError`.
- 403 → `PermissionError`. (Python doesn't distinguish.)

### Unchanged surfaces

- All `*API` namespaces (`c.projects`, `c.secrets`, `c.tokens`, …) work identically over TCP.
- `auto_daemon.py` is unaffected. Auto-spawn is UDS-only.

### Filed follow-ups

- Token caching / refresh on the client when the server returns 401.
- Client TLS cert hot reload (today, build once at construction).

---

## 8. Testing

### `cryptal-daemon` unit tests

`tests/capability.rs`:
- HTTP-method → action default mapping (GET/HEAD → Read; POST/PUT/PATCH → Write; DELETE → Delete; OPTIONS → None).
- Path-prefix → domain inference for all 9 domains.
- `token_scope_allows` matrix:
  - `["*:*:*"]` allows any (domain, action).
  - `["secrets:*:*"]` allows secrets domain only.
  - `["*:*:read"]` allows read on any domain, refuses write.
  - `["secrets:*:write"]` refuses `secrets:*:delete` and `secrets:*:admin`.
  - Resource segment ignored (token `secrets:app1:read` allows `secrets:app2:read`).
  - Empty scope list refuses everything.

`tests/tls.rs`:
- `generate_self_signed` produces a cert+key pair that loads into `rustls::ServerConfig`.
- Validity is between 9 years and 10 years 1 day.
- SAN list contains `127.0.0.1`, `::1`, `localhost`, plus any bind address supplied.
- Regenerate-from-existing returns the same fingerprint twice.

### `cryptal-client` e2e tests (real-daemon spawn)

`tests/e2e_tcp_auth.rs`:
- Spawn daemon with `--listen-tcp 127.0.0.1:0`; resolve actual bound port from log/config.
- Mint a token via UDS with scope `["*:*:*"]`; build TCP client pinning the daemon's auto-gen cert.
- Happy path: project CRUD over TCP.
- Missing token → 401.
- Wrong token → 401.
- Insufficient scope (`["projects:*:read"]` POSTing a project) → 403.
- Coarse-domain enforcement (`["projects:*:write"]` GETting /v1/secrets) → 403.
- Admin enforcement (`["identities:*:write"]` POSTing /v1/identities) → 403.
- `GET /v1/health` works WITHOUT a token over TCP.

`tests/e2e_tcp_tls.rs`:
- Wrong fingerprint → `ClientError::Tls`.
- Cert pinning by file succeeds.
- Plaintext TCP on non-loopback refused at daemon startup.

`tests/e2e_uds_unauthenticated.rs`:
- UDS continues to work without a token (regression of 1.D's behaviour).

`tests/e2e_audit_auth.rs`:
- After a 401 over TCP, an `audit_log` row exists with `action = "auth:missing"`. (Read via storage in the test.)

### `cryptal-py` pytest

`tests/python/test_tcp_e2e.py`:
- Build SDK client in TCP mode; run a project lifecycle (mirrors UDS tests).
- One test per construction refusal case.
- Skips on Windows (consistent with existing conftest pattern).

### Coverage discipline

- Every middleware decision branch (missing / malformed / invalid / forbidden / pass) gets ≥1 test.
- Every CLI refusal in §3 gets a test (assert non-zero exit + stderr keyword).
- TLS auto-gen path: spawn daemon in a fresh tempdir, watch `tls/` populate.
- TLS reuse path: spawn twice in the same tempdir; fingerprint stable.

### Intentionally not tested

- Rate limiting (deferred).
- TLS hot reload (deferred).
- mTLS / client cert auth (deferred).
- Audit-log shape beyond `action` and `actor_id` (1.D3 owns the full schema).

---

## 9. Deferred items (issues to file)

| Item | Why deferred |
|---|---|
| Per-endpoint fine-grained capability enforcement | Annotation lands now (recorded in the side table); enforcement is a flag-flip + matcher upgrade in a later phase. |
| Rate limiting on TCP (token bucket per identity) | Not needed until exposed beyond loopback. |
| TLS hot reload / SIGHUP | Watcher + atomic-swap race window not worth solving for a "restart picks up new files" deployment. |
| mTLS / client-cert auth | Bearer-only for now; mTLS is a follow-up if a real use case appears. |
| ACME / Let's Encrypt cert provisioning | Out of scope for a local-first tool. |
| Client-side token refresh on 401 | SDK takes a plaintext token; expiry mid-session = error. Document; revisit if it becomes painful. |
| SHA-256 prefilter for `verify_token` | Already flagged in the 1.D design as the right optimization once it bites; not bitten yet. |
| `actor_id` plumbing on writes | Already issue #8 (1.D2). 1.D5 puts `Identity` in request extensions so 1.D2 has the wire ready. |
| Full audit-log writes on all mutations | Already issue #7 (1.D3). 1.D5 ships the minimal write path; 1.D3 expands callers. |
