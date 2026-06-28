# Security Model

## Threat model (summary)

cryptal is designed for local developer use and small team deployments where the daemon runs on a host you control. The primary threats addressed are:

- **Database theft**: stolen/copied `cryptal.db` is useless without the root key.
- **Secret value swap/transplant**: AAD binds each ciphertext to its structural position (project, secret ID, version); a ciphertext moved to a different slot fails to decrypt.
- **Token replay**: tokens are argon2id-hashed before storage; database reads do not reveal usable tokens.
- **Token scope escalation**: each token carries a capability scope enforced on every TCP request.
- **Accidental cleartext logging**: `SecretWithValue`, `SecretVersionWithValue`, `AccessTokenMint`, and `Key32` all have manual `Debug` impls that redact sensitive fields.
- **Two-daemon race**: a single-instance advisory lock prevents concurrent daemon writes to the same database.

Threats **not** in scope for Phase 1:
- Compromise of the host OS (root key + running daemon memory are accessible to a root attacker).
- Network adversary between TCP client and daemon (mitigated but not formally audited).

---

## Cryptographic details

### Primitives

| Primitive | Use |
|---|---|
| AES-256-GCM | All authenticated encryption (key wrapping + secret values) |
| argon2id (PHC) | Access token hashing |
| ECDSA P-256 | Auto-generated TLS certificate key |
| SHA-256 | TLS certificate fingerprint; token prefilter index (lookup key only) |
| CSPRNG (getrandom) | Key generation, nonces, token bytes |

All key material uses zeroize-on-drop (`zeroize` crate) to minimise in-memory lifetime.

### Key hierarchy

See [architecture.md — Crypto hierarchy](architecture.md#crypto-hierarchy) for the full diagram.

Three-layer structure:

1. **Root Key (RK):** 32 random bytes, base64-encoded, stored at `<config_dir>/cryptal/root.key` (mode 0600). Also loadable via `CRYPTAL_ROOT_KEY` env var. Losing this file makes all data permanently unrecoverable.

2. **KMS Key (KK):** 32 random bytes, encrypted under RK with AAD `"cryptal:v1:kms-key"`. Stored in the `kms_key` table (single row: nonce||ciphertext). The KK is decrypted once at daemon start and held in memory.

3. **Project DEK (PDK):** 32 random bytes per project, encrypted under KK with AAD `"cryptal:v1:project-dek:<project_id>"`. Stored on the `project.dek_wrapped` column. Decrypted on first use and cached in a process-lifetime in-memory `PdkCache`.

**Secret values** are encrypted under the PDK with AAD `"cryptal:v1:secret:<secret_id>:v<version>"`. The version number in the AAD prevents ciphertext from one version being substituted for another.

**Dynamic-provider connection blobs** (the admin DSN for a dynamic-secret provider) are sealed under the project's PDK with AAD `"cryptal:v1:dynamic-config:<config_id>"`, binding the sealed connection JSON to its provider-config row.

All ciphertext blobs are stored as `nonce || ciphertext` (12 bytes nonce, then the GCM ciphertext including 16-byte auth tag).

### Nonces

All nonces are 12 bytes from the OS CSPRNG (`getrandom`). AES-256-GCM nonce reuse under the same key would be catastrophic; cryptal avoids it by:
- Generating a fresh nonce per `seal()` call.
- Including the version number in the AAD so each version write generates independent material.

---

## Access tokens

Token format: `cryp_` + base64url-no-pad(32 random bytes) = 48 characters total, 256 bits of entropy.

Stored in `access_token.token_hash` as an argon2id PHC string (`$argon2id$v=19$m=19456,t=2,p=1$...`). The salt is per-token (generated at mint time). Default argon2 parameters are used (memory: 19 MiB, iterations: 2, parallelism: 1).

An unsalted SHA-256 digest of the plaintext is also stored at mint time in `access_token.token_sha256` (indexed). This is safe as an indexed lookup key because the tokens carry 256 bits of CSPRNG entropy, making the digest non-brute-forceable — the same approach used by GitHub and Stripe. On verification, the daemon computes `SHA-256(plaintext)` and performs a single indexed lookup to find the candidate row, then runs Argon2id to confirm the credential. This reduces verification from O(n_tokens) Argon2 operations to O(1). Argon2id remains the actual credential check (defense in depth); SHA-256 is only the index. Rows minted before migration V010 have `token_sha256 IS NULL` and authenticate via a fallback linear scan; the digest is opportunistically backfilled on first successful verify.

The plaintext is returned once at mint and never stored. `AccessTokenMint` has a redacting `Debug` impl.

### Token scopes

Scope is a list of capability strings (`<domain>:<resource>:<action>`). Wildcards are supported in every segment. At verification time, the daemon checks whether any scope in the token's list satisfies the required `(domain, action)` for the requested route.

The resource segment is not yet enforced (coarse-grained). Fine-grained resource scoping is a Phase 2 item.

Token expiry: optional Unix-millisecond timestamp. Expired tokens are rejected.

### Token revocation

`DELETE /v1/tokens/{id}` marks a token as revoked by deleting its row. There is no token blacklist — revocation is authoritative.

---

## Audit log

Every mutation and auth event writes a row to `audit_log`:

| Field | Content |
|---|---|
| `id` | ULID |
| `ts` | Unix milliseconds |
| `actor_id` | Identity ID of the caller (null for UDS anonymous or failed auth) |
| `action` | Verb string, e.g. `secret:create`, `auth:success`, `auth:forbidden` |
| `project_id` / `environment_id` | Context where applicable |
| `resource_path` | HTTP path or storage path |
| `metadata_json` | JSON blob with extra fields (e.g. `remote_addr`, `method`) |

Auth events (missing/malformed/invalid/forbidden) are recorded by the auth middleware on a **best-effort** basis, outside any request transaction — a failed audit write is logged and ignored, and does not block the request's (typically error) response.

Mutation events are written **inside** the storage transaction for the operation. If the transaction rolls back (e.g. constraint violation), the audit row rolls back too — no phantom audit entries. (The transactional guarantee applies to mutation events only, not the best-effort auth events above.)

The audit log is queryable via `GET /v1/audit` (see [http-api.md](http-api.md#audit)). Requires `audit:*:read` scope on TCP.

---

## TCP/TLS and cert pinning

The daemon auto-generates an ECDSA P-256 self-signed certificate on first TCP start, stored at `<config_dir>/cryptal/tls/server.cert.pem` (mode 0644) and `server.key.pem` (mode 0600). SANs: `127.0.0.1`, `::1`, `localhost`, and the bind IP if non-loopback.

The SHA-256 fingerprint is logged at startup:
```
trust this server with: --tls-server-cert /path/to/server.cert.pem (or pin fingerprint aabbcc...)
```

Clients must provide one of:
- **Certificate path** (`trust_cert_path` / `CRYPTAL_TRUST_CERT`): the full PEM file is loaded and its DER bytes pinned.
- **Fingerprint** (`trust_fingerprint` / `CRYPTAL_TRUST_FINGERPRINT`): 64-hex-char SHA-256 of the cert DER.
- **System roots** (`trust_system_roots=True` / `CRYPTAL_TRUST_SYSTEM=1`): trusts the OS CA store (only appropriate when using a CA-signed cert).

`--no-tls` is accepted only for loopback binds and logs a warning. It must not be used in production.

---

## UDS trust model

Unix-domain socket connections are assumed to originate from the local user. No auth middleware is applied. An attacker who can connect to the socket can read all secrets. Protect the socket with filesystem permissions (the socket is created with per-user paths and the daemon does not set explicit socket permissions beyond OS defaults).

Personal-secret routes require identity context even over UDS — if the request carries no bearer token, the handler returns **HTTP 400 Bad Request** because it cannot determine the owner.
