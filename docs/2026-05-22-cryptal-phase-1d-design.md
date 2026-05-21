# Cryptal Phase 1.D — Identity + Access Tokens (Design)

**Date:** 2026-05-22
**Issue:** [#6](https://github.com/wazag/cryptal/issues/6)
**Status:** Approved
**Predecessor:** Phase 1.C3 (folder imports, PR #23 merged)
**Successors:** 1.D2 (actor_id wiring, #8) · 1.D3 (audit writes, #7) · 1.D4 (personal secrets, #5) · 1.D5 (TCP+TLS auth gate, #9)

---

## 1. Goal

Lay the identity + access-token foundation. After 1.D:

- Identities can be created, listed, updated, deleted via HTTP API.
- Identity kinds (e.g. `user`, `service-account`) are an extensible lookup table managed via API.
- Access tokens can be minted (plaintext shown ONCE), listed (meta only), and revoked.
- `Storage::verify_token(plaintext)` resolves a plaintext token to its `Identity`, ready to be called from 1.D5's auth middleware.

**Out of scope (issues filed):** auth gate enforcement on the daemon (#9, 1.D5), `actor_id` plumbing through writes (#8, 1.D2), audit log writes (#7, 1.D3), personal secrets (#5, 1.D4), capability semantics enforcement (1.D5), MFA / WebAuthn (#24, 2.x).

---

## 2. Architecture (delta from 1.C3)

New / modified files:

| File | Change |
|---|---|
| `cryptal-core/migrations/V004__identity_kind.sql` | new — add lookup table, seed, rebuild `identity` with FK |
| `cryptal-core/src/storage/identity_kinds.rs` | new — kind CRUD |
| `cryptal-core/src/storage/identities.rs` | new — identity CRUD, token mint/list/revoke, `verify_token` |
| `cryptal-core/src/storage/mod.rs` | declare new modules |
| `cryptal-core/src/domain.rs` | add `Identity`, `IdentityKind`, `AccessTokenMeta`, `AccessTokenMint`, `Capability` |
| `cryptal-core/src/crypto.rs` | add `random_token`, `hash_token`, `verify_token` (Argon2id) |
| `cryptal-core/src/lib.rs` | re-exports |
| `cryptal-proto/src/lib.rs` | DTOs + `Capability::parse` + redacted `Debug` for mint response |
| `cryptal-daemon/src/identity_kinds.rs` | new — 3 routes |
| `cryptal-daemon/src/identities.rs` | new — 5 identity routes + 3 token routes |
| `cryptal-daemon/src/main.rs` | merge new routers |
| `cryptal-client/src/lib.rs` | client methods mirroring HTTP surface |
| `cryptal-py/src/lib.rs` + `python/cryptal/__init__.py` | Python bindings, dataclasses, redacted `__repr__` |

No new dependencies (`argon2 0.5` is already in `cryptal-core/Cargo.toml` from 1.A).

The daemon does **not** enforce token auth in this phase. UDS continues to trust filesystem perms. 1.D5 wires actual auth middleware that calls `Storage::verify_token`.

---

## 3. Storage & schema

### V004 migration

SQLite can't `ALTER TABLE ADD CONSTRAINT`. Rebuild `identity` to attach the new FK.

```sql
-- 1. Lookup table.
CREATE TABLE identity_kind (
  slug        TEXT PRIMARY KEY,
  description TEXT,
  created_at  INTEGER NOT NULL
);

-- 2. Seed defaults.
INSERT INTO identity_kind (slug, description, created_at) VALUES
  ('user',            'Human user',                (CAST(strftime('%s','now') AS INTEGER) * 1000)),
  ('service-account', 'Machine / CI / automation', (CAST(strftime('%s','now') AS INTEGER) * 1000));

-- 3. Rebuild identity with FK to identity_kind(slug).
CREATE TABLE identity_new (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  kind        TEXT NOT NULL REFERENCES identity_kind(slug),
  created_at  INTEGER NOT NULL
);
INSERT INTO identity_new (id, name, kind, created_at)
  SELECT id, name, kind, created_at FROM identity;
DROP TABLE identity;
ALTER TABLE identity_new RENAME TO identity;
```

V001's `identity` table is empty in practice, so the copy is a no-op.

### Validation

- `identity_kind.slug` — `[a-z0-9_-]+`, 1..=64 chars.
- `identity.name` — 1..=128 chars, free-form UTF-8 (display name).
- `identity.kind` — must exist in `identity_kind` (FK enforced by SQLite).
- `Capability` per scope element — exactly 3 segments separated by `:`, each `[a-z0-9_*-]+`, 1..=64 chars per segment. Wildcards (`*`) allowed in any segment.

### Storage signatures (`cryptal-core`)

```rust
impl Storage {
    // identity_kind
    pub fn create_identity_kind(&self, slug: &str, description: Option<&str>) -> Result<IdentityKind>;
    pub fn list_identity_kinds(&self) -> Result<Vec<IdentityKind>>;
    pub fn delete_identity_kind(&self, slug: &str) -> Result<()>;

    // identity
    pub fn create_identity(&self, name: &str, kind: &str) -> Result<Identity>;
    pub fn get_identity(&self, id: &str) -> Result<Identity>;
    pub fn list_identities(&self) -> Result<Vec<Identity>>;
    pub fn update_identity(&self, id: &str, new_name: Option<&str>, new_kind: Option<&str>) -> Result<Identity>;
    pub fn delete_identity(&self, id: &str) -> Result<()>;

    // access_token
    pub fn mint_token(
        &self,
        identity_id: &str,
        scope: &[Capability],
        expires_at: Option<i64>,
    ) -> Result<AccessTokenMint>;

    pub fn list_tokens_for_identity(&self, identity_id: &str) -> Result<Vec<AccessTokenMeta>>;
    pub fn revoke_token(&self, token_id: &str) -> Result<()>;

    /// Verify plaintext token. Returns owning Identity if valid + not expired + not revoked.
    /// Not exposed via HTTP. Called by 1.D5 middleware.
    pub fn verify_token(&self, plaintext: &str) -> Result<Identity>;
}
```

### `verify_token` flow

1. Parse plaintext: must start with `cryp_`, rest is base64url-no-pad of 32 bytes. Malformed → `NotFound`.
2. Iterate stored token rows (LIMIT 1000). For each row run `argon2_verify(plaintext, row.token_hash)`.
3. On match: check `expires_at` (skip if `< now()`), return identity.
4. No match → `NotFound`.
5. Best-effort `UPDATE access_token SET last_used_at = ? WHERE id = ?` on the matched row (ignore failures).

**Performance note.** Argon2 verify is ~50 ms; the loop is O(N). Acceptable for ≤100 tokens per daemon. Will revisit in 1.D5 if load demands (e.g. SHA-256 prefilter column). Tracked separately when 1.D5 starts.

### Revocation

Hard delete the row. No `revoked_at` column. `verify_token` simply won't find it.

### Cascades

- V001 already has `access_token.identity_id REFERENCES identity(id) ON DELETE CASCADE`.
- `identity.kind` has no cascade — deleting a kind in use surfaces as `Invalid("identity_kind in use")`.

---

## 4. Crypto (`cryptal-core/src/crypto.rs`)

```rust
const TOKEN_PREFIX: &str = "cryp_";
const TOKEN_BYTES: usize = 32;

pub fn random_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; TOKEN_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    format!("{}{}", TOKEN_PREFIX, base64_url_no_pad(&buf))
}

pub fn hash_token(plaintext: &str) -> Result<String> {
    use argon2::{Argon2, PasswordHasher};
    use argon2::password_hash::{SaltString, rand_core::OsRng};
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plaintext.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| CoreError::Crypto(format!("argon2 hash: {e}")))
}

pub fn verify_token(plaintext: &str, phc_hash: &str) -> bool {
    use argon2::{Argon2, PasswordVerifier};
    use argon2::password_hash::PasswordHash;
    let Ok(parsed) = PasswordHash::new(phc_hash) else { return false; };
    Argon2::default().verify_password(plaintext.as_bytes(), &parsed).is_ok()
}
```

- Argon2 params: default = Argon2id, m=19 MiB, t=2, p=1 (OWASP recommended).
- Token entropy: 32 bytes from `OsRng` = 256 bits. Full plaintext = `cryp_` + 43 base64url chars = **48 chars**.
- Stored as the Argon2 PHC string (self-describing algorithm + params + salt) in `access_token.token_hash`. Allows future param bumps without schema change.

**Plaintext lifecycle:**
1. `random_token()` produces plaintext.
2. `hash_token(plaintext)` → PHC string persisted.
3. Plaintext returned in `AccessTokenMint` once, in the HTTP response.
4. Plaintext is never logged. `AccessTokenMintResponse` has manual `Debug` that prints `token: "<redacted>"`.

---

## 5. HTTP API

JSON in/out under UDS. Error shape unchanged: `{ "error": "...", "code": "..." }`.

### `/v1/identity-kinds`

| Method | Path | Body | Response |
|---|---|---|---|
| `POST` | `/v1/identity-kinds` | `{ "slug": "bot", "description": "..." }` | `201 IdentityKindDto` |
| `GET` | `/v1/identity-kinds` | — | `200 [IdentityKindDto]` |
| `DELETE` | `/v1/identity-kinds/{slug}` | — | `204` |

Delete returns `400 Invalid` if the kind is referenced by any identity.

### `/v1/identities`

| Method | Path | Body | Response |
|---|---|---|---|
| `POST` | `/v1/identities` | `{ "name": "...", "kind": "user" }` | `201 IdentityDto` |
| `GET` | `/v1/identities` | — | `200 [IdentityDto]` |
| `GET` | `/v1/identities/{id}` | — | `200 IdentityDto` |
| `PATCH` | `/v1/identities/{id}` | `{ "name"?: "...", "kind"?: "..." }` | `200 IdentityDto` |
| `DELETE` | `/v1/identities/{id}` | — | `204` (cascades tokens) |

### Tokens

| Method | Path | Body | Response |
|---|---|---|---|
| `POST` | `/v1/identities/{id}/tokens` | `{ "scope": ["project:*:read"], "expires_at"?: 1735689600000 }` | `201 AccessTokenMintResponse` |
| `GET` | `/v1/identities/{id}/tokens` | — | `200 [AccessTokenMetaDto]` |
| `DELETE` | `/v1/tokens/{token_id}` | — | `204` |

**Mint response shape:**

```json
{
  "token": "cryp_AbCdEf...",
  "meta": {
    "id": "01H...",
    "identity_id": "01H...",
    "scope": ["project:*:read"],
    "expires_at": null,
    "created_at": 1716336000000,
    "last_used_at": null
  }
}
```

### Error mapping

| Core error | HTTP |
|---|---|
| `NotFound("identity:...")` | 404 |
| `NotFound("identity_kind:...")` | 404 |
| `NotFound("access_token:...")` | 404 |
| `Invalid(msg)` (bad slug, bad capability, kind-in-use) | 400 |

### Audit log

Not written this phase. 1.D3 (#7) wires writes.

---

## 6. Rust client + Python SDK

### `cryptal-client`

```rust
// identity kinds
pub fn create_identity_kind(&self, slug: &str, description: Option<&str>) -> Result<IdentityKindDto>;
pub fn list_identity_kinds(&self) -> Result<Vec<IdentityKindDto>>;
pub fn delete_identity_kind(&self, slug: &str) -> Result<()>;

// identities
pub fn create_identity(&self, name: &str, kind: &str) -> Result<IdentityDto>;
pub fn list_identities(&self) -> Result<Vec<IdentityDto>>;
pub fn get_identity(&self, id: &str) -> Result<IdentityDto>;
pub fn update_identity(&self, id: &str, name: Option<&str>, kind: Option<&str>) -> Result<IdentityDto>;
pub fn delete_identity(&self, id: &str) -> Result<()>;

// tokens
pub fn mint_token(&self, identity_id: &str, scope: &[String], expires_at: Option<i64>) -> Result<AccessTokenMintResponse>;
pub fn list_tokens(&self, identity_id: &str) -> Result<Vec<AccessTokenMetaDto>>;
pub fn revoke_token(&self, token_id: &str) -> Result<()>;
```

### Python (`cryptal-py`)

```python
client = cryptal.Client()

client.create_identity_kind("bot", description="CI bot")
client.list_identity_kinds()
client.delete_identity_kind("bot")

ident = client.create_identity(name="ci-prod", kind="service-account")
client.list_identities()
client.get_identity(ident.id)
client.update_identity(ident.id, name="ci-prod-v2")
client.delete_identity(ident.id)

mint = client.mint_token(
    identity_id=ident.id,
    scope=["project:*:read", "project:myapp:write"],
    expires_at=None,
)
print(mint.token)   # cryp_xxx — only chance to see it
client.list_tokens(ident.id)
client.revoke_token(mint.meta.id)
```

### Python dataclasses

```python
@dataclass
class IdentityKind:
    slug: str
    description: str | None
    created_at: int

@dataclass
class Identity:
    id: str
    name: str
    kind: str
    created_at: int

@dataclass
class AccessTokenMeta:
    id: str
    identity_id: str
    scope: list[str]
    expires_at: int | None
    created_at: int
    last_used_at: int | None

@dataclass
class AccessTokenMint:
    token: str
    meta: AccessTokenMeta

    def __repr__(self) -> str:
        return f"AccessTokenMint(token='<redacted>', meta={self.meta!r})"
```

Same Python exception hierarchy as 1.C3 — no new types.

---

## 7. Testing

### `cryptal-core` storage tests

`tests/identity_kinds.rs`:
- V004 migration produces seeded `user` + `service-account` rows.
- Bad slug → `Invalid`.
- Duplicate slug → `Invalid`.
- Delete kind not in use → ok.
- Delete kind in use by any identity → `Invalid("identity_kind in use")`.

`tests/identities.rs`:
- Create with unknown kind → `Invalid` (FK fail).
- Create / get / list / update name / update kind / delete happy paths.
- Delete cascades tokens.
- Update with unknown kind → `Invalid`.

`tests/tokens.rs`:
- `mint_token` returns plaintext starting with `cryp_`, length 48.
- Persisted hash starts with `$argon2id$`.
- `verify_token(plaintext)` returns the right identity and updates `last_used_at`.
- `verify_token(wrong)` → `NotFound`.
- `verify_token(revoked)` → `NotFound`.
- `verify_token(expired)` → `NotFound`.
- Bad capability format on mint → `Invalid`.
- `list_tokens_for_identity` returns meta only — no plaintext fields exist on the type.
- Revoke deletes; second revoke → `NotFound`.

### `cryptal-proto`

- `Capability::parse("project:myapp:read")` ok.
- Parse rejects: `"nope"`, `"a:b:c:d"`, `"PROJECT:x:read"`, empty segment.
- `AccessTokenMintResponse` `Debug` output contains `<redacted>`, never plaintext.
- DTOs round-trip via serde JSON.

### `cryptal-daemon` HTTP tests

`tests/identity_kinds_http.rs` — POST / GET / DELETE happy + bad slug 400 + delete-in-use 400.
`tests/identities_http.rs` — full CRUD + unknown kind 400 + unknown id 404.
`tests/tokens_http.rs` — mint returns `{token, meta}`, list returns meta only (no `token` key), DELETE works, double-DELETE → 404, bad capability → 400, `expires_at` accepted and stored.

### `cryptal-client`

End-to-end against a spun-up daemon in a tempdir, one pass per method group.

### `cryptal-py` pytest

`python/tests/test_identities.py`:
- Full CRUD on kinds + identities.
- `mint.token.startswith("cryp_")`.
- `repr(mint)` does NOT contain the plaintext.
- `list_tokens` exposes no plaintext attribute.
- Revoke happy path.

### Coverage discipline

- Every error branch in storage gets at least one test.
- `verify_token` paths: valid / expired / revoked / unknown / malformed.
- Tests assert prefix + length + roundtrip rather than equality with a captured plaintext, so test output capture never leaks the token.

---

## 8. Deferred items (issues filed)

| Item | Issue | Phase |
|---|---|---|
| Auth-gate enforcement on daemon | [#9](https://github.com/wazag/cryptal/issues/9) | 1.D5 |
| `actor_id` plumbing through writes | [#8](https://github.com/wazag/cryptal/issues/8) | 1.D2 |
| Audit log writes | [#7](https://github.com/wazag/cryptal/issues/7) | 1.D3 |
| Personal secrets | [#5](https://github.com/wazag/cryptal/issues/5) | 1.D4 |
| TCP listener + TLS | [#9](https://github.com/wazag/cryptal/issues/9) | 1.D5 |
| Capability semantics enforcement (scope→action match) | (open under 1.D5) | 1.D5 |
| MFA / WebAuthn | [#24](https://github.com/wazag/cryptal/issues/24) | 2.x |
| Argon2 verify O(N) prefilter | (file at 1.D5 start if needed) | 2.x |
