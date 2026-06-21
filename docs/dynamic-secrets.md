# Dynamic Secrets

Dynamic secrets generate **short-lived database credentials on demand** instead of storing long-lived ones. An operator registers a *provider* (an admin DSN + SQL templates + default TTL) for a project; clients request a credential; the daemon creates a time-bounded Postgres role and returns `{username, password, expires_at}` **once**. The credential is tracked as a *lease* and auto-revoked when it expires.

This cut ships one provider kind (`postgres`) behind a `DynamicProvider` trait so additional backends (MySQL, etc.) can be added later without reworking the surface.

---

## Provider configuration model

A *provider config* is registered per-project. It holds:

| Field | Description |
|---|---|
| `name` | Unique name within the project (e.g. `primary`) |
| `kind` | Provider kind (`postgres` only in this cut) |
| `default_ttl_secs` | Default credential lifetime in seconds |
| `creation_sql` | SQL template for creating a role (see below) |
| `revocation_sql` | SQL template for dropping a role |
| `created_at` / `updated_at` | Timestamps (ms) |

The **admin DSN** (including the password) is **sealed at rest under the project DEK** (AES-256-GCM). It is never returned in any list or read operation — not by the API, not by the CLI.

### SQL templates

Templates use `{{username}}`, `{{password}}`, and `{{expiration}}` (RFC3339 UTC) as placeholders. Both variables are constrained to `[A-Za-z0-9_]`, making plain substitution safe. SQL templates are operator-trusted — they are not sanitised by Cryptal.

**Default creation template:**
```sql
CREATE ROLE "{{username}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';
```

**Default revocation template:**
```sql
DROP ROLE IF EXISTS "{{username}}";
```

Extend the creation template with `GRANT` statements to give the role access to specific schemas or tables.

---

## CLI — `cryptal dynamic-secrets`

All subcommands require a project context (`--project / -p` or `CRYPTAL_PROJECT` or `.cryptal`).

### Provider management

```bash
# Register or update a provider (DSN is sealed immediately, never echoed)
cryptal dynamic-secrets provider set primary \
  --kind postgres \
  --dsn "postgres://admin:pw@localhost/mydb" \
  --ttl 3600 \
  [--creation-sql path/to/create.sql] \
  [--revocation-sql path/to/revoke.sql]

# List providers (no DSN in output)
cryptal dynamic-secrets provider list [--json]

# Delete a provider (prompts unless --yes)
cryptal dynamic-secrets provider delete primary [--yes]
```

### Issuing credentials

```bash
# Issue credentials (password shown once to stdout)
cryptal dynamic-secrets creds primary [--ttl 1800] [--json]
```

Without `--json`:
```
WARNING: credentials shown once — store them securely.

username:   cryptal_01j...
password:   Xk9...
expires_at: 2026-06-21 14:30
```

With `--json`, the response is the raw `{username, password, expires_at}` object.

**The password is shown exactly once.** It is not stored anywhere in Cryptal. If you lose it, issue a new credential and revoke the old lease.

### Lease management

```bash
# List active leases (password is never shown)
cryptal dynamic-secrets leases list [--all] [--json]

# Revoke a lease (prompts unless --yes)
cryptal dynamic-secrets leases revoke <lease-id> [--yes]
```

`--all` includes leases that have already been revoked.

---

## Lease lifecycle

```
issue → active (expires_at in future)
     → expired (expires_at in past, revoked_at NULL)
     → revoked (revoked_at set, provider DROP executed)
     → revoke_error (provider failed; retried on next sweep pass)
```

1. **Issue** (`POST .../creds`): daemon generates a unique username + password, calls `CREATE ROLE ...` on the upstream database, records the lease in SQLite (password never stored), returns `{username, password, expires_at}` once.
2. **Active**: lease is live. The database role exists with `VALID UNTIL` set.
3. **Expired**: `expires_at` has passed but `revoked_at` is still NULL. The role may still exist in the database (Postgres enforces `VALID UNTIL` at login time, so expired roles cannot authenticate). The sweeper or a manual revoke call will clean it up.
4. **Revoked**: `DROP ROLE IF EXISTS` was called and `revoked_at` is set.
5. **Revoke error**: provider call failed (e.g. network error, admin DSN unreachable). `revoke_error` is set; the lease will be retried on the next sweep pass.

---

## Lease sweeper (`CRYPTAL_LEASE_SWEEP_SECS`)

The daemon includes an optional background sweeper that periodically revokes expired leases. Enable it with:

```bash
CRYPTAL_LEASE_SWEEP_SECS=300 cryptal-daemon  # sweep every 5 minutes
```

Or via CLI flag:
```bash
cryptal-daemon --lease-sweep-secs 300
```

**Default: disabled** (0 or unset). This is opt-in, like the key-rotation scheduler.

When enabled, on each tick the sweeper:
1. Queries up to 100 expired unrevoked leases (`expires_at <= now AND revoked_at IS NULL`).
2. For each lease: loads its provider config, decrypts the DSN, calls `DROP ROLE IF EXISTS <username>`.
3. On success: marks the lease `revoked_at = now`.
4. On failure: sets `revoke_error`, logs a warning, leaves the lease for the next pass.
5. Logs a summary (`lease-sweep: pass complete total_expired=N revoked=M`).

A single bad lease or unreachable database never aborts the whole sweep — errors are per-lease and the sweep continues.

---

## Audit actions

Every mutation records an audit row. The metadata never includes the DSN or the password.

| Action | When |
|---|---|
| `dynamic:config-put` | Provider registered or updated |
| `dynamic:config-delete` | Provider deleted |
| `dynamic:lease-issue` | Credentials issued |
| `dynamic:lease-revoke` | Lease revoked (actor: identity id or `scheduler`) |

---

## Security limitations

**This cut ships with the following known limitations:**

- **NoTls to the database** — the daemon connects to Postgres with `NoTls` (no TLS/SSL). Register providers only over trusted, loopback, or private-network database connections. TLS-to-DB is a planned follow-up.
- **Per-operation connections** — the daemon opens and closes a Postgres connection per credential issue/revoke operation (no connection pool). This is suitable for low-frequency credential issuance; high-throughput workloads are out of scope for this cut.
- **Admin DSN scope** — the admin DSN is sealed per-provider under the project DEK. Rotating the project DEK (via `cryptal admin rotate-kms-key`) re-wraps the DEK but does not change the DSN itself. Rotate the admin password separately if it is compromised.
- **Credential issuance requires Admin or Owner role** — there is currently no "issue-only" role. An identity that needs to issue credentials must be granted `admin` at the project scope.

---

## RBAC

| Role | Capabilities |
|---|---|
| Owner | Full `dynamic-secrets:*:*` |
| Admin | Full `dynamic-secrets:*:*` |
| Member | `dynamic-secrets:*:read` (list providers and leases only) |
| Viewer | `dynamic-secrets:*:read` (list providers and leases only) |

Member and Viewer identities receive `403 Forbidden` on credential issuance (`POST .../creds`) and all provider write/delete operations. They can read provider lists and lease lists, but the DSN and passwords are never included in those responses.
