# HTTP API Reference

All routes are served under the `/v1/` prefix. This reference documents every route registered in the daemon.

**Auth note:** On the Unix-domain socket path, all routes are accessible without authentication. On the TCP path, every route except `/v1/health` and `/v1/openapi.json` requires `Authorization: Bearer <token>`. Routes annotated with `admin` below require a token whose scope includes `<domain>:*:admin` (or a wider wildcard).

The machine-readable OpenAPI 3.x spec is served at `/v1/openapi.json` (no auth required).

---

## Health and Discovery

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/health` | none | Liveness probe. Returns `{"status":"ok"}`. |
| `GET` | `/v1/openapi.json` | none | OpenAPI 3.x spec (utoipa, auto-generated). Covers all routes including admin (key rotation) and dynamic-secrets (providers, leases). |

---

## Projects

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/projects` | write | Create a project. Body: `{"slug":"…","name":"…"}` |
| `GET` | `/v1/projects` | read | List all projects. |
| `GET` | `/v1/projects/{slug}` | read | Get one project by slug. |
| `PATCH` | `/v1/projects/{slug}` | write | Update project name. Body: `{"name":"…"}` |
| `DELETE` | `/v1/projects/{slug}` | delete | Delete project (cascades to all children). |

---

## Environments

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/projects/{project}/environments` | write | Create environment. Body: `{"slug":"…","name":"…","position":null}` |
| `GET` | `/v1/projects/{project}/environments` | read | List environments for a project (ordered by position). |
| `GET` | `/v1/projects/{project}/environments/{env}` | read | Get one environment. |
| `PATCH` | `/v1/projects/{project}/environments/{env}` | write | Update name and/or position. |
| `DELETE` | `/v1/projects/{project}/environments/{env}` | delete | Delete environment (cascades). |

---

## Folders

| Method | Path | Auth | Query params | Description |
|---|---|---|---|---|
| `POST` | `/v1/projects/{project}/environments/{env}/folders` | write | — | Create folder. Body: `{"parent_path":"…","name":"…"}` |
| `GET` | `/v1/projects/{project}/environments/{env}/folders` | read | `path` (default `/`) | List direct children of `path`. |
| `PATCH` | `/v1/projects/{project}/environments/{env}/folders` | write | — | Rename/move folder. Body: `{"path":"…","new_name":"…","new_parent_path":"…"}` |
| `DELETE` | `/v1/projects/{project}/environments/{env}/folders` | delete | `path` | Delete folder and all descendants. |

---

## Secrets (shared)

| Method | Path | Auth | Query params | Description |
|---|---|---|---|---|
| `PUT` | `/v1/projects/{project}/environments/{env}/secrets` | write | — | Upsert secret (create or bump version). Body: `{"path":"…","name":"…","value":"…","comment":"…"}` |
| `GET` | `/v1/projects/{project}/environments/{env}/secrets` | read | `path` (default `/`), `recursive`, `include_tags`, `tag` (multi), `include_imports`, `mask` (bool, default false) — blank secret values in the response (metadata only); use for listings where values aren't needed | List secrets in folder. |
| `GET` | `/v1/projects/{project}/environments/{env}/secrets/{name}` | read | `path`, `include_tags`, `include_imports`, `resolve` | Get one secret. With `resolve=true`, applies personal-shadow and import resolution. |
| `DELETE` | `/v1/projects/{project}/environments/{env}/secrets/{name}` | delete | `path` | Delete secret and all versions. |
| `GET` | `/v1/projects/{project}/environments/{env}/secrets/{name}/versions` | read | `path` | List version metadata. |
| `GET` | `/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}` | read | `path` | Get specific version with decrypted value. |
| `POST` | `/v1/projects/{project}/environments/{env}/secrets/{name}/restore` | write | `path` | Restore a previous version (creates a new version). Body: `{"version":N,"comment":"…"}` |
| `POST` | `/v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune` | write | `path` | Prune old versions. Body: `{"keep_last":N,"older_than":ms_epoch}`. Returns `{"deleted":N}`. `keep_last` is clamped to ≥1; the current version is never deleted. |
| `PUT` | `/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}` | write | `path` | Attach tag to secret. |
| `DELETE` | `/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}` | delete | `path` | Detach tag from secret. |

---

## Personal Secrets

Personal secrets are per-identity overrides. They shadow the shared secret when `resolve=true` is used on the shared-secret `GET`. All personal-secret routes **require an authenticated identity** — they return **HTTP 400 Bad Request** if no bearer token is present (even over UDS), because the daemon cannot determine the owner identity.

| Method | Path | Auth | Query params | Description |
|---|---|---|---|---|
| `PUT` | `/v1/projects/{project}/environments/{env}/personal-secrets` | write + identity | — | Upsert personal secret for the calling identity. Body: same as shared PUT. |
| `GET` | `/v1/projects/{project}/environments/{env}/personal-secrets` | read + identity | `path` (default `/`) | List personal secrets owned by the calling identity. |
| `GET` | `/v1/projects/{project}/environments/{env}/personal-secrets/{name}` | read + identity | `path` | Get one personal secret. |
| `DELETE` | `/v1/projects/{project}/environments/{env}/personal-secrets/{name}` | delete + identity | `path` | Delete personal secret. |
| `POST` | `/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore` | write + identity | `path` | Restore a previous personal-secret version. Body: `{"version":N,"comment":"…"}` |

---

## Tags

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/projects/{project}/tags` | write | Create tag. Body: `{"slug":"…","color":"#hex"}` |
| `GET` | `/v1/projects/{project}/tags` | read | List tags for project. |
| `GET` | `/v1/projects/{project}/tags/{tag}` | read | Get one tag. |
| `PATCH` | `/v1/projects/{project}/tags/{tag}` | write | Update slug and/or color. |
| `DELETE` | `/v1/projects/{project}/tags/{tag}` | delete | Delete tag (detaches from all secrets). |

Tag attach/detach is on the [Secrets](#secrets-shared) resource (`PUT`/`DELETE` `.../secrets/{name}/tags/{tag}`).

---

## Folder Imports

| Method | Path | Auth | Query params | Description |
|---|---|---|---|---|
| `POST` | `/v1/projects/{project}/environments/{env}/folders/imports` | write | `path` (parent folder) | Create import. Body: `{"source_env":"…","source_path":"…","source_recursive":false,"position":null}` |
| `GET` | `/v1/projects/{project}/environments/{env}/folders/imports` | read | `path` (parent folder) | List imports for a folder. |
| `PATCH` | `/v1/projects/{project}/environments/{env}/folders/imports/{id}` | write | — | Update import target, recursion, or position. |
| `DELETE` | `/v1/projects/{project}/environments/{env}/folders/imports/{id}` | delete | — | Delete import. |

---

## Identity Kinds

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/identity-kinds` | **admin** | Create identity kind. Body: `{"slug":"…","description":"…"}` |
| `GET` | `/v1/identity-kinds` | read | List all identity kinds. |
| `DELETE` | `/v1/identity-kinds/{slug}` | **admin** | Delete identity kind. |

---

## Identities

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/identities` | **admin** | Create identity. Body: `{"name":"…","kind":"…"}` |
| `GET` | `/v1/identities` | read | List all identities. |
| `GET` | `/v1/identities/{id}` | read | Get one identity. |
| `PATCH` | `/v1/identities/{id}` | **admin** | Update name and/or kind. |
| `DELETE` | `/v1/identities/{id}` | **admin** | Delete identity (cascades to tokens). |

---

## Access Tokens

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/identities/{id}/tokens` | **admin** | Mint a new token. Body: `{"scope":["…"],"expires_at":null}`. Response includes plaintext token (shown once). |
| `GET` | `/v1/identities/{id}/tokens` | read | List token metadata for an identity (no plaintexts). |
| `DELETE` | `/v1/tokens/{id}` | **admin** | Revoke a token by ID. |

---

## Members (RBAC)

All require scope `members:*:admin`. Role assignments are scoped either to a single project or to the whole instance.

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/projects/{project}/members` | **admin** | Assign a role to an identity in this project. Body: `{"identity_id":"…","role":"owner\|admin\|member\|viewer"}` |
| `GET` | `/v1/projects/{project}/members` | **admin** | List this project's role assignments. |
| `DELETE` | `/v1/projects/{project}/members/{identity_id}` | **admin** | Remove a role assignment (optional `?role=` to target one role). |
| `POST` | `/v1/members` | **admin** | Assign an instance-scoped role. |
| `GET` | `/v1/members` | **admin** | List instance-scoped role assignments. |
| `DELETE` | `/v1/members/{identity_id}` | **admin** | Remove an instance-scoped role assignment (optional `?role=`). |

---

## Audit

Requires scope `audit:*:read`. TCP-only (the daemon cannot attribute the call to an identity on UDS without a token, but the read API itself works over both transports if a token is supplied).

| Method | Path | Auth | Query params | Description |
|---|---|---|---|---|
| `GET` | `/v1/audit` | read | `project`, `actor`, `action`, `since` (ms epoch), `until` (ms epoch), `limit` (default 100, max 1000), `offset` | List audit events. Returns `{"events":[…]}`. All filters are optional. |

Each `AuditEventDto` contains: `id`, `ts` (ms epoch), `actor_id`, `action`, `project_id`, `environment_id`, `resource_path`, `metadata_json`.

---

## Admin (key rotation)

Owner-only (requires `admin:*:*`, satisfied only by the owner `*:*:*`).

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/v1/admin/rotate-kms-key` | **admin** | Rotate the KMS key; re-wraps every project DEK. Returns `{"rotated_projects":N}`. |
| `POST` | `/v1/admin/rotate-root-key` | **admin** | Rotate the root key. Body (optional): `{"new_root_key":"<b64>"}`. Returns `{"persisted":bool,"new_root_key":<once, if env-backed>}`. |
| `GET` | `/v1/admin/rotation-status` | **admin** | Per-key age, policy, due-ness, rotation count for `kms` and `root`. |

---

## Dynamic Secrets

Provider management and credential issuance are Admin/Owner (`dynamic-secrets:*:*`); listing is available to Member/Viewer (`dynamic-secrets:*:read`). Project-scoped.

| Method | Path | Auth | Description |
|---|---|---|---|
| `PUT` | `/v1/projects/{slug}/dynamic-secrets/providers/{name}` | **admin** | Create/update a provider. Body: `{"kind":"postgres","default_ttl_secs":N,"dsn":"…","creation_sql":?,"revocation_sql":?}`. The admin DSN is sealed at rest and never returned. |
| `GET` | `/v1/projects/{slug}/dynamic-secrets/providers` | read | List providers (no DSN). |
| `DELETE` | `/v1/projects/{slug}/dynamic-secrets/providers/{name}` | **admin** | Delete a provider. `204`. |
| `POST` | `/v1/projects/{slug}/dynamic-secrets/providers/{name}/creds` | **admin** | Issue short-lived credentials. Body (optional): `{"ttl_secs":N}`. Returns `{"username","password","expires_at"}` — the password is shown **once**. `502` on upstream provider error. |
| `GET` | `/v1/projects/{slug}/dynamic-secrets/leases` | read | List leases (optional `?all=true` to include revoked). No passwords. |
| `POST` | `/v1/projects/{slug}/dynamic-secrets/leases/{id}/revoke` | **admin** | Revoke a lease (drops the DB role). `204`. |

---

## Events

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/v1/events` | `secrets:*:read` | Server-Sent Events stream of secret mutations. Content-Type: `text/event-stream`. Keep-alive heartbeat every 15 s. |

Each SSE event has a `kind` field and a JSON data payload (`ServerEvent`):

| Field | Type | Values |
|---|---|---|
| `kind` | string | `secret.put`, `secret.delete`, `secret.restore`, `personal_secret.put`, `personal_secret.delete`, `personal_secret.restore` |
| `project` | string | Project slug |
| `env` | string | Environment slug |
| `path` | string | Folder path |
| `name` | string | Secret name |
| `ts` | integer | Unix epoch milliseconds |

Consumers that fall too far behind receive a `Lagged` skip (they stay connected; missed events are discarded). The stream closes when the daemon shuts down.

---

## Response shapes

All responses are JSON. Errors follow a problem-details shape:

```json
{
  "title": "Not Found",
  "detail": "project 'foo' not found",
  "status": 404
}
```

Common status codes: `200 OK`, `204 No Content` (deletes), `400 Bad Request`, `401 Unauthorized`, `403 Forbidden`, `404 Not Found`, `409 Conflict` (slug/name already exists).
