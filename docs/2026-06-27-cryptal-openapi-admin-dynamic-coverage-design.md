# Cryptal — OpenAPI coverage for admin + dynamic-secrets routes: Design + Plan

> **Status:** Approved (autonomous, user-chosen direction). 2026-06-27. Closes a documented defect found during the Phase 3 web exploration: the daemon's OpenAPI spec (`/v1/openapi.json`) silently omits the **admin** (key-rotation) and **all dynamic-secrets** routes. Backend-only, low-risk. After the full UI delivery, this restores the API contract's honesty.

## Problem

`crate::admin::*` and `crate::dynamic_secrets::*` handlers carry **no `#[utoipa::path]` annotations** and are **not registered** in `ApiDoc` (`crates/cryptal-daemon/src/openapi.rs` `paths(...)`). The generated spec therefore omits:
- **Admin:** `POST /v1/admin/rotate-kms-key`, `POST /v1/admin/rotate-root-key`, `GET /v1/admin/rotation-status`.
- **Dynamic secrets:** `PUT`/`DELETE /v1/projects/{slug}/dynamic-secrets/providers/{name}`, `GET …/providers`, `POST …/providers/{name}/creds`, `GET …/leases`, `POST …/leases/{id}/revoke`.

A client generating an SDK from the spec, or a security reviewer auditing the documented surface, would silently miss key rotation and the entire dynamic-secrets capability. The spec lies by omission. All the relevant request/response DTOs already derive `ToSchema` (verified) — only the path annotations + registration are missing.

## Approach

Mechanical-but-careful, matching the existing annotation conventions used across the other route modules (e.g. `members.rs`, `secrets.rs`): each documented handler has a `#[utoipa::path(method, path = "…", tag = "…", params(…), request_body = …, responses(…), security(("bearer_token" = [])))]` attribute whose **method, path template, params, request body, and response bodies/status codes exactly match the actual route** (mismatches produce a misleading spec, which is worse than omission). Then register the handlers + DTOs + tags in `ApiDoc`.

### 1. Annotate the admin handlers (`crates/cryptal-daemon/src/admin.rs`)
- `rotate_kms_key` — `POST /v1/admin/rotate-kms-key`, no body, `200 → RotateKmsResponse`, owner-only (note in description); tag `Admin`.
- `rotate_root_key` — `POST /v1/admin/rotate-root-key`, `request_body = RotateRootKeyRequest` (optional `new_root_key`), `200 → RotateRootKeyResponse`; tag `Admin`. Document in the description that `new_root_key` in the response is returned **once** (env-backed) and must be saved.
- `rotation_status` — `GET /v1/admin/rotation-status`, `200 → RotationStatusResponse`; tag `Admin`.
Match the existing handlers' error responses (e.g. `401`/`403 → ProblemDetails`) following how the other modules document failures.

### 2. Annotate the dynamic-secrets handlers (`crates/cryptal-daemon/src/dynamic_secrets.rs`)
- `put_provider` — `PUT /v1/projects/{slug}/dynamic-secrets/providers/{name}`, path params `slug`,`name`, `request_body = PutProviderRequest`, `200 → ProviderConfigView`; tag `DynamicSecrets`.
- `list_providers` — `GET …/providers`, param `slug`, `200 → ProviderListResponse`.
- `delete_provider` — `DELETE …/providers/{name}`, params `slug`,`name`, `200`/`204` (match the handler).
- `issue_creds` — `POST …/providers/{name}/creds`, params `slug`,`name`, `request_body = IssueCredsRequest`, `200 → IssuedCredsResponse` (document that `password` is returned **once**).
- `list_leases` — `GET …/leases`, param `slug`, `200 → LeaseListResponse`.
- `revoke_lease_route` — `POST …/leases/{id}/revoke`, params `slug`,`id`, `200`/`204` (match).
Document the `502 → ProblemDetails` upstream-provider failure where the handler returns `ApiError::Upstream` (issue_creds), matching its real behavior.

### 3. Register in `ApiDoc` (`crates/cryptal-daemon/src/openapi.rs`)
- Add the 9 handler paths to `paths(...)` under `// Admin` and `// Dynamic secrets` comment groups.
- Add the DTOs to `components(schemas(...))` and the `use cryptal_proto::{…}` import: `RotateKmsResponse`, `RotateRootKeyRequest`, `RotateRootKeyResponse`, `RotationStatusResponse`, `KeyRotationStatus`, `PutProviderRequest`, `ProviderConfigView`, `ProviderListResponse`, `IssueCredsRequest`, `IssuedCredsResponse`, `LeaseView`, `LeaseListResponse`.
- Add two `tags(...)` entries: `(name = "Admin", description = "Key rotation and rotation status")` and `(name = "DynamicSecrets", description = "Dynamic secret providers and leases")`.

### Security note
The spec documents field **names/types** of the sensitive responses (`new_root_key`, `IssuedCredsResponse.password`, `AccessTokenMintResponse.token` — already documented) — these are part of the response contract, not secret values. No secret material enters the spec. The DSN field of `PutProviderRequest` is documented as a string input (it already is part of the request contract); the spec is served unauthenticated at `/v1/openapi.json` (as today) and contains no secrets.

## Testing
- A daemon test that builds `ApiDoc::openapi()` and asserts the previously-missing paths are now present — e.g. the `paths` map contains `/v1/admin/rotation-status`, `/v1/admin/rotate-kms-key`, `/v1/admin/rotate-root-key`, and `/v1/projects/{slug}/dynamic-secrets/providers`, `…/providers/{name}`, `…/providers/{name}/creds`, `…/leases`, `…/leases/{id}/revoke` — and that the components include `RotationStatusResponse`, `ProviderConfigView`, `IssuedCredsResponse`, `LeaseListResponse`. (Serialize `ApiDoc::openapi()` to JSON and assert on the path keys + component keys.)
- The existing `/v1/openapi.json` endpoint test (if any) still passes; the spec still serializes.
- Optionally assert each new path documents the `bearer_token` security requirement.

## Out of scope
- No route/behavior changes — annotation only. No new endpoints. No Swagger-UI/RapiDoc serving (still raw JSON, as today). No client SDK generation.

## Decomposition
Single focused backend task: annotate the 9 admin/dynamic handlers, register them + their DTOs + two tags in `ApiDoc`, add the spec-coverage test, update `docs/architecture.md`/`docs/http-api.md` note that the OpenAPI spec now covers admin + dynamic-secrets. Full gate (`fmt`/`clippy -D warnings`/daemon tests/`cargo deny`) → review → PR → merge.
