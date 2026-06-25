# Cryptal Phase 3.C — Web Dashboard Admin Surfaces: Design + Plan

> **Status:** Approved (autonomous + best-judgment). 2026-06-26. The final UI cut: admin surfaces in the browser dashboard. **Frontend-only** (the daemon already exposes every endpoint). Mirrors the TUI's 5.C (admin read) + 5.D (admin mutations incl. one-time-secret reveals), split into two sub-phases so the secret-handling cut stays small and gets focused review. After 3.C the project's UI (TUI 5.A–5.D + Web 3.A–3.C) is complete.

## Goal

Give the web dashboard the admin/ops surface: view & manage **members** (role assignments), **identities**, **tokens** (incl. **mint** → one-time token), **key rotation** (status + rotate KMS/root → one-time root key), and **dynamic secrets** (providers + leases, incl. **issue creds** → one-time password). Three flows surface a secret **exactly once** in the browser (minted token, issued DB password, env-backed rotated root key) and one takes a secret **input** (provider DSN) — all handled with the in-memory + redaction discipline already established.

## Why split (3.C.1 read, 3.C.2 mutations)

3.C.1 (read tables) is low-risk and structurally identical to existing pages — no secret material (the DTOs are metadata-only: `AccessTokenMetaDto` has no token, `LeaseView` no password, `ProviderConfigView` no DSN, rotation status no key). 3.C.2 carries the browser's first **one-time-secret reveals** and the **DSN secret input** — the highest-risk web code. Splitting keeps 3.C.1 a clean read cut and lets 3.C.2 focus on the secret-once handling for a heavy review, exactly as the TUI did (5.C then 5.D).

## Frontend infra additions

- **Admin navigation:** a header link "Admin" → an admin landing with links to Members, Identities, Rotation, and (project-scoped) Dynamic Secrets. Tokens are reached by drilling into an identity. Client routes `/admin/...`.
- **`FormModal` gains a `select` field kind** (`{ kind: 'select', options: string[] }`) for role / identity-kind / provider-kind — rendered as a native `<select>`. (3.C.2.)
- **New `SecretOnceModal`** (3.C.2) — built on the existing `Modal`. Shows a one-time secret: a title, the value in a selectable `<code>` block (it MUST be copyable — the user copies it manually; no auto-clipboard), the non-secret context (token id/scope/expiry, cred username/expiry, "not persisted — set CRYPTAL_ROOT_KEY"), and a loud "copy now — this will not be shown again" banner. The value lives only in this component's state; **any dismiss clears it**. Redaction: it is never logged, persisted, put in the URL, or in the live feed.

## Endpoints (all exist; verified against the daemon)

**Reads (3.C.1):**
- Members: `GET /v1/members` (instance) and `GET /v1/projects/{project}/members` → `{ members: RoleAssignmentDto[] }`
- Identities: `GET /v1/identities` → `{ identities: IdentityDto[] }`
- Tokens (per identity): `GET /v1/identities/{id}/tokens` → `{ tokens: AccessTokenMetaDto[] }` (metadata only)
- Rotation: `GET /v1/admin/rotation-status` → `RotationStatusResponse { kms, root }`
- Dynamic (project-scoped): `GET /v1/projects/{slug}/dynamic-secrets/providers` → `{ providers }`; `GET /v1/projects/{slug}/dynamic-secrets/leases` → `{ leases }`

**Mutations (3.C.2):**
- Assign member: `POST /v1/members` or `POST /v1/projects/{project}/members`, body `{ identity_id, role }`
- Remove member: `DELETE /v1/members/{identity_id}?role={role}` or `DELETE /v1/projects/{project}/members/{identity_id}?role={role}`
- Create identity: `POST /v1/identities`, body `{ name, kind }`; Delete: `DELETE /v1/identities/{id}`
- **Mint token:** `POST /v1/identities/{id}/tokens`, body `{ scope: string[], expires_at?: number }` → `{ token, meta }` — **token is one-time**. (The form takes a comma scope + "expires in N days"; the browser computes `expires_at = Date.now() + days*86_400_000` — clock reads are fine in the browser, unlike the TUI's pure update.)
- Revoke token: `DELETE /v1/tokens/{id}`
- **Rotate KMS:** `POST /v1/admin/rotate-kms-key` → `{ rotated_projects }` (status only). **Rotate root:** `POST /v1/admin/rotate-root-key` → `{ persisted, new_root_key? }` — if `!persisted`, **new_root_key is one-time**.
- Put provider: `PUT /v1/projects/{slug}/dynamic-secrets/providers/{name}`, body `{ kind, default_ttl_secs, dsn, creation_sql?, revocation_sql? }` — **dsn is a secret input**. Delete: `DELETE /…/providers/{name}`
- **Issue creds:** `POST /v1/projects/{slug}/dynamic-secrets/providers/{name}/creds`, body `{ ttl_secs? }` → `{ username, password, expires_at }` — **password is one-time**.
- Revoke lease: `POST /v1/projects/{slug}/dynamic-secrets/leases/{id}/revoke`

## Screens

### 3.C.1 (read)
- **Members** — table IDENTITY · SCOPE (instance / project) · ROLE · CREATED. A scope toggle (instance vs the current project, if one is selected).
- **Identities** — table ID · NAME · KIND · CREATED; a row opens **Tokens** for that identity.
- **Tokens** — table ID · SCOPE · EXPIRES · CREATED · LAST USED (metadata only).
- **Rotation** — KMS + root status (KIND · LAST ROTATED · AGE · POLICY · DUE · COUNT).
- **Dynamic Secrets** (needs a project) — providers (NAME · KIND · TTL · UPDATED) + leases (ID · USERNAME · CREATED · EXPIRES · REVOKED).

### 3.C.2 (mutations, on the same screens)
- **Members** — Assign (FormModal: identity-id text + role select[owner/admin/member/viewer] + scope select[instance / current project]); per-row Remove (confirm).
- **Identities** — New (name text + kind text/select default "user"); per-row Delete (confirm).
- **Tokens** — Mint (scope text comma + expires-days text) → **SecretOnceModal** token; per-row Revoke (confirm).
- **Rotation** — Rotate KMS (confirm → status); Rotate root (confirm → status if persisted, else **SecretOnceModal** root key).
- **Dynamic Secrets** — Put provider (name + kind select[postgres] + ttl + **dsn password** + creation/revocation SQL optional); Delete provider (confirm); Issue creds (optional ttl) → **SecretOnceModal** password; Revoke lease (confirm).

## Security (3.C.2 is the crux)

- **One-time secrets** (minted token, issued password, env-backed root key): each is returned by its mutation and flows ONLY into `SecretOnceModal` state — never into a status string, an `ApiError`, a log, the live feed, the URL, or storage. The api.ts methods for mint/issue/rotate-root return the typed one-time value to the caller, which immediately hands it to the modal; it is cleared on any dismiss. No auto-clipboard (the user selects + copies; deliberate, same as the TUI).
- **Secret input** (provider DSN): a `FormModal` `secret` field (`type="password"`), cleared on close; the `putProvider` call sends it in the body over the same-origin TLS connection; the returned `ProviderConfigView` (no DSN) is dropped.
- **Persisted rotation** never exposes a key (status only).
- **Destructive actions** (remove member, delete identity, revoke token, rotate keys, delete provider, revoke lease) all gated by `ConfirmDialog`; rotations get an emphatic message.
- **RBAC** server-side (owner/admin); 403 → inline "insufficient permissions"; 401 → Lock. No client-side gating.
- No new CSP/origin surface; no CSRF (bearer header).

## Testing
- **3.C.1:** vitest for the new read api methods (verb/path/header, 401/403 mapping); light table-render tests; the identity→tokens drill.
- **3.C.2:** vitest — the mutation methods (verbs/bodies/headers; mint/issue/rotate-root **return** the one-time value); `FormModal` select field; `SecretOnceModal` shows the value and **clears it on dismiss** (assert the value is gone from state after close, and that `format`/DOM after close contains no secret); a mint/issue flow surfaces the value into the modal and a Saved/refresh path never carries it; the DSN field is `type="password"` and cleared on close; confirm-gating on every destructive action.
- Keep `npm run lint` / `tsc --noEmit` / `vitest` / `build` green; `npm audit --omit=dev` clean (no new deps). Daemon untouched — run its gate to prove no regression. No inline scripts in the build.

## Decomposition

1. **3.C.1 — admin read.** Admin nav + Members / Identities / Tokens / Rotation / Dynamic-Secrets read pages; api.ts read methods; types for the admin DTOs (`RoleAssignmentDto`, `IdentityDto`, `AccessTokenMetaDto`, `KeyRotationStatus`/`RotationStatusResponse`, `ProviderConfigView`, `LeaseView`); identity→tokens drill; vitest. No mutations, no secret material.
2. **3.C.2 — admin mutations + one-time secrets.** `FormModal` select fields; `SecretOnceModal`; api.ts mutation methods (assign/remove member, create/delete identity, mint/revoke token, rotate kms/root, put/delete provider, issue/revoke creds); wire actions into the admin pages; the three one-time-secret flows + the DSN secret input. Heavy secret-handling review. Docs (`docs/web-ui.md` admin section, CHANGELOG, roadmap → 3.C done / web track complete). Full gate → commit-by-commit review → PR → merge.

## Out of scope

Identity-kind CRUD in the web UI; provider kinds beyond postgres; clipboard auto-copy of one-time secrets (deliberate); editing existing provider SQL beyond re-put; OpenAPI documentation of admin/dynamic routes (we hand-write `api.ts`, no codegen). After 3.C the UI is feature-complete; any further work is polish or new backend capability.

## Roadmap

Phase 3 — Web UI: `3.A` read (done) · `3.B` writes (done) · **`3.C` admin surfaces (this) → web track complete**. With the TUI (5.A–5.D) already complete, this finishes the project's planned UI surface.
