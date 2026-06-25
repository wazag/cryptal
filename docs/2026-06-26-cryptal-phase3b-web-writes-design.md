# Cryptal Phase 3.B — Web Dashboard Writes: Design + Plan

> **Status:** Approved (autonomous + best-judgment). 2026-06-26. Makes the 3.A read-only web dashboard read-write for the core secret loop. **Frontend-only** — the daemon already exposes every mutation; no backend change. Mirrors the TUI's 5.B cut. Admin surfaces (members/identities/tokens/rotation/dynamic + one-time-secret reveals) are deferred to **3.C**.

## Goal

Add the daily editing loop to the browser dashboard: **set/edit** a secret value, **create a folder**, **delete** a secret, and **restore** a prior version — from the existing Browser and Secret-detail screens, with a confirm step for destructive actions and the same in-memory secret discipline as 3.A. Shared secrets only (personal-secret writes are out, matching TUI 5.B).

## Why frontend-only

Every endpoint already exists and is RBAC-gated server-side: `PUT /…/secrets` (body `{path,name,value,comment?}`), `DELETE /…/secrets/{name}?path=…`, `POST /…/secrets/{name}/restore` (body `{version,comment?}`), `POST /…/folders` (body `{parent_path,name}`). The token already carries the caller's scope; a member+ token can write, a viewer gets a 403 which we surface inline. **No CSRF concern** — auth is a bearer header (not an ambient cookie), so cross-site requests can't carry it. So 3.B is purely: add the four write calls to `api.ts`, two small reusable UI primitives (a form modal + a confirm dialog), and wire the actions into the existing screens.

## Frontend changes (`web/`)

### `src/api.ts` — four write methods (mirror the read methods' style: Bearer header, throw `ApiError` on non-2xx, never log the value)
- `putSecret(project, env, path, name, value, comment?): Promise<void>` → `PUT /v1/projects/{project}/environments/{env}/secrets` with JSON body `{ path, name, value, comment }`. (Create and update are the same call.)
- `createFolder(project, env, parentPath, name): Promise<void>` → `POST /…/folders` body `{ parent_path: parentPath, name }`.
- `deleteSecret(project, env, path, name): Promise<void>` → `DELETE /…/secrets/{name}?path={path}` (verify the path-query name against the `destroy` handler in `secrets.rs`).
- `restoreVersion(project, env, path, name, version, comment?): Promise<void>` → `POST /…/secrets/{name}/restore?path={path}` body `{ version, comment }` (verify the path param against the `restore_version` handler).
URL-encode `name`/path segments. These return `void` (we refetch after) — do **not** thread the returned `SecretWithValueDto` plaintext into any state.

### Reusable primitives (`src/components/`)
- **`Modal.tsx`** — a small accessible modal (focus-trap, Esc to close, backdrop) used by both the form and confirm dialogs. No portals to external origins; pure same-origin DOM.
- **`FormModal.tsx`** — a labelled-field form modal (text inputs; a field may be marked `secret` to use `type="password"` and to keep its value out of logs). Submit → caller's async handler; shows a pending state + inline error; closes on success. Used for: new secret (name + value), new folder (name), edit value (value). Comment is omitted in this cut (sent as `undefined`), matching TUI 5.B.
- **`ConfirmDialog.tsx`** — a yes/no modal for destructive actions (delete, restore); the confirm button is visually distinct (danger styling). Returns the user's choice to an async handler.

### Wiring into existing screens
- **Browser** (`pages/Browser.tsx`) — toolbar buttons: **New secret** (FormModal: name + value[secret]) → `putSecret` at the current path; **New folder** (FormModal: name) → `createFolder` with `parentPath = current path`. Each per-secret row gets a **Delete** action → `ConfirmDialog` → `deleteSecret`. On success, refetch the folder listing (`listFolders` + `listSecrets` masked).
- **SecretDetail** (`pages/SecretDetail.tsx`) — a **Set value** button (FormModal: value[secret]) → `putSecret` (name known) → refetch versions; a **Delete** button → ConfirmDialog → `deleteSecret` → navigate back to the Browser at the secret's folder; each version row gets a **Restore** action → ConfirmDialog → `restoreVersion(version)` → refetch versions. Reveal state is cleared on any of these (a mutation invalidates the shown value).

### Security
- The typed secret value lives only in the FormModal's component state, rendered via `type="password"` (not echoed in plaintext on screen — a small improvement over the TUI's deliberate echo, cheap in a DOM input), never logged, cleared when the modal closes (success or cancel). It is sent over the existing same-origin TLS connection in the `PUT` body and never persisted client-side.
- `putSecret`/`restoreVersion` return the secret WITH its plaintext value; the client methods return `void` and **drop** that body — no write path repopulates a revealed value. After a write, any previously revealed value in SecretDetail is cleared (the user must Reveal again).
- Destructive actions (delete, restore) require explicit confirmation in `ConfirmDialog`.
- Writes are RBAC-gated server-side; a 403 renders inline ("insufficient permissions"); 401 → Lock. No client-side role gating (fail closed at the daemon).
- No new CSP/origin surface; no CSRF (bearer-header auth).

## Testing (`vitest`)
- `api.ts`: `putSecret` issues a `PUT` to the secrets collection path with `{path,name,value}` in the body and the Bearer header; `deleteSecret` issues a `DELETE` with the `?path=` query; `restoreVersion` POSTs `{version}`; `createFolder` POSTs `{parent_path,name}`. Assert the secret value never appears in a thrown `ApiError.message`.
- `FormModal`: typing into a `secret` field uses `type="password"`; submit calls the handler with the field values; the value is cleared on close (assert state reset). `ConfirmDialog`: confirm vs cancel invokes the right path.
- `SecretDetail`/`Browser` light component tests: clicking New secret → submit calls `putSecret` then refetches; Delete → confirm → `deleteSecret` then refetch/navigate; Restore → confirm → `restoreVersion`. A mutation clears any revealed value.
- Keep `npm run lint` / `tsc --noEmit` / `vitest` / `build` green; `npm audit --omit=dev` clean (no new deps — all primitives hand-written).

## Decomposition

Single focused frontend task (3.B is cohesive and frontend-only):
1. **3.B.1 — writes.** Add the four `api.ts` methods + `Modal`/`FormModal`/`ConfirmDialog` primitives; wire New secret / New folder / Delete into Browser and Set value / Delete / Restore into SecretDetail; clear-reveal-on-mutation; tests. Update `docs/web-ui.md` (write actions + the password-field note), `CHANGELOG.md`, `docs/roadmap.md` (3.B done, 3.C = web admin). Full gate (web + daemon unaffected but run it) → commit-by-commit review → PR → merge.

(If the reviewer finds the single task too large, split creates vs destructive as the TUI did — but a frontend-only cut of this size is expected to be one clean task.)

## Out of scope (→ 3.C)

Personal-secret writes; all admin surfaces (members/identities/tokens, rotation, dynamic-secrets) and their one-time-secret reveals (mint token / issue creds / rotate root) — that's **3.C**, mirroring TUI 5.C/5.D and reusing the in-memory reveal discipline. Also out: comment capture on set; clipboard copy; version prune; tag/import editing.

## Roadmap

Phase 3 — Web UI: `3.A` read-only (done); **`3.B` writes (this)**; `3.C` admin surfaces. After 3.C the project's UI (TUI 5.A–5.D + Web 3.A–3.C) is complete.
