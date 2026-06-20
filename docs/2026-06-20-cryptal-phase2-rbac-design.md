# Cryptal Phase 2.C — RBAC (roles + project membership) Design

> **Status:** Approved (autonomous, best-judgment). 2026-06-20. Adds roles + per-project membership + enforcement on top of the existing capability/scope primitives.

## Goal

Move from "tokens carry arbitrary capability scopes" to a real **role-based** model: identities are assigned **roles** (instance-wide or per-project); a token's effective permissions are derived from its identity's roles and may be narrowed by the token's explicit scope list. The daemon enforces per request, scoped by the resource's project.

## Current state (what we build on)

- `Capability { domain, resource, action }` parsed from `<domain>:<resource>:<action>` (`crates/cryptal-core/src/domain.rs`). Actions: read/write/delete/admin.
- Tokens (`access_token.scope` = JSON array of capability strings) carry explicit scopes. Daemon auth middleware (TCP only; UDS trusted) resolves `required_cap_for(method,path) → (Domain, Action)` and checks `token_scope_allows(scopes, domain, action)` — **domain+action only; the resource/project dimension is not yet enforced**, and there are **no roles or assignments**.
- No bootstrap owner is seeded; identities are created on demand. Next migration = **V007**.

## Decisions (best judgment)

### 1. Roles — four predefined, fixed capability bundles (no custom roles this cut; YAGNI)
| Role | Capabilities (domain:action) |
|---|---|
| `owner` | everything, including instance-level identity/identity-kind/token and **role assignment** management. The superuser. |
| `admin` | within scope: read/write/delete on secrets (shared+personal), environments, folders, tags, imports; **manage project members**; read audit. NOT instance-level identity/token management. |
| `member` | within scope: read/write/delete **secrets** (incl. personal) + read environments/folders/tags. No structural deletes, no member management. |
| `viewer` | within scope: **read-only** on secrets/environments/folders/tags/imports/audit. |

Capability derivation is a pure function `role_capabilities(role) -> Vec<Capability>` in core (single source of truth; the daemon imports it). Domains reuse the existing `Domain` set (projects/environments/folders/secrets/tags/imports/identity-kinds/identities/tokens/audit).

### 2. Assignment scope — per-project membership + instance roles
New table **`role_assignment`** (V007):
```sql
CREATE TABLE role_assignment (
  id          TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  project_id  TEXT REFERENCES project(id) ON DELETE CASCADE,  -- NULL = instance scope
  role        TEXT NOT NULL CHECK (role IN ('owner','admin','member','viewer')),
  created_at  INTEGER NOT NULL,
  UNIQUE(identity_id, project_id, role)
);
CREATE INDEX role_assignment_identity ON role_assignment(identity_id);
```
- `project_id NULL` → **instance scope** (applies across all projects + the global resources). Only `owner`/`admin` are meaningful at instance scope; `member`/`viewer` at instance scope grant their caps on every project (allowed but unusual).
- `project_id` set → the role applies to that project's resources only.

### 3. Token ↔ role interaction (backward-compatible)
A request's **effective capabilities** are computed from the caller identity's role assignments relevant to the target project (instance assignments always apply; project assignments apply when the request targets that project). If the **token carries a non-empty explicit scope list**, the effective set is **intersected** with it (a token may only narrow, never exceed, its identity's role-derived caps). An empty scope list means "inherit the identity's full role-derived caps."

This keeps the existing token-scope mechanism as a down-scoping tool. `mint_token` no longer needs to be the source of truth for what a token *can* do — the role is the ceiling — but explicit scopes still work for least-privilege tokens.

### 4. Migration / bootstrap — preserve current behavior
V007 assigns **every existing identity an instance `owner`** role (pre-1.0, local; preserves "tokens keep doing what their explicit scope says", since owner = full ceiling ∩ token scope = token scope). **New identities created after V007 get no role by default** (secure by default — must be assigned via the members API). Document this clearly.

### 5. Enforcement (daemon)
Replace the scope-only check with a role-aware resolver in the auth middleware:
1. Resolve caller identity from the token (already available).
2. Determine the **target project** of the request: parse the project slug from the path (`/v1/projects/{slug}/…`) → project_id; global routes (`/v1/identities`, `/v1/tokens`, `/v1/identity-kinds`, `/v1/members` instance) have no project (require instance owner/admin).
3. Gather the identity's applicable assignments (instance + that project) → `role_capabilities` union → effective caps; intersect with the token's explicit scopes if non-empty.
4. Allow iff effective caps satisfy `required_cap_for(method,path)` (domain+action), with the resource/project dimension now enforced by step 2.
- **UDS stays fully trusted** (no identity → full access), unchanged.
- Deny → `403 Forbidden` (existing `AuthOutcome::Forbidden` + audit).

### 6. Management API + surfaces
- Routes: `POST /v1/projects/{project}/members` (assign `{identity_id, role}`), `GET /v1/projects/{project}/members` (list), `DELETE /v1/projects/{project}/members/{identity_id}` (remove, optionally `?role=`); plus instance-scope `POST/GET/DELETE /v1/members` for instance roles (owner only). Audit each (`role:assign` / `role:revoke`).
- Client + Python (`client.members.assign/list/remove`) + CLI (`cryptal members assign|list|remove [--project]`).

## Decomposition (sub-tasks; subagent-driven, each gated by clippy/fmt/tests)

- **2.C.1 core**: `Role` enum + `role_capabilities()` + V007 (`role_assignment` + bootstrap owner) + storage (`assign_role`, `list_role_assignments`, `remove_role`, `effective_capabilities(identity_id, project_id) -> Vec<Capability>`) + audit. Core integration tests for derivation + bootstrap.
- **2.C.2 daemon enforcement**: project-of-request resolution + role-aware `authorize` in the auth middleware (replacing/augmenting `token_scope_allows`), with token-scope intersection; global-route instance checks. Daemon/e2e tests: viewer can read not write; member can write secrets not manage members; admin manages members; cross-project isolation; instance-owner-only for global routes; backward-compat (existing-style tokens still work because their identity is owner).
- **2.C.3 API + client + py + CLI**: members routes + DTOs + client + Python `members` API + `cryptal members` subcommands + docs. e2e: assign a viewer role to an identity, mint a token for it, confirm it can read but not write a secret over TCP.

## Testing focus

- Capability derivation per role (unit, exhaustive).
- Enforcement matrix: for each role × {read, write, delete, manage-members, global-op}, assert allow/deny over a real TCP token.
- Cross-project isolation: a `member` on project A cannot touch project B.
- Token down-scoping: an owner identity with a `secrets:*:read`-scoped token cannot write (intersection).
- Backward-compat: pre-existing identities (now owner) keep full access; UDS unchanged.
- No plaintext/secret leakage in role errors; deny → 403 + audit.

## Out of scope (this cut)

Custom roles; fine-grained per-secret/per-folder ACLs; role inheritance/hierarchies; time-bound assignments; UI. (`admin`/`member`/`viewer` capability sets can be tuned later without schema change — they're a pure function.)
