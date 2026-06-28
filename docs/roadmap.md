# Roadmap

**Current status (2026-06):** the planned roadmap is shipped. Backend is complete through Phase 4 (storage/crypto, references, personal secrets, imports, RBAC, audit, SSE, OpenAPI, key rotation + scheduled rotation, dynamic secrets). The **CLI** and **Python SDK** are complete. The **terminal UI** (Phase 5, 5.A–5.D) and the **web dashboard** (Phase 3, 3.A–3.C) are both feature-complete, and the OpenAPI spec now covers the admin + dynamic-secrets routes. No track is currently in progress; open future work (none planned) includes TLS-to-DB for the Postgres dynamic provider, additional dynamic-secret providers (e.g. MySQL), and personal-secret writes in the TUI/web surfaces.

For the full picture see [cryptal-explained.md](cryptal-explained.md).

## Phase 1 — Local daemon + Python SDK

All sub-phases are complete (1.A through 1.E).

| Sub-phase | Deliverable | Status |
|---|---|---|
| 1.A | Vertical skeleton: project CRUD end-to-end (UDS + Python) | Done |
| 1.B | Environments, folders, secrets (encrypted), version history | Done |
| 1.C / 1.C2 / 1.C3 | Tags, folder imports, import resolution | Done |
| 1.D | Identity kinds, identities, access tokens, TCP+TLS transport | Done |
| 1.D2 | Audit log, auth middleware, token scope enforcement | Done |
| 1.D3 | Resolved secret GET (imports + personal shadow) | Done |
| 1.D4 | Personal secrets (per-identity secret overrides) | Done |
| 1.D5 | Python `personal_secrets` API, `secrets.get(resolve=...)` | Done |
| 1.E | Engineering hardening, audit API, OpenAPI, SSE events, inject_env, version pruning, Windows transport | Done |

## Phase 1.E — Engineering foundation + product gaps (complete; in final review)

Phase 1 is now feature-complete. All items below have been implemented and are pending PR review.

| Deliverable | Status |
|---|---|
| Rust toolchain bump (1.85 → 1.96.0), CVE-patched dependency upgrades | Done |
| Lint/format config (rustfmt, clippy, ruff, ty), supply-chain policy (cargo-deny, cargo-audit) | Done |
| Local check suite via `justfile` (no hosted CI — see Contributing) | Done |
| Consolidated living documentation | Done |
| Audit read API (`GET /v1/audit`, Python `client.audit.list(...)`) | Done |
| OpenAPI 3.x spec served at runtime (`GET /v1/openapi.json`, no auth) | Done |
| SSE event stream (`GET /v1/events`, kinds: `secret.*` / `personal_secret.*`) | Done |
| `inject_env` helper (Python `client.inject_env(...)`) | Done |
| Windows named-pipe transport (`\\.\pipe\cryptal-<USERNAME>`) | Implemented — unverified (no CI / Windows runner) |
| Version pruning (`POST .../versions/prune`, Python `secrets.prune_versions(...)`) | Done |
| Security smoke harness (wrong-RK, AAD tamper, plaintext-at-rest) | Done |

See [2026-06-01-cryptal-delivery-plan.md](2026-06-01-cryptal-delivery-plan.md) for detailed workstreams, sequencing, and acceptance criteria.

## Phase 2 — CLI + RBAC

| Sub-phase | Deliverable | Status |
|---|---|---|
| 2.A | Import resolution | Done — personal overrides compose through imports (#39) |
| 2.D | `cryptal` CLI (MVP): status/login/logout/init, secrets get\|set\|list\|delete, run, export | Done |
| 2.D cut 2 | `cryptal` CLI management surface: projects, environments, folders, tags, imports, audit, identities, identity-kinds, tokens | Done |
| 2.B | References (secret value referencing other secrets) | Done |
| 2.C | RBAC: roles + project membership + `cryptal members` + `/v1/.../members` | Done |

The MVP (2.D) and management surface (2.D cut 2) together make the CLI
self-sufficient: every resource that the daemon exposes can now be managed
without the Python SDK or direct HTTP calls.

Phase 2 is complete. All items have been shipped.

## Phase 3 — Web UI

| Sub-phase | Deliverable | Status |
|---|---|---|
| 3.A | Read-only dashboard: auth, browse, secret detail + reveal, audit, live feed; daemon embed with CSP | Done |
| 3.B | Write surface: create/update/delete secrets, create folders, restore versions | Done |
| 3.C | Admin surface: identities, tokens, members, key rotation, dynamic secrets | Done — **Web track feature-complete** |

## Phase 4 — Rotation + dynamic secrets

| Sub-phase | Deliverable | Status |
|---|---|---|
| 4.A | Key rotation (RK + KK) — daemon admin routes, client, CLI, runbook | Done |
| 4.B | Scheduled rotation + reminders — daemon scheduler, `rotation-status` surface | Done |
| 4.C | Dynamic secret generation (short-lived credentials) — Postgres-first | Done |

## Phase 5 — Terminal UI

| Sub-phase | Deliverable | Status |
|---|---|---|
| 5.A.1 | TUI skeleton (`cryptal-tui`): crossterm + ratatui event loop, project/env/browser navigation | Done |
| 5.A.2 | Secret detail screen (on-demand reveal, reveal mode cycling), Audit screen, live SSE feed, filter | Done |
| 5.B | TUI write surface: set/edit secrets, create folder, delete, restore version | Done |
| 5.C | TUI admin read surfaces: members, identities, tokens (per identity), rotation, dynamic-secret providers/leases | Done |
| 5.D | TUI admin mutations: assign/remove member, create/delete identity, mint/revoke token, rotate keys, issue/revoke leases | Done — **TUI feature-complete** |

The web track (3.A–3.C) is complete. The TUI track (5.A–5.D) is also complete. Both UI surfaces are feature-complete.
