# Roadmap

## Phase 1 — Local daemon + Python SDK

All sub-phases are complete.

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

## Phase 1.E — Engineering foundation + product gaps (in progress)

- Workstream 0: Rust toolchain bump (1.85 → latest stable), dependency modernisation, CVE remediation
- Workstream 0: Lint/format config, supply-chain security (cargo-deny, cargo-audit, pip-audit)
- Workstream 0: CI pipeline
- Workstream 0: Consolidated living documentation (this docs set — **current work**)
- Audit read API
- OpenAPI spec served at runtime
- SSE event stream for secret changes
- `inject_env` helper
- Windows transport
- Published wheels + CI

See [2026-06-01-cryptal-delivery-plan.md](2026-06-01-cryptal-delivery-plan.md) for detailed workstreams, sequencing, and acceptance criteria.

## Phase 2 — CLI + RBAC (planned)

- `cryptal` CLI (shell completions, `inject` command)
- Reference and import resolution in the CLI
- Fine-grained per-resource RBAC (resource segment of capability enforced)

## Phase 3 — Web UI (planned)

- Local browser-based management UI

## Phase 4 — Rotation + dynamic secrets (planned)

- Automatic secret rotation
- Dynamic secret generation (short-lived credentials)
