# Cryptal — End-to-End Delivery Plan

> **Status:** Living plan. Created 2026-06-01. Supersedes ad-hoc phase tracking for forward work.
> **Owner model:** Opus supervises + reviews; Sonnet subagents implement (cost-effective). Each task gated by spec-compliance + code-quality review before commit.

## Context

Cryptal is a local, infrastructure-free secrets manager (Infisical-style): Rust core + daemon + Python SDK via PyO3/maturin. Phase 1.A–1.D5 are **done** (projects→tokens, versioning, tags, imports storage, audit log, identities + access tokens, personal secrets, 3-layer AES-256-GCM crypto with AAD, UDS + TCP/TLS transports). 154 core integration tests, 54 Python e2e, all green.

What's missing splits into two kinds:
1. **Engineering foundation gaps** — no CI, no security scanning (cargo-audit/deny, pip-audit), no enforced lints/format config, no Python lint/type tooling, a Rust toolchain pinned so old (1.85) it blocks modern tooling and CVE-patched deps, fragmented point-in-time docs, missing LICENSE/SECURITY/CONTRIBUTING.
2. **Product gaps** — Phase 1.E (Windows transport, audit-read API, OpenAPI, SSE, `inject_env`, wheels/CI, security smoke), then Phase 2 (CLI, reference + import resolution, RBAC), Phase 3 (Web UI), Phase 4 (rotation/dynamic secrets).

This plan delivers the foundation first (makes all later work safe + reviewable), consolidates documentation into one living home, then marches the product forward phase-by-phase using the established brainstorm → plan → subagent-execute → review → PR loop.

## Guiding principles

- **Toolchain bump unlocks everything.** "Latest libraries, no CVEs" is gated on moving off Rust 1.85. We move to the latest stable and raise MSRV deliberately.
- **Every dependency bump is compile + full-test gated**, one logical group per commit. No blanket `cargo update`.
- **Security tooling is non-negotiable for a secrets manager**: cargo-deny (advisories/licenses/bans/sources), cargo-audit, pip-audit, Dependabot/Renovate, all wired into CI and pre-commit.
- **Sonnet implements, Opus reviews.** Two-stage review (spec then quality) per task, as in `superpowers:subagent-driven-development`.
- **Docs live in one place** (`docs/` living set + rendered site), per-phase design/plan docs archived to `docs/history/`.

---

## Workstream 0 — Engineering foundation & security hardening (FIRST)

Cross-cutting, low feature-risk, high value. Unblocks and protects all later work. Sequenced because later steps depend on the toolchain bump.

### 0.1 Toolchain bump + dependency modernization
- Bump `rust-toolchain.toml` channel and `Cargo.toml` `rust-version` from 1.85 to the latest stable (currently **1.96**). Keep edition 2024.
- Bump flagged/old crates to latest, each as its own compile+test-gated commit. Major-version migrations (need code changes):
  - `rand` 0.8 → 0.10 (RNG API changes; crypto-adjacent — review carefully)
  - `getrandom` 0.2 → 0.4
  - `pyo3` 0.23 → 0.29 (binding API churn; affects `cryptal-py`)
  - `rusqlite` 0.32 → 0.40
  - `rustls-native-certs` 0.7 → 0.8
  - `time` 0.3.36 → 0.3.49, `url` 2.4.1 → 2.5.8 (now unblocked by toolchain bump)
- Remove the now-unnecessary version pins; document any remaining pin with an inline `# reason` comment.
- **CVE sweep (live, `cargo audit` 2026-06-01 against committed `Cargo.lock`) — 4 vulns + 2 advisories, ALL fixed by the bumps above:**
  | Crate | Have | Advisory | Severity | Fixed in |
  |---|---|---|---|---|
  | `pyo3` | 0.23.5 | RUSTSEC-2025-0020 — buffer overflow in `PyString::from_object` | — | ≥0.24.1 |
  | `pyo3` | 0.23.5 | RUSTSEC-2026-0177 — missing `Sync` bound on `new_closure` | — | ≥0.29.0 |
  | `time` | 0.3.36 | RUSTSEC-2026-0009 — DoS via stack exhaustion | 6.8 med | ≥0.3.47 |
  | `idna` (via `url` 2.4.1) | 0.4.0 | RUSTSEC-2024-0421 — Punycode label confusion | — | ≥1.0.0 (url 2.5.x) |
  | `rustls-pemfile` | 2.2.0 | RUSTSEC-2025-0134 — unmaintained | warn | migrate to `rustls-pki-types` PEM API |
  | `lru` | 0.12.5 | RUSTSEC-2026-0002 — `IterMut` unsound (Stacked Borrows) | warn | ≥0.13 |
  - **Note:** every fix requires rustc ≥1.88 (`time` 0.3.47+) up to the pyo3 0.29 line — i.e. the 1.85 pin makes a CVE-free build *impossible*. The toolchain bump is the prerequisite, not optional.

### 0.2 Rust lint/format config
- `rustfmt.toml` — deterministic style (explicit edition, import grouping, max width).
- Workspace `[workspace.lints]` table: `clippy::all` + selected pedantic, `unsafe_code = "forbid"` where possible, `rust.warnings = "deny"` in CI.
- `clippy.toml` if thresholds needed (e.g. `too-many-arguments-threshold` — several secret APIs legitimately have 7–8 args).

### 0.3 Supply-chain security
- `deny.toml` (cargo-deny): advisories (deny vulnerabilities/unmaintained), licenses (allow MIT/Apache-2.0/BSD/ISC/Unicode), bans (no duplicate major versions, no wildcard), sources (crates.io only).
- cargo-audit wired in CI.
- `pip-audit` for the Python side (currently zero runtime deps, but dev tooling + future deps need it).
- Dependabot or Renovate config for automated dependency PRs.

### 0.4 Python tooling: ruff + ty + pytest
- `[tool.ruff]` in `pyproject.toml`: lint + format (replaces black). Sensible rule set (E,F,I,UP,B,SIM,etc.), line length aligned to rustfmt.
- **`ty`** (Astral's type checker) config — package already ships `py.typed`; enforce types on `python/cryptal/`.
- `[tool.pytest.ini_options]`: testpaths, markers, strict config.
- Declare dev dependencies (`ruff`, `ty`, `pytest`, `maturin`) + a Python lockfile via `uv` (`uv.lock`) for reproducible envs.

### 0.5 CI (GitHub Actions)
- `ci.yml`: matrix (Linux/macOS/Windows) — `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` per crate, `cargo deny check`, `cargo audit`, `ruff check`, `ruff format --check`, `ty check`, `maturin develop` + `pytest`.
- `release.yml`: build wheels (cibuildwheel/maturin) for the 3 platforms; publish to PyPI on tag (Phase 1.E exit).
- Cache cargo + venv. Fail closed.

### 0.6 Repo hygiene & meta files
- `LICENSE-MIT` + `LICENSE-APACHE` (manifests already declare `MIT OR Apache-2.0`; files missing).
- `SECURITY.md` (disclosure policy — mandatory for a secrets manager), `CONTRIBUTING.md`, `CHANGELOG.md` (Keep-a-Changelog), `.editorconfig`.
- `.pre-commit-config.yaml`: fmt, clippy, ruff, ty, end-of-file/whitespace.
- `justfile` (or Makefile) task runner: `just lint`, `just test`, `just audit`, `just docs`.

---

## Workstream 1 — Consolidated, living documentation (one home)

Replace 22 fragmented point-in-time phase docs with a maintained set under `docs/`, plus a rendered site.

- **Archive** all `*-phase-*-design.md` / `*-plan.md` into `docs/history/` (kept for provenance, clearly marked historical).
- **Author living docs** (`docs/`):
  - `architecture.md` — current system: crates, data model (ER of projects→…→tokens + personal secrets), key hierarchy (RK→KK→PDK→value) + AAD, transports, auth/capability model.
  - `http-api.md` — full route reference (authoritative until OpenAPI is served in 1.E, then generated).
  - `python-sdk.md` — install, quick-start, full API reference (all `*API` classes + methods), env-var config, auto-spawn.
  - `security-model.md` — threat model, crypto, token handling, audit, TCP/TLS pinning.
  - `operations.md` — data dir layout, daemon lifecycle, backup/recovery, troubleshooting.
  - `roadmap.md` — this plan's product section, kept current.
- **Render**: `mkdocs` (Material) site config; CI builds it. Single entry point.
- **Fix** the stale README status line; link README → docs site.
- Keep docs honest: only document what exists; OpenAPI claim either implemented (1.E) or removed.

---

## Workstream 2 — Phase 1.E (complete Phase 1)

Each item: brainstorm (if non-trivial) → plan → subagent-execute → review → PR. Issues #10–13 + gaps found in research.

- **Windows transport**: named-pipe IPC in daemon + client, auto-spawn (`auto_daemon.py:23`), single-instance lock (`lock.rs:38`). (#11)
- **`GET /v1/audit`** read API: filter by actor/action/time/project; paginated. (#34) Write path already done.
- **OpenAPI `/v1/openapi.json`**: add `utoipa`, annotate routes, serve spec. (Phase-1 exit criterion.) Then `http-api.md` becomes generated.
- **`GET /v1/events`** SSE stub (foundation for Phase 3 live updates).
- **`inject_env()`** Python helper (design-promised, absent).
- **Wheels in CI + PyPI publish** (#10) — depends on 0.5.
- **Security smoke harness + cargo-audit in CI** (#13) — partly 0.3; add wrong-RK AEAD-tamper smoke across rows.
- **Version pruning** (count/time bounds on `secret_version`). (#12)
- Exit: `pip install cryptal` on all 3 platforms; roundtrip e2e green on each; OpenAPI served + matches; docs cover all public APIs.

---

## Workstream 3 — Phase 2 (CLI + refs/imports + RBAC)

Large; its own brainstorm/plan cycle per component.
- `cryptal-cli` crate: `login/init/project/env/secrets get|set|list/run -- cmd/export`.
- **Secret reference expansion** `${env.path.NAME}` (new `references.rs`; `expand` param). Proptest.
- **Folder-import resolution** into effective secret sets (rows exist; resolver does not). Proptest. (Relates to #39 personal-through-imports.)
- **RBAC**: roles (owner/admin/member/viewer) + per-route permission matrix (#31). Capability/scope primitives already exist.
- `cryptal recovery-export`.

## Workstream 4 — Phase 3 (Web UI)
React + Vite + TS SPA under `web/`, TS client generated from OpenAPI, axum static serving, SSE wired. Own design cycle.

## Workstream 5 — Phase 4 (Rotation + dynamic secrets)
Reminders, scheduled rotation (tokio cron), dynamic providers (Postgres/MySQL), RK/KK rotation (#21). Own design cycle.

---

## Backlog reconciliation
Close stale umbrella issues #6–9 (`1.D:` — superseded by shipped 1.D1–1.D5). Map remaining open issues to workstreams: #10–13→WS2; #14–22,#26–37→WS3; #39,#40→WS3 (personal-through-imports, personal tags); #21→WS5.

## Execution order & checkpoints
WS-0 → WS-1 can largely run in parallel (docs don't touch toolchain). Both land before WS-2 feature work. WS-2 completes Phase 1. WS-3/4/5 are sequential, each its own reviewed phase. Opus reviews every PR; user approves each phase merge.

## Verification (per workstream)
- WS-0: `cargo fmt --check`, `clippy -D warnings`, full `cargo test`, `cargo deny check`, `cargo audit` clean; `ruff check`, `ty check`, `pytest` green; CI green on all 3 OSes.
- WS-1: mkdocs builds; every public SDK method + route documented; links resolve; README accurate.
- WS-2+: phase exit criteria above; e2e on all platforms.
