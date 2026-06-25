# Cryptal Phase 3.A — Web Dashboard (read-only MVP): Design + Plan

> **Status:** Approved (autonomous + user scope/auth decisions). 2026-06-26. First browser frontend. **Read-only MVP**, served same-origin by the daemon, **token-in-memory auth + fetch-based SSE** (user-chosen). Mirrors the TUI's 5.A read cut; writes (3.B) and admin (3.C) follow.

## Goal

A browser dashboard to browse a cryptal instance — **projects → environments → folders → secrets**, **reveal** a value on demand, view **audit**, and watch the **live SSE feed** — served by the `cryptal-daemon` itself over its existing TCP/TLS port, as a small React SPA. This cut is **read-only** (mirrors TUI 5.A); it reuses the existing HTTP API with no new daemon auth surface.

## Decisions (locked)

- **Served same-origin by the daemon.** The React build is embedded in the daemon binary and served on the existing TCP/TLS listener. No separate web server, no CORS. The browser reaches the daemon over `https://<host>:<port>/` (browsers can't speak UDS, so the dashboard requires the daemon's TCP listener — `--listen-tcp`).
- **Auth = pre-minted token held in memory + fetch-SSE** (user choice). The user pastes a `cryp_…` token (minted via CLI/API) into a login screen; it lives only in React memory (never `localStorage`/`sessionStorage`/cookie), sent as `Authorization: Bearer` on every `fetch`. The live feed uses a **fetch + `ReadableStream` SSE reader** (which *can* set the header) rather than native `EventSource` (which cannot). **Zero new daemon auth code, no cookies, no CSRF.** Trade-off accepted: the token sits in JS memory, so a strict CSP is load-bearing (below).
- **Read-only first** (user choice): browse + reveal + audit + live feed. No mutations.

## Backend additions (cryptal-daemon, Rust)

The daemon today has no static serving, no `tower-http`, no CORS/CSP (confirmed). 3.A.0 adds:

### Static SPA serving — embedded, behind a `web-ui` feature
- New `web-ui` **cargo feature** on `cryptal-daemon`, **off by default**, so the normal `cargo build` / `just test` stay Node-free and the backend never depends on a JS toolchain at build time.
- With the feature **on**, a `#[derive(rust_embed::RustEmbed)] #[folder = "$CARGO_MANIFEST_DIR/../../web/dist"]` struct bakes the Vite build into the binary. A `spa_fallback` handler resolves the request path against the embedded assets; unknown paths (client-side routes) serve `index.html`. Correct `Content-Type` from the asset extension; long-cache for hashed assets, `no-cache` for `index.html`.
- With the feature **off**, `spa_fallback` returns a small built-in HTML notice ("web UI not bundled — build with `just build-web`"), so the daemon still compiles and runs with the fallback wired.
- **Wiring:** `spa_fallback` is attached as `.fallback(web::spa_fallback)` on each final per-listener app (uds/pipe/tcp) in `main.rs`. Because it is a *fallback*, it never shadows `/v1/*` (those routes match first); only unmatched paths (`/`, `/assets/*`, `/projects/…` client routes) hit it. The assets are served on the **public** path (no token needed to load the app shell — the shell then authenticates its API calls). No secret is ever in a static asset.

### Security headers / CSP middleware
- A small `from_fn` layer (applied to every listener) sets, on all responses: a **strict CSP** — `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'` (tightened during 3.A.2 against the actual Vite output; `connect-src 'self'` covers the same-origin API + SSE) — plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`. The Vite build is configured to avoid inline scripts so `script-src 'self'` holds; if an inline style block is unavoidable it is hashed, not `'unsafe-inline'`. CSP is the primary mitigation for the in-memory-token XSS exposure, so it is treated as load-bearing and verified against the real build.

### No SSE change
`/v1/events` is unchanged — the browser's fetch-SSE reader sets the `Authorization` header, so the existing protected route works as-is. (Native `EventSource` would not; we deliberately don't use it, and we do **not** add a query-param/cookie token path, which would risk token leakage in logs.)

### Build pipeline
- `justfile`: a new `build-web` recipe runs `npm ci && npm run build` in `web/`, producing `web/dist/`; a `build-daemon-web` recipe builds the daemon `--features web-ui`. `web/dist/` and `web/node_modules/` are git-ignored; `web/package-lock.json` is committed (pinned supply chain). The Rust `just lint`/`test` are unchanged (Node-free); new `web-lint` (`tsc --noEmit` + eslint) and `web-test` (`vitest run`) recipes cover the frontend.

## Frontend (`web/`, new — React + Vite + TypeScript)

A deliberately small SPA (secrets manager ⇒ minimal supply chain):
- **Deps:** `react`, `react-dom`, a tiny router (`react-router-dom`), and Vite + TypeScript + ESLint + Vitest as dev deps. **No** UI-component framework, **no** state library, **no** SSE library (the fetch-SSE reader is hand-written, ~40 lines, unit-tested) — keeps `npm audit` surface small. `package-lock.json` committed; a `just web-audit` runs `npm audit --omit=dev`.
- **No generated client.** The OpenAPI spec has gaps (admin/dynamic-secrets undocumented) and code-gen adds tooling; instead a hand-written typed `api.ts` wraps `fetch` for the read endpoints we need (all documented): list projects/environments/folders/secrets, get secret (reveal), list versions, audit, events. Each call attaches the Bearer header and maps non-2xx to a typed error (401 → "token invalid/expired", surfaced on the login screen).
- **Auth:** a React context holds the token in memory only. App boots to a **Login** screen (paste token + the daemon already serves it, so origin is implicit); on a successful `GET /v1/projects` the token is accepted and the app renders. A "lock" button clears the token (and any revealed value) and returns to Login. The token is never persisted anywhere.
- **Types** mirror the proto DTOs (`ProjectDto`, `EnvironmentDto`, `FolderDto`, `SecretDto`, `SecretVersionMetaDto`, `AuditEventDto`, `ServerEvent`) — a single `types.ts`.

### Screens (read-only)
1. **Login** — paste token; validates by hitting `/v1/projects`; clear error on 401/403.
2. **Projects** → **Environments** → **Browser** (folders + secrets at a path; click a folder to descend, a secret to open detail). Breadcrumb navigation; client-side routes (`/p/:project/:env/*`).
3. **Secret detail** — metadata + versions; value **hidden by default**; a **Reveal** button fetches `GET /v1/.../secrets/{name}` on demand and shows it; the value lives only in component state and is cleared on navigate-away / lock. Optional resolved/expanded toggle (mirrors the TUI reveal modes).
4. **Audit** — paginated table (`limit`/`offset`).
5. **Live feed** — a pane fed by the fetch-SSE reader of `/v1/events`; shows recent `ServerEvent`s (kind/project/env/path/name/ts), newest first, bounded ring; reconnects on drop. Carries only metadata (no secret values — confirmed by `ServerEvent`'s shape).

### Security (frontend)
- Revealed plaintext and the token live only in React memory; never `localStorage`/`sessionStorage`/cookie, never logged, never in the URL. Cleared on lock and on navigation away from a revealed secret.
- The fetch-SSE feed renders only event metadata.
- A strict CSP (served by the daemon) is the primary XSS mitigation; the app avoids `dangerouslySetInnerHTML` and inline scripts.
- Over TLS the self-signed cert means the user trusts it once in the browser (documented); the dashboard is loopback/trusted-network only, same posture as the rest of cryptal.

## Testing

- **Backend (3.A.0):** unit/integration tests — `spa_fallback` serves the built-in notice when `web-ui` is off and an unknown path returns `index.html` semantics when on (test with a tiny fixture embed); the CSP/security-headers layer sets the expected headers on a sample response; `/v1/*` routes are **not** shadowed by the fallback (a known route still 200s/401s as before).
- **Frontend:** `vitest` units for `api.ts` (header attached, 401 mapping) and the fetch-SSE reader (parses multi-event chunks, split reads, keep-alive, reconnect) using a mocked `fetch`/stream. Component smoke tests kept light. `tsc --noEmit` + ESLint clean.
- **Integration (3.A.2):** `just build-web` then build the daemon `--features web-ui`, run it on a loopback TCP port, and verify (curl/headless) that `/` serves the SPA `index.html`, an asset loads, the CSP header is present, and `/v1/health` still works — i.e. the embed + fallback + headers compose correctly.
- Gate: Rust `fmt`/`clippy -D warnings`/workspace tests/`cargo deny`; frontend `tsc`/eslint/`vitest`; `npm audit` reviewed (no high/critical in prod deps).

## Decomposition

1. **3.A.0 — daemon serving + CSP (Rust only).** `web-ui` feature + `rust-embed` SPA serving + `spa_fallback` on all listeners + security-headers/CSP `from_fn` layer + `justfile` `build-web`/`web-*` recipes + `.gitignore` for `web/dist`,`web/node_modules`. Built-in "not bundled" notice when the feature is off. Rust tests for fallback + headers + non-shadowing. (No frontend yet.)
2. **3.A.1 — frontend scaffold + auth + data layer + navigation.** `web/` Vite+React+TS project (pinned, minimal deps, `package-lock.json`); token context + Login; typed `api.ts` (+ vitest); the fetch-SSE reader (+ vitest); router shell; Projects → Environments → Browser navigation with breadcrumb. `tsc`/eslint/vitest green.
3. **3.A.2 — detail + reveal + audit + live feed + embed integration + docs.** Secret detail with reveal-on-demand (+ resolved/expanded), Audit (paged), the live-feed pane wired to the SSE reader, lock button. Tighten CSP against the real build; wire `just build-web` → daemon `--features web-ui` and verify the embedded app serves under CSP. New `docs/web-ui.md`; update `docs/architecture.md`/`roadmap.md`/`CHANGELOG.md`. Full gate → commit-by-commit review → PR → merge.

## Out of scope (→ 3.B and beyond)

All mutations (set/delete/restore secrets, create folders); admin surfaces (members/identities/tokens, rotation, dynamic-secrets) — these are **3.B** (writes) and **3.C** (admin), mirroring the TUI 5.B/5.C/5.D split, and the admin one-time-secret flows (mint/issue/rotate) get the same careful reveal handling as the TUI. Also out: OpenAPI coverage for admin/dynamic-secrets (only needed if/when those screens land); a cookie/session login (deliberately not built — token-in-memory chosen); multi-instance switching; theming; i18n; clipboard copy of revealed values (deliberate, revisit).

## Roadmap

New track delivered incrementally: **Phase 3 — Web UI.** `3.A` read-only browser + live feed (this); `3.B` write surface; `3.C` admin surfaces. After the TUI (5.A–5.D, complete) this is the final planned UI track.
