# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Web dashboard:** success **toasts** for mutations. Creating/updating/deleting secrets and folders, restoring versions, creating/deleting identities, assigning/removing members, revoking tokens, and creating/deleting providers or revoking leases now show a transient bottom-right confirmation, instead of silently closing the modal and refetching. A small dependency-free `ToastProvider`/`useToast`; toasts carry only outcome messages, never secret values. See [docs/web-ui.md](docs/web-ui.md).

### Changed

- **TUI:** introduced a shared `style` module (`header()`, `highlight(accent)`, `dim()`) and routed the previously ad-hoc, re-spelled styles through it. This fixes an inconsistency where the selected-row foreground was black on most screens but white on the projects screen — it is now uniformly black on the accent background across every screen. No other visual change.

- **Web dashboard (modernisation):** a light contemporary polish pass — a sticky, layered header with an **active-navigation underline** (Audit/Admin), subtle page-background depth (a faint radial accent glow), a gradient primary button with a hover lift, softer corner radii on cards/lists/tables, unified input/select focus transitions, and a gentle pulse on the connected live-feed dot. No layout or behavioural changes.

- **TUI:** the help overlay (`?`) is now **scrollable** (`↑`/`↓` or `j`/`k`, `PgUp`/`PgDn`, `g`/`G`). The keymap is longer than a typical terminal is tall, so the lower bindings were previously clipped off-screen and undiscoverable; they're now reachable. `?` or `Esc` closes it. See [docs/tui.md](docs/tui.md).

- **TUI (visual pass):** empty lists/tables now render a centred message (e.g. "No projects yet.", "This folder is empty.", "No tokens for this identity.") across the projects, environments, browser, members, identities, tokens, and audit screens, instead of a blank bordered box. The live-feed pane now appears as soon as it is toggled on (showing "No events yet." until the first event) rather than staying hidden until an event arrives. See [docs/tui.md](docs/tui.md).

- **Web dashboard (visual pass — part 2):** replaced the emoji glyphs (which render inconsistently across platforms) with a consistent set of inline, monochrome **SVG icons** (`currentColor`, no external assets) for the admin sections and the folder/secret rows. Bare "No X found" paragraphs are now consistent **empty-state blocks** (muted icon + message) via a reusable `EmptyState` component. New `Icon` + `EmptyState` components. See [docs/web-ui.md](docs/web-ui.md).

- **Web dashboard (visual pass — part 1):** a CSS-level polish pass for a more professional feel — larger, bolder page titles with a divider rule; list rows gain a hover accent bar and an animated trailing chevron to signal navigability; buttons get a pressed (`:active`) state and consistent transitions; the login card gains elevation and a cleaner focus ring; and the whole layout is now **responsive** (header wraps, the live-feed pane stacks below the content, and padding tightens on narrow screens). Added a Vite dev-server proxy (`npm run dev` → hot-reload against a running daemon) — see [docs/web-ui.md](docs/web-ui.md).

### Fixed

- **TUI:** the status bar no longer hides the status/error message behind the keymap hint on narrow terminals. The hint reserved its full byte-length width (forcing the status to whatever was left, possibly nothing) and mis-measured multibyte glyphs. The hint is now laid out by display width and treated as secondary — at least half the bar is reserved for a present status, and the hint is clipped to the remaining width.

- **Web dashboard (a11y):** closing a modal now restores keyboard focus to the element that opened it, instead of dropping focus onto `<body>`. The modal already trapped focus and moved it in on open; it now captures the previously-focused element and restores it on close.

- **Web dashboard:** dynamic-secret lease statuses now update **live**. The active/expired status is derived from `expires_at` vs the current time, but it was only evaluated at render — so a lease that was "active" when the table loaded stayed "active" on screen even after it expired, until the next refetch. A one-second clock tick (active only while leases are present) now flips a lease to "expired" the moment it passes its expiry.

- **Web dashboard:** added an app-level error boundary. A render-time throw anywhere in the dashboard previously blanked the entire page; it now shows a recoverable "Something went wrong / Reload" fallback. The error text goes to the console only — never surfaced into the UI (so a render error can't leak data). See [docs/web-ui.md](docs/web-ui.md).

- **Web dashboard:** graceful session-resume on reload/deep-link. The token is in-memory only, so reloading returns you to login — but the route was already preserved (re-entering the token returns you to where you were). The login screen now acknowledges this with a "Session ended — you'll return to `<route>`" hint and clearer copy, instead of silently appearing as a cold start. See [docs/web-ui.md](docs/web-ui.md).

- **Web dashboard:** a **403** on a read (browsing a project/environment/folder/secret you lack permission for) now surfaces inline as "Insufficient permissions for this resource" and keeps you logged in, instead of clearing the session — a viewer browsing into one folder they cannot read is no longer logged out of the whole dashboard. Only a 401 locks the session. (The API client now gives 401 and 403 distinct messages.) Removed the dead `SecretPlaceholder` page.

- **Web dashboard:** the dynamic-secrets leases table now shows a correct three-state, colour-coded **Status** column (active / expired / revoked) instead of "active" for any non-revoked lease — a lease past its expiry is no longer shown as active. Added a `--color-warning` design token.

- **Web dashboard:** the live-feed connection indicator no longer shows "Reconnecting" (red) on a healthy connection. It was only flipped to "connected" by the first business event, but the server's keep-alive heartbeats are comment frames that produce no events — so an idle-but-healthy stream appeared disconnected forever. `openEventStream` now reports connection via an `onOpen` callback fired when the stream is established (HTTP 200 + body). See [docs/web-ui.md](docs/web-ui.md).

- **TUI polish (correctness):** dynamic-secret leases now show a correct three-state status — **revoked** / **expired** (past `expires_at` but not revoked) / **active** — colour-coded, instead of always showing "active" until explicitly revoked. Status-bar messages are now coloured by outcome (green for success/info, red for errors) instead of always red. Hardened the audit page-number math against a divide-by-zero in the render path. The runtime now stamps the model's wall-clock before each draw so the render layer stays pure. See [docs/tui.md](docs/tui.md).

### Added

- **Web dashboard Phase 3.C** — admin surfaces (members, identities, tokens, key rotation, dynamic secrets) with full mutation support and one-time-secret reveals. Minted access tokens, issued database passwords, and env-backed rotated root keys are each surfaced exactly once in a `SecretOnceModal` — a dedicated modal that displays the value in selectable plaintext with a loud "copy now" banner and clears the value from the DOM on any dismiss. Provider DSNs are entered via a `type="password"` field, cleared on close. Destructive actions (remove member, delete identity, revoke token, rotate keys, delete provider, revoke lease) are gated by confirmation dialogs. 401 → session lock; 403 → inline "insufficient permissions". No clipboard API, no secret in URL/storage/logs/SSE. `SecretOnceModal`, `FormModal` `select` field kind, and 13 new `ApiClient` mutation methods. 129 tests, 11 test files passing. **Web dashboard feature-complete.** See [docs/web-ui.md](docs/web-ui.md).

- **Web dashboard Phase 3.B** — web dashboard writes (set/edit secret, create folder, delete, restore version) for shared secrets. **New secret** / **New folder** from a Browser toolbar; per-secret **Delete**; **Set value**, **Delete**, and per-version **Restore** on the Secret detail screen. A member role or higher is required; a 403 is surfaced inline. The secret value field is a `type="password"` input held in component state only and cleared on modal close (success or cancel); the `putSecret`/`restoreVersion` client methods return `void` and drop the server's plaintext response body; any revealed value is cleared after a mutation; destructive actions are gated behind a confirmation dialog. No new dependencies. See [docs/web-ui.md](docs/web-ui.md).

- **Web dashboard Phase 3.A** — read-only browser-based dashboard embedded in `cryptal-daemon` (`--features web-ui`). Login with a bearer token (in-memory only; never persisted); browse the project → environment → folder → secret tree (values masked on browse); reveal secret values on demand with a dedicated **Reveal** button (value held in component state, cleared on hide/navigate/lock/unmount); optional **Resolve references** toggle (`?expand=true`); version history table. Paginated **Audit log** screen (50/page, Prev/Next). **Live event feed** pane: fetch-based SSE stream authenticated with the in-memory token, bounded ring of 200 events, connected/reconnecting indicator. Strict CSP (`default-src 'self'; connect-src 'self'; object-src 'none'; …`). No copy button (deliberate). Copy is not provided; reveal on demand and close when done. See [docs/web-ui.md](docs/web-ui.md).

- **Terminal UI Phase 5.D** — TUI admin mutations — assign/remove members, create/delete identities, mint/revoke tokens, rotate KMS/root keys, manage dynamic-secret providers and leases, via a multi-field form overlay and a one-time-secret reveal overlay (minted token / issued password / rotated root key shown once, redacted everywhere else). Dynamic Secrets: `Tab` switches focus between the Providers and Leases tables; `a` opens a 6-field provider form (name, kind, TTL, admin DSN, optional creation/revocation SQL); `i` issues credentials for the selected provider using its default TTL; `D` deletes the selected provider; `x` revokes the selected lease. The admin DSN is a `Text{secret:true}` field — typed on screen but redacted in all `Debug` output and logs. Issued credentials (database password) are surfaced exactly once in the one-time-secret overlay and never stored, logged, or auto-copied. **The TUI is now feature-complete.** See [docs/tui.md](docs/tui.md).

- **Terminal UI Phase 5.C** — TUI admin read surfaces: `m` opens an admin hub with read-only Members, Identities, Tokens (per identity), key-rotation status, and dynamic-secret providers/leases screens. No secret material is displayed (token/lease/provider DTOs are metadata-only). Dynamic Secrets requires a project context; Tokens is reached by pressing `Enter` on an identity row. All screens support `R` to refresh; `Esc` returns up the admin navigation stack. See [docs/tui.md](docs/tui.md).

- **Terminal UI Phase 5.B** — TUI secret mutations: set/edit secret value, create folder (`n`/`N`/`s` keys), delete secret, restore version (`d`/`u` keys), with an input overlay for text capture and a confirm overlay (yes/no gate) for all destructive actions. The input overlay redacts secret buffers in `Debug`/logs; the confirm overlay uses a red border to signal destructive intent. See [docs/tui.md](docs/tui.md).

- **Terminal UI Phase 5.A.2** — `cryptal-tui` now supports: secret detail screen with on-demand reveal (raw / resolved / expanded modes); audit log screen with pagination (`n`/`p`) and filters; live SSE event feed pane (press `e`) with 200-event ring buffer and change-hint indicator (`●`); case-insensitive filter mode (press `/`); `R` key to refresh the current screen on demand. Reveal plaintext is held in RAM only and is cleared automatically on any navigation away from the Secret Detail screen. See [docs/tui.md](docs/tui.md).

- **Dynamic secrets — lease sweeper + CLI (Phase 4.C)** — `cryptal dynamic-secrets` CLI subcommand for managing Postgres dynamic-secret providers and credential leases. `provider set/list/delete`, `creds <provider> [--ttl]`, `leases list [--all]`, `leases revoke <id>`. Admin DSN is sealed at rest under the project DEK and is never exposed in any list or JSON response. Passwords appear only in the `creds` response (once). Daemon scheduler extended with a lease-sweep pass (`CRYPTAL_LEASE_SWEEP_SECS` / `--lease-sweep-secs`, default disabled) that auto-revokes expired leases via the upstream provider; per-lease failures set `revoke_error` and retry on the next sweep. See [docs/dynamic-secrets.md](docs/dynamic-secrets.md). **Security note:** database connections use `NoTls` in this cut — register providers only over trusted/loopback networks.

- **Key rotation (Phase 4.A)** — `POST /v1/admin/rotate-kms-key` re-wraps all project DEKs under a new KMS key; `POST /v1/admin/rotate-root-key` rotates the root key with automatic persistence for file-backed deployments (returns the new key in the response for env-backed deployments). Both routes require `owner` role over TCP; UDS is always allowed. CLI: `cryptal admin rotate-kms-key [--yes]`, `cryptal admin rotate-root-key [--new-key <b64>] [--yes]`. Python SDK unaffected (#21).

- **Scheduled rotation + status (Phase 4.B)** — daemon scheduler proactively rotates the KMS key (`CRYPTAL_KMS_ROTATE_DAYS`) and emits audit warnings for the root key (`CRYPTAL_ROOT_REMIND_DAYS`). New `GET /v1/admin/rotation-status` endpoint returns current rotation state (age, policy, due status, count) for both keys. CLI: `cryptal admin rotation-status [--json] [--quiet]`. Requires `owner` role over TCP; UDS always allowed.

- **Personal overrides compose through folder imports** — `secrets.get(resolve=True, include_imports=True)` (Python SDK) and `secrets get --resolve --imports` (CLI) now return the personal override for an imported secret when one exists, falling back to the shared import value otherwise (#39).

- **Secret references (`${...}` expansion)** — secret values can embed references
  to other secrets in the same project using `${NAME}`, `${/path/NAME}`,
  `${env:NAME}`, or `${env:/path/NAME}` syntax. Expansion is opt-in at read time
  (`expand=true` on the API, `--expand` on the CLI, `expand=True` in Python SDK);
  stored values are never mutated. `$${...}` escapes to a literal `${...}`.
  Errors on unresolved references, cycles, or depth > 32.
  CLI: `cryptal secrets get --expand`, `cryptal run --expand`, `cryptal export --expand`.
  Python: `client.secrets.get(..., expand=True)`.
  See [docs/references.md](docs/references.md).
- **RBAC — roles + project membership** — four predefined roles (`owner`, `admin`,
  `member`, `viewer`) with enforcement on every TCP request. Role assignments are
  per-identity and optionally scoped to a project. V007 migration bootstraps existing
  identities as instance owners; new identities receive no role by default (deny-by-default).
- **Members management API** — `POST/GET/DELETE /v1/projects/{p}/members` and
  `POST/GET/DELETE /v1/members` (instance scope). All routes require `members:*:admin`.
  Returns `RoleAssignmentDto` with project slug (not internal ID).
- **`cryptal members`** CLI subcommand — `assign`, `list`, `remove` with `--project`
  (optional, omit for instance scope), `--role`, `--identity`, `--yes`.
- **Python `client.members`** — `MembersAPI` with `assign(...)`, `list(...)`, `remove(...)`.
- **`cryptal` CLI (MVP)** — `status`, `login`, `logout`, `init`, `secrets get|set|list|delete`, `run`, `export`. Local-first (zero-config over UDS with daemon auto-spawn); `cryptal login` for remote TCP targets. See [docs/cli.md](docs/cli.md).
- **cryptal CLI management subcommands (cut 2)** — `projects`, `environments` (alias `env`), `folders`, `tags`, `imports`, `audit`, `identities`, `identity-kinds`, `tokens`. Together with the MVP, the CLI is now self-sufficient for all day-to-day secret and resource management tasks. See [docs/cli.md](docs/cli.md).

### Added (Phase 1.E)

- **Audit read API** — `GET /v1/audit` with optional filters `project`, `actor`, `action`,
  `since`, `until`, `limit` (default 100, max 1000), `offset`. Returns `{"events":[…]}`.
  Requires scope `audit:*:read` on TCP. Python: `client.audit.list(...)`.
  Rust client: `list_audit_events(...)`.
- **Version pruning** — `POST /v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune?path=…`
  Body: `{"keep_last":N,"older_than":ms_epoch}`. Returns `{"deleted":N}`.
  `keep_last` is clamped to ≥1; the current version is never deleted.
  Python: `client.secrets.prune_versions(project, env, *, path, name, keep_last, older_than=None)`.
  Rust client: `prune_versions(...)`.
- **SSE event stream** — `GET /v1/events` streams `ServerEvent` objects as Server-Sent Events.
  Event kinds: `secret.put`, `secret.delete`, `secret.restore`,
  `personal_secret.put`, `personal_secret.delete`, `personal_secret.restore`.
  Keep-alive heartbeat every 15 s. Requires `secrets:*:read` scope on TCP.
- **OpenAPI 3.x spec** — `GET /v1/openapi.json` (no auth) serves the utoipa auto-generated spec
  at runtime on the public router alongside `/v1/health`. 28 paths, 46 schemas.
- **`inject_env` helper** (Python) — `client.inject_env(project, env, *, path="/", prefix="", override=False, into=None) -> dict[str, str]`
  fetches secrets under `path` and injects them as environment variables into `os.environ`
  (or a caller-supplied mapping). Returns the dict of keys actually injected.
- **Windows named-pipe transport** — daemon, client, and auto-spawn now support
  `\\.\pipe\cryptal-<USERNAME>` on Windows. Singleton enforcement via
  `ServerOptions::first_pipe_instance`. Validated in CI.
- **Security smoke harness** — automated tests exercising auth enforcement, scope rejection,
  and audit-log coverage for Phase 1.E endpoints.

### Engineering Hardening (WS0)

These changes bring the repository up to a production-ready quality baseline
before the first public release. No public API was broken; the changes are
infrastructure and tooling only unless noted.

#### Toolchain and Dependencies

- Bumped Rust toolchain from `1.85` to `1.96.0` (pinned via `rust-toolchain.toml`).
  This unblocked several CVE-patched dependency upgrades.
- Migrated PyO3 `0.23` → `0.29`, clearing RUSTSEC-2025-0020 and RUSTSEC-2026-0177.
- Migrated `rand` / `getrandom` `0.8/0.2` → `0.10/0.4`; removed unused `rand` dep.
- Bumped `rusqlite` `0.32` → `0.39` and `refinery` `0.8` → `0.9`.
- Bumped `axum-server` `0.7` → `0.8`, which drops the unmaintained `rustls-pemfile`
  crate; migrated PEM loading to `rustls-pki-types` directly.
- Bumped `lru` `0.13` → `0.18`, clearing RUSTSEC-2026-0002.
- Bumped `time`, `url`, and `rustls-native-certs` to clear outstanding advisories.

#### Lint and Format

- Added `rustfmt.toml` and `clippy.toml` with project-wide Rust formatting/lint config.
- Enabled `[workspace.lints]` in `Cargo.toml`: `unsafe_code = "deny"`,
  `clippy::all = "deny"`. All clippy warnings resolved.
- Added `ruff` and `ty` configuration in `pyproject.toml`; added type annotations to
  the Python SDK; resolved all lint and type errors.

#### Dependency Policy

- Added `deny.toml` (`cargo-deny`) with vulnerability, license, duplicate, and
  source policies.
- Added Dependabot configuration for automated dependency PRs (Rust + Python).

#### Repo Governance

- Added `LICENSE-MIT` and `LICENSE-APACHE` (dual MIT OR Apache-2.0 license).
- Added `SECURITY.md` with disclosure policy and trust-model documentation.
- Added `CONTRIBUTING.md` with setup, build, test, and PR guidelines.
- Added `.editorconfig` for consistent editor behaviour across languages.
- Added `.pre-commit-config.yaml` with Rust, Python, and general hooks.
- Added `justfile` task runner with `fmt`, `lint`, `test`, `test-py`, `audit`,
  `build-wheel`, and `docs` recipes.

### Feature Baseline (Phase 1)

The following features were implemented across phases 1.A through 1.D4:

- **AES-256-GCM encryption** — all secret values encrypted at rest with a
  per-installation root key.
- **Projects, environments, folders** — hierarchical organisation for secrets.
- **Secret versioning** — full version history with restore and soft-delete.
- **Tags** — attach/detach arbitrary tags to secrets; tag CRUD.
- **Folder import** — bulk-import secrets from a directory tree.
- **Audit log** — every mutation records `actor_id`, timestamp, operation, and
  target; TCP-authenticated requests capture the caller identity automatically.
- **Identities and tokens** — named identities with scoped bearer tokens for
  TCP access control.
- **Personal secrets** — per-identity shadow secrets that override shared secrets
  for a specific caller; resolved transparently via `GET /v1/secrets/:id?resolve=true`.
- **UDS + TCP/TLS transport** — daemon listens on a Unix-domain socket (same-user
  trusted) and optionally on TCP with TLS and bearer-token authentication.
- **Python SDK** — `maturin`/`PyO3` extension with a `Client` class, project/secret
  CRUD, personal-secret API, and `PermissionError` mapping for 401/403 responses.

[Unreleased]: https://github.com/wazag/cryptal/compare/HEAD...HEAD
