# Cryptal Phase 5.A — Terminal UI (ratatui): Design + Plan

> **Status:** Approved (autonomous + user scope decision). 2026-06-22. First UI sub-project. **Read-first MVP, ratatui, terminal/ops audience** (user-chosen). Web dashboard (Phase 3) follows.

## Goal

An interactive, keyboard-driven terminal UI for browsing a cryptal instance: navigate **projects → environments → folders → secrets**, **reveal** a secret value on demand, inspect **versions** and the **audit log**, and watch a **live event feed** (SSE) that updates as secrets change. Rust-native (ratatui + crossterm), single binary, reuses `cryptal-client` directly — no Node, no new supply-chain surface, same `deny.toml`/clippy discipline as the rest of the workspace.

**This cut is read-only.** Mutations (set/delete/restore) and admin surfaces (rotation, dynamic secrets, members/tokens management) are a deliberate second cut (5.B) — browsing + reveal + live watch is a complete, shippable power-user tool on its own.

## Why ratatui (not Ink/React-for-CLI)

A secrets manager ships small, auditable, self-contained binaries with an audited dependency policy (`cargo-deny`, MIT/Apache allowlist, no wildcards, `unsafe_code = deny`). Ink would add a Node runtime + a large npm transitive tree and a second toolchain — directly at odds with that posture. ratatui keeps the TUI in-language, links `cryptal-client` (no extra HTTP hop for most calls), and reuses the existing transport/TLS/RBAC code. The browser-React option remains the right tool for the *graphical* dashboard (Phase 3), consuming the same HTTP API + OpenAPI + SSE.

## Prerequisite refactors (shared infra — these unblock both the TUI and a cleaner CLI)

The Explore surfaced two integration gaps. Both are addressed as the first task so the TUI builds on clean foundations rather than duplicating code.

### P1 — Extract `cryptal-connect` library crate
`resolve_target`, `build_client`, `default_socket_path`, `ensure_local_daemon`, `config::{load,save,config_path}`, `context::{resolve,resolve_project,find_dot_cryptal}` and the supporting types (`Target`, `TrustConfig`, `CliConfig`, `RemoteConfig`, `Context`) currently live in the **bin-only** `cryptal-cli` and cannot be depended on. They have no clap entanglement (only `anyhow`/`serde`/`toml`/`dirs`/`libc`/`cryptal-client`). Move these four modules (`connect.rs`, `config.rs`, `context.rs`, plus the parts of `output.rs` they need) into a new `crates/cryptal-connect` lib crate:
- New crate owns: the connection/config/context logic + a `ConnectError` enum (the lib's own error; what `CliError`/the TUI error map from).
- `cryptal-cli` depends on `cryptal-connect`, keeps its CLI-only `CliError` (exit-code semantics) with `From<ConnectError>` + `From<ClientError>`, and re-imports the moved items. **All existing CLI tests must stay green** — this is a pure move + re-wire, no behavior change.
- `cryptal-tui` then depends on `cryptal-connect` for identical target/context resolution (so the TUI honors `--socket`/`--url`/`--token`/`cli.toml`/`.cryptal`/env exactly like the CLI).

### P2 — Add SSE consumption to `cryptal-client`
`cryptal-client` has no event subscription; the only working consumer is the raw `hyper` handshake in `tests/e2e_sse.rs`. Add:
- Move `ServerEvent` from `cryptal-daemon/src/events.rs` into **`cryptal-proto`** (shared DTO home) as the single definition; daemon re-imports it (re-export to keep `events.rs` paths working). `cryptal-client` re-exports it too.
- `Client::subscribe_events(&self) -> Result<impl Stream<Item = Result<ServerEvent>>>` — opens `GET /v1/events`, parses the SSE `data:` JSON frames into `ServerEvent`, skips keep-alive frames, ends on stream close. Works over UDS and TCP (TCP sends the bearer token, same as other calls). Implement with the `hyper`/`bytes`/`http-body-util` deps already present + add `tokio-stream` (or `futures-util`) for the `Stream`. A small SSE line-framing parser (accumulate until blank line, take the `data:` payload) — unit-test it on canned bytes.

## TUI architecture (`crates/cryptal-tui`)

Binary crate `cryptal-tui` (binary name `cryptal-tui`). Deps: `ratatui 0.29`, `crossterm 0.28`, `tokio` (workspace), `cryptal-client`, `cryptal-connect`, `cryptal-proto`, `tokio-stream`, `anyhow`, `thiserror`. `[lints] workspace = true`.

### The Elm-style loop
Standard ratatui structure — keep it small and testable:
- **`model.rs`** — `App` state: the current `Screen`, the navigation stack, loaded lists (projects/envs/folders/secrets), selection indices, a `reveal: Option<String>` for the currently-revealed value, a bounded `events: VecDeque<ServerEvent>` ring (the live feed), a `status: StatusLine` (last error / hint), and `loading` flags. **Plain data, no I/O** — unit-testable.
- **`update.rs`** — `fn update(app: &mut App, msg: Msg)`: pure state transitions for a `Msg` enum (`Key(KeyEvent)`, `Loaded(DataPayload)`, `Event(ServerEvent)`, `Error(String)`, `Tick`). Key handling maps keys → navigation/actions and emits `Cmd`s (async data requests) the runtime executes. Pure + unit-testable (feed a `Msg`, assert the `App` delta + emitted `Cmd`s).
- **`view.rs`** — `fn view(app: &App, frame: &mut Frame)`: renders the current screen from `App`. No state mutation. (Render correctness is eyeballed; logic lives in update.)
- **`runtime.rs`** — owns the terminal (raw mode/alt-screen via crossterm, restored on exit *and* on panic via a guard), the `tokio` runtime, the `Client`, and the event multiplexer: a `tokio::select!` over (a) crossterm key events (via `EventStream`), (b) an internal mpsc of async `Cmd` results, (c) the `subscribe_events()` SSE stream, (d) a redraw tick. Dispatches `Msg`s into `update`, then calls `view`. This is the only module doing I/O.

### Screens / navigation (read-only)
A back-stack navigation (`Esc`/`h` = back, `Enter`/`l` = into, `j`/`k` or arrows = move, `/` = filter, `q` = quit, `?` = help):
1. **Projects** — list (`list_projects`). Enter → Environments.
2. **Environments** — list for the project (`list_environments`). Enter → Folder/Secret browser at `/`.
3. **Browser** — one folder level: subfolders (`list_folders`) + secrets (`list_secrets` non-recursive) at the current path. Enter on a folder descends; Enter on a secret → Secret detail. `i` toggles "resolved / through-imports" view of the listing.
4. **Secret detail** — metadata + versions (`list_versions_for_secret`); value is **hidden by default**; `r` reveals (calls `get_secret`/`get_secret_resolved`/`get_secret_expanded` on demand and shows the value until you leave the screen or press `r` again); `v` opens version history (`get_secret_version`). Revealed value is held only in `App.reveal` and cleared on navigation away.
5. **Audit** (`a` from anywhere) — recent events (`list_audit_events`, paginated by `limit`/`offset`; `n`/`p` page). Filter by the current project context.
6. **Live feed** — a persistent bottom pane (toggle with `e`) showing the last N `ServerEvent`s from the SSE stream, newest first, with `kind project/env/path/name @ ts`. When an event touches the currently-viewed folder/secret, mark the row stale / offer `R` to refetch.

### Connection & auth
On startup, resolve the target via `cryptal-connect` (`resolve_target` from flags/env/`cli.toml`, default UDS + auto-spawn) exactly like the CLI; `build_client`. CLI flags mirrored: `--socket/--url/--token/--trust-*/--project/--env/--path`. No token is entered interactively in this cut (same as CLI — token comes from `cli.toml`/env); a clear status-bar error on 401/403.

### Safety / security
- Revealed plaintext lives only in `App.reveal`, cleared on navigation; never written to disk, never logged. No value is shown until `r` is pressed.
- The live feed shows only event *metadata* (`ServerEvent` carries no secret values — confirmed by its shape).
- Terminal is restored on normal exit, error, and panic (a `Drop` guard / `std::panic::set_hook` that leaves raw mode + alt-screen) so a crash never leaves a wedged terminal.
- No new network surface — the TUI is a pure client of the existing API.

## Testing

- **`cryptal-connect`** (P1): the moved modules keep their existing unit tests (precedence resolution, `.cryptal` walk, config round-trip). `cryptal-cli`'s full suite stays green (proves the move is behavior-preserving).
- **SSE parser** (P2): unit-test the line-framer on canned SSE bytes (one event, multi-event, keep-alive frame, split-across-reads) → correct `ServerEvent`s. A daemon e2e (extend `e2e_sse.rs`) that `subscribe_events()` yields a `secret.put` after a mutation.
- **`update`** (TUI core): table-driven pure tests — given an `App` + a `Msg`, assert the next `App` + emitted `Cmd`s. Cover: navigation push/pop, selection bounds (no panic at list ends/empty lists), reveal toggle sets/clears `App.reveal`, an incoming `Event` pushes to the ring + bounds it, filter narrows the list, `Error` sets the status line.
- **No terminal/render tests** (eyeballed); keep all logic in `update`/`model` so it's covered without a TTY.
- Gate additions: the new crates are clippy-clean (`-D warnings`, `unsafe_code` only with `SAFETY:` justification — crossterm raw-mode needs none at our layer), `cargo audit`/`deny` clean with ratatui/crossterm added.

## Decomposition

1. **5.A.0 prep** — extract `crates/cryptal-connect` (P1) + add `Client::subscribe_events` and move `ServerEvent` to `cryptal-proto` (P2). CLI re-wired, all existing tests green, SSE parser + e2e tests. (No TUI yet — pure enabling refactor.)
2. **5.A.1 TUI skeleton** — `cryptal-tui` crate: runtime (terminal guard + tokio + crossterm `EventStream` + redraw), `App`/`Msg`/`update`/`view`, connection via `cryptal-connect`, Projects → Environments → Browser navigation, status bar, help overlay, quit/panic-safe restore. `update` unit tests.
3. **5.A.2 detail + audit + live** — Secret detail with on-demand reveal + versions; Audit screen (paged); the SSE live-feed pane wired through the runtime multiplexer into the `events` ring; filter (`/`). `update` tests for reveal/event/filter. Docs (`docs/tui.md`, README/roadmap/CHANGELOG), full gate + review + PR + merge.

## Out of scope (this cut → 5.B and beyond)

Writes (set/delete/restore secrets, personal secrets); admin surfaces (rotation, dynamic-secret providers/leases issue/revoke, members/identities/tokens management); editing provider configs; mouse support; theming/config; copy-to-clipboard of revealed values (a deliberate security choice to revisit); multi-instance switching. The **web dashboard (Phase 3)** is the separate next track after the TUI.

## Roadmap

New track: **Phase 5 — Terminal UI**. `5.A` read-only browser + live feed (this); `5.B` mutations + admin surfaces. **Phase 3 — Web UI** remains the graphical-dashboard track, sequenced after the TUI per the user's choice.
