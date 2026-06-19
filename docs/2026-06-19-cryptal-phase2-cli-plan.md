# Phase 2.D CLI (MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use `- [ ]` tracking. Spec: `docs/2026-06-19-cryptal-phase2-cli-design.md`.

**Goal:** Ship a native `cryptal` CLI for the daily-driver workflow (connect, secrets CRUD, `run`, `export`), local-first over UDS with auto-spawn, remote via `login`.

**Architecture:** New `crates/cryptal-cli` binary crate (clap derive, tokio) wrapping the tested `cryptal-client`. Thin: config/context resolution + output + process exec only; everything else is a client call.

**Tech Stack:** Rust 1.96, clap 4 (derive), tokio, `toml`, `dirs`, serde/serde_json, `cryptal-client`, `cryptal-proto`; dev: `assert_cmd`, `tempfile`, `predicates`.

**Conventions:** `~/.cargo/bin/cargo`. Repo enforces `clippy -D warnings`, rustfmt, `cargo deny`/`audit` locally (no CI). `publish = false` + `[lints] workspace = true` on the crate. No leading underscores. Conventional commits. Daemon e2e scaffolding to mirror: `crates/cryptal-client/tests/e2e_sse.rs` (boots `cryptal-daemon` over UDS via `assert_cmd`).

---

## File structure (responsibilities)

| File | Responsibility |
|---|---|
| `crates/cryptal-cli/Cargo.toml` | crate manifest, deps, lints, publish=false |
| `crates/cryptal-cli/src/main.rs` | clap command tree, dispatch, global flags, exit-code mapping |
| `crates/cryptal-cli/src/config.rs` | `cli.toml` load/save (mode 0600), `RemoteConfig` |
| `crates/cryptal-cli/src/context.rs` | resolve project/env/path (flags > env > `.cryptal` walk) |
| `crates/cryptal-cli/src/connect.rs` | build `Client` (TCP from config/flags vs local UDS + auto-spawn) |
| `crates/cryptal-cli/src/output.rs` | human/json render; `ClientError`→exit code; `CliError` |
| `crates/cryptal-cli/src/commands/{status,auth,init,secrets,run,export}.rs` | one command group each |
| `crates/cryptal-cli/tests/*.rs` | `assert_cmd` integration tests per command group |

Root `Cargo.toml`: add `crates/cryptal-cli` to `members`. Add `toml = "0.8"` (and `predicates = "3"` dev) — check licenses with `cargo deny check` (MIT/Apache).

---

## Task 1: Crate skeleton + clap tree + workspace wiring

**Files:** Create `crates/cryptal-cli/Cargo.toml`, `crates/cryptal-cli/src/main.rs`; Modify root `Cargo.toml` (`members`).

- [ ] **Manifest** — `name = "cryptal-cli"`, `[[bin]] name = "cryptal" path = "src/main.rs"`, `publish = false`, `[lints] workspace = true`. Deps: `cryptal-client`/`cryptal-proto` (path), `clap = { version = "4", features = ["derive", "env"] }`, `tokio = { workspace = true }`, `serde = { workspace = true }`, `serde_json = { workspace = true }`, `toml = "0.8"`, `dirs = "6"`, `anyhow = "1"`. Dev: `assert_cmd = "2"`, `tempfile = "3"`, `predicates = "3"`, `cryptal-core` (path, for `Key32`/spawning the daemon in tests).
- [ ] **clap tree** in `main.rs`: top-level `Cli { global flags; command: Command }`. Global flags (all `#[arg(global = true)]`): `--project/-p` (env `CRYPTAL_PROJECT`), `--env/-e` (env `CRYPTAL_ENV`), `--path` (env `CRYPTAL_PATH`), `--socket` (env `CRYPTAL_SOCKET`), `--url` (env `CRYPTAL_URL`), `--token` (env `CRYPTAL_TOKEN`), `--json`, `--quiet/-q`. `Command` enum variants: `Status`, `Login{…}`, `Logout`, `Init{…}`, `Secrets{ #[command(subcommand)] SecretsCmd }`, `Run{…}`, `Export{…}`. Stub each handler to `todo!()`-free: return `Ok(())` printing "not yet implemented" to stderr + exit 1, EXCEPT make `--version`/`--help` work (clap built-in via `#[command(version)]`).
- [ ] **Verify:** `~/.cargo/bin/cargo build -p cryptal-cli`; `~/.cargo/bin/cargo run -p cryptal-cli -- --help` shows the command tree; `cargo clippy -p cryptal-cli -- -D warnings` clean.
- [ ] **Test** (`tests/cli_smoke.rs`): `assert_cmd` — `cryptal --version` exits 0 and prints a version; `cryptal --help` contains "secrets" and "run".
- [ ] **Commit:** `feat(cli): crate skeleton + clap command tree`

## Task 2: `config.rs` — cli.toml load/save (0600)

**Files:** Create `crates/cryptal-cli/src/config.rs`; Modify `main.rs` (`mod config;`).

- [ ] **Types:** `struct RemoteConfig { url: String, token: String, trust: TrustConfig }` where `enum TrustConfig { Cert(PathBuf), Fingerprint(String), System }` serialized in `[remote]` as `trust_cert`/`trust_fingerprint`/`trust_system` (serde with `#[serde(untagged)]`-style or explicit Options + a validation that exactly one is set). `struct CliConfig { remote: Option<RemoteConfig> }`.
- [ ] **`config_path() -> PathBuf`**: `dirs::config_dir().join("cryptal/cli.toml")`. Allow override via `CRYPTAL_CONFIG` env (used by tests).
- [ ] **`load() -> Result<CliConfig>`**: if absent → `CliConfig{ remote: None }`; else parse TOML.
- [ ] **`save(&CliConfig) -> Result<()>`**: create parent dir; write TOML; set mode `0o600` on unix (`std::os::unix::fs::PermissionsExt`); on non-unix just write. Refuse-to-read-world-readable is a load-time warning (note in status).
- [ ] **Unit tests** (`#[cfg(test)]`, using `CRYPTAL_CONFIG` to a tempdir): save then load round-trips each `TrustConfig` variant; saved file is mode 0600 (unix); missing file → `remote: None`.
- [ ] **Commit:** `feat(cli): cli.toml config load/save with 0600 perms`

## Task 3: `context.rs` — project/env/path resolution + `.cryptal` walk

**Files:** Create `crates/cryptal-cli/src/context.rs`; Modify `main.rs` (`mod context;`).

- [ ] **Types:** `struct DotCryptal { project: Option<String>, env: Option<String>, path: Option<String> }` (TOML). `struct Context { project: String, env: String, path: String }`.
- [ ] **`find_dot_cryptal(start: &Path) -> Option<(PathBuf, DotCryptal)>`**: walk up from `start` to filesystem root looking for `.cryptal`; parse the first found.
- [ ] **`resolve(flags, env_lookup, cwd) -> Result<Context>`**: per field, `flag > env var > .cryptal value`; `path` defaults to `/`; missing `project`/`env` → `CliError` "no project/env context — pass --project/--env or run `cryptal init`". Return also a `source` map (Flag/Env/DotFile/Default) for `status`.
- [ ] **Unit tests:** flag beats env beats `.cryptal`; upward walk finds `.cryptal` in a parent dir; path defaults to `/`; missing project errors. Use `tempfile` dirs + an injected env-lookup closure (don't mutate real env).
- [ ] **Commit:** `feat(cli): project/env/path context resolution + .cryptal walk`

## Task 4: `connect.rs` — build Client (TCP vs local UDS + auto-spawn)

**Files:** Create `crates/cryptal-cli/src/connect.rs`; Modify `main.rs` (`mod connect;`).

- [ ] **`resolve_target(flags, env, config) -> Target`**: precedence flags > env > `cli.toml` remote > local UDS default. `enum Target { Uds(PathBuf), Tcp{ url, token, trust } }`. Local default socket path = `cryptal_daemon::listener::default_socket_path()` equivalent — replicate the path logic (UDS default) in the CLI (don't depend on the daemon crate); document the rule.
- [ ] **`build_client(target) -> Result<Client>`**: `Uds` → `Client::unix(path)` (after ensuring the daemon is up, see below); `Tcp` → `Client::tcp(&url).token(&token)` + trust (`.trust_cert_file(p)?` / `.trust_fingerprint_sha256(bytes)` parsing hex / `.trust_system_roots()`)`.build()`.
- [ ] **`ensure_local_daemon(socket: &Path) -> Result<()>`**: if socket connects, return; else find the daemon binary (`CRYPTAL_DAEMON` env > sibling of current exe named `cryptal-daemon[.exe]` > `cryptal-daemon` on PATH), spawn detached (`start_new_session`/Windows creationflags like `auto_daemon.py`), poll the socket up to ~3s. Mirror `python/cryptal/auto_daemon.py` logic in Rust.
- [ ] **Tests:** `resolve_target` precedence (unit, injected inputs). Auto-spawn covered in a later integration test; most command tests pass `--socket` explicitly to a test-booted daemon (deterministic).
- [ ] **Commit:** `feat(cli): connection target resolution + local daemon auto-spawn`

## Task 5: `output.rs` — rendering + error/exit-code mapping

**Files:** Create `crates/cryptal-cli/src/output.rs`; Modify `main.rs`.

- [ ] **`enum CliError`** (thiserror): `Usage`, `Connection(String)`, `NotFound(String)`, `Conflict(String)`, `Other(anyhow::Error)`; `fn exit_code(&self) -> i32` → 2/3/4/5/1. `From<cryptal_client::ClientError>`: map `Api{status:404}`→NotFound, `401|403`→Connection (auth), other→Other; `Tls`/`Config`/`Io`→Connection.
- [ ] **`print_table(headers, rows)`**, **`print_json<T: Serialize>(&T)`**, **`println_value(s)`** (raw, for `secrets get`). Respect `--quiet`.
- [ ] **main dispatch:** map returned `CliError` → eprintln + `std::process::exit(code)`.
- [ ] **Unit tests:** ClientError→CliError mapping for 404/401/other; exit codes.
- [ ] **Commit:** `feat(cli): output rendering + error/exit-code mapping`

## Task 6: `status` + `login` + `logout`

**Files:** Create `crates/cryptal-cli/src/commands/{mod,status,auth}.rs`; Modify `main.rs`.

- [ ] **`login`**: args `--url`, `--token`, one of `--trust-cert|--trust-fingerprint|--trust-system`. Build a Client, validate via `client.health()` (add a `health()` to cryptal-client if absent — `GET /v1/health`, no auth) OR a cheap `list_projects()`; on success `config::save` with the remote (0600). Print "logged in to <url>".
- [ ] **`logout`**: clear `remote`, save (or delete file). Print "logged out".
- [ ] **`status`**: show resolved target (local UDS path / remote url), token present (bool, never the value), and project/env/path with each field's source. `--json` emits a struct.
- [ ] **Integration test** (`tests/auth_status.rs`): boot daemon over UDS (assert_cmd cargo_bin, mirror e2e_sse.rs), set `CRYPTAL_CONFIG`+`CRYPTAL_SOCKET` to test values; `status` shows local target; `login`/`logout` against the TCP listener writes/clears `cli.toml` (assert file mode 0600, token absent from stdout).
- [ ] **Commit:** `feat(cli): status, login, logout`

## Task 7: `init`

**Files:** Create `crates/cryptal-cli/src/commands/init.rs`; Modify `main.rs`.

- [ ] **`init`**: args `--project`, `--env`, `--path` (default `/`), `--force`. Write `.cryptal` TOML in cwd; refuse to overwrite without `--force`. Print the path written.
- [ ] **Integration test:** `init` in a tempdir writes `.cryptal`; a subsequent `status` run from a subdir resolves the context via upward walk.
- [ ] **Commit:** `feat(cli): init writes .cryptal context file`

## Task 8: `secrets get/set/list/delete`

**Files:** Create `crates/cryptal-cli/src/commands/secrets.rs`; Modify `main.rs`.

- [ ] **Subcommands:** `list [--recursive] [--reveal] [--tags <t,…>] [--imports] [--json]`, `get <NAME> [--imports] [--json]`, `set <NAME> [VALUE|--stdin] [--comment]`, `delete <NAME> [--yes]`. Resolve context for project/env/path; call the matching client methods (`list_secrets`, `get_secret`, `put_secret`, `delete_secret`). `get` prints the raw value via `println_value`; `--json` prints the object. `list` prints a table (name, version, updated_at, imported_from) or json; values shown only with `--reveal`. `set --stdin` reads all stdin. `delete` prompts unless `--yes` or non-tty.
- [ ] **Integration test** (`tests/secrets.rs`): set→get roundtrip (value exact, no trailing newline beyond one); `--stdin` set; `list` shows the name and hides value without `--reveal`; `get` on missing name exits 4; `delete --yes` then `get` exits 4; `--json` shapes parse.
- [ ] **Commit:** `feat(cli): secrets get/set/list/delete`

## Task 9: `run`

**Files:** Create `crates/cryptal-cli/src/commands/run.rs`; Modify `main.rs`.

- [ ] **`run [--recursive] [--imports] -- <cmd> [args…]`**: fetch secrets at the resolved path (`list_secrets(..., recursive, include_imports=imports)`); build an env map NAME→value; reject a name containing `=` or NUL (CliError::Other, exit 1); on `--recursive` a duplicate NAME across folders → CliError::Conflict (exit 5) listing the names. Spawn the child with the merged env (current env + secrets overriding), inherit stdio, wait, and exit with the child's status (or 127 if spawn fails). Use `clap`'s `trailing_var_arg`/`--` to capture the command.
- [ ] **Integration test** (`tests/run.rs`): seed a secret `GREETING=hi`; `cryptal run -- printenv GREETING` (or a tiny portable probe; on unix use `sh -c 'echo $GREETING'`) prints `hi` and exits 0; child non-zero exit (`sh -c 'exit 7'`) propagates 7; a secret named `BAD=` errors; `--recursive` collision across two folders exits 5.
- [ ] **Commit:** `feat(cli): run -- inject secrets as env and exec`

## Task 10: `export`

**Files:** Create `crates/cryptal-cli/src/commands/export.rs`; Modify `main.rs`.

- [ ] **`export [--recursive] [--imports] [--format dotenv|json|shell]`** (default dotenv): same value set + collision/illegal-name rules as `run`. `dotenv`: `NAME=value` with values double-quoted and `"`/`\`/newline escaped; `shell`: `export NAME='value'` with single-quote escaping (`'\''`); `json`: `{ "NAME": "value" }`. Print to stdout.
- [ ] **Integration test** (`tests/export.rs`): export dotenv contains `NAME="value"`; json parses to the right map; shell form is `export NAME='value'`; a value with quotes/newline is escaped so the dotenv/shell line is safe (round-trip via `sh -c 'eval "$(cryptal export --format shell)"; echo "$NAME"'` optional).
- [ ] **Commit:** `feat(cli): export dotenv/json/shell`

## Task 11: docs + workspace verification + review

**Files:** Create `docs/cli.md`; Modify `README.md`, `docs/index.md` nav (`mkdocs.yml`), `CHANGELOG.md`, `docs/roadmap.md`.

- [ ] **`docs/cli.md`**: install (`cargo build -p cryptal-cli` / `cargo install`), the local-first model, `login`/`status`/`init`, every command with examples, env vars, exit codes, the personal-overrides-in-run limitation (#39). Add to `mkdocs.yml` nav + README link.
- [ ] **CHANGELOG `[Unreleased]` Added:** the `cryptal` CLI (MVP). **roadmap:** add a Phase 2 section, mark 2.D CLI MVP done.
- [ ] **Full local gate:** `cargo fmt --all`, `clippy --workspace --all-targets -D warnings`, `cargo test -p cryptal-cli` (+ the other crates unaffected), `cargo deny check`, `cargo audit`. Confirm `toml`/`predicates` licenses pass.
- [ ] **Commit-by-commit phase review** (merge-base..HEAD): structure, no secret/token leakage in output, 0600 config, exit codes, no leading underscores.
- [ ] **Commit:** `docs: document the cryptal CLI (MVP)`

---

## Spec ↔ plan coverage

| Spec section | Task |
|---|---|
| Architecture / crate | 1 |
| Connection & auth (cli.toml 0600, precedence) | 2, 4, 6 |
| Project/env context (.cryptal) | 3, 7 |
| `secrets` get/set/list/delete | 8 |
| `run` | 9 |
| `export` | 10 |
| Output/errors/exit codes | 5 (used by 6–10) |
| Local-UDS auto-spawn | 4 |
| Testing | every task + integration files |
| Distribution / docs | 11 |

**Self-review:** no placeholders; types consistent (`CliError`, `Context`, `RemoteConfig`, `Target` reused across tasks); every spec section maps to a task; `health()` on the client is flagged as a possible small addition in Task 6.
