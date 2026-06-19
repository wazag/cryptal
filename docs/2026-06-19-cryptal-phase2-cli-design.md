# Cryptal Phase 2.D — CLI (MVP) Design

> **Status:** Approved (autonomous). Created 2026-06-19. First Phase 2 sub-project.
> Scope: daily-driver MVP. A second cut adds the full management surface (project/env/folder/tag/identity/token CRUD).

## Goal

Ship a native `cryptal` command that turns the daemon + client into a usable tool for the 90% workflow: connect, read/write secrets, inject secrets into a process (`run`), and dump them (`export`). Local-first (zero config over UDS with daemon auto-spawn), with an explicit `login` for remote TCP targets.

## Architecture

New workspace crate **`cryptal-cli`** producing the `cryptal` binary. clap (derive) for parsing — consistent with `cryptal-daemon`. Async over tokio; wraps the already-tested `cryptal-client` (`Client::unix`, `Client::tcp(url).trust_*().build()`) and `cryptal-proto` DTOs. The CLI holds **no business logic** beyond config/context resolution, output formatting, and process exec — everything else is a client call.

Module layout (`crates/cryptal-cli/src/`):
- `main.rs` — clap command tree, dispatch, global flags, exit-code mapping.
- `config.rs` — `cli.toml` load/save (remote target), 0600 perms.
- `context.rs` — project/env/path resolution (flags > env > `.cryptal` file).
- `connect.rs` — build a `Client` from the resolved connection (local UDS auto-spawn vs remote TCP).
- `output.rs` — human tables + `--json`; error rendering.
- `commands/` — one module per command group (`status`, `auth` (login/logout), `init`, `secrets`, `run`, `export`).

Each module has one clear responsibility and is testable in isolation; `commands/*` take a built `Client` + resolved context + an output sink.

## Connection & auth model

Local-first. Connection resolved with precedence **flags > env > `cli.toml` > local-UDS-default**:
1. `--socket <path>` / `--url <url>` (+ `--token`, `--trust-cert|--trust-fingerprint|--trust-system`) flags.
2. Env: `CRYPTAL_SOCKET`, `CRYPTAL_URL`, `CRYPTAL_TOKEN`, `CRYPTAL_TRUST_CERT`, `CRYPTAL_TRUST_FINGERPRINT`, `CRYPTAL_TRUST_SYSTEM` (the client already reads these names).
3. `cli.toml` `[remote]` section.
4. Default: local UDS at the daemon's default socket path; **auto-spawn the bundled daemon if absent** (reuse the daemon-spawn approach used by the Python SDK — find the daemon binary next to the CLI or via `CRYPTAL_DAEMON`/PATH; spawn detached; wait for the socket).

`cli.toml` location: `dirs::config_dir()/cryptal/cli.toml`, written **mode 0600** (same posture as `root.key`). Shape:
```toml
[remote]
url = "https://host:8443"
token = "cryptal_…"
# exactly one trust option:
trust_cert = "/path/ca.pem"   # or
trust_fingerprint = "ab12…"   # or
trust_system = true
```

Commands:
- `cryptal login --url <u> --token <t> [--trust-cert <p> | --trust-fingerprint <hex> | --trust-system]` — validates by calling `GET /v1/health` (or a cheap authed call) then writes `cli.toml` 0600. Refuses to write a world-readable file.
- `cryptal logout` — removes the `[remote]` section (and the file if empty).
- `cryptal status` — prints active target (local UDS path or remote URL), whether a token is present, and the resolved project/env/path **with the source of each** (flag/env/.cryptal/default). Pure diagnostics; never prints the token.

## Project/env context

A `.cryptal` TOML file pins context per directory, discovered by walking up from cwd (like `.git`):
```toml
project = "myapp"
env = "dev"
path = "/"        # optional, default "/"
```
Resolution precedence per field: `--project/--env/--path` flag > `CRYPTAL_PROJECT/CRYPTAL_ENV/CRYPTAL_PATH` env > `.cryptal` value > (for path) default `/`; project/env with no source → a clear "no project/env context — pass --project/--env or run `cryptal init`" error.

`cryptal init --project <p> --env <e> [--path </>]` writes `.cryptal` in cwd (overwrites with confirmation unless `--force`). Non-interactive: requires the flags.

## Commands (MVP)

All accept global `--project/-p`, `--env/-e`, `--path`, connection flags, `--json`, `--quiet/-q`. Secret subcommands operate within the resolved project/env/path.

- `cryptal secrets list [--recursive] [--reveal] [--tags <t,…>] [--imports] [--json]`
  Lists secret names + metadata (version, updated_at, `imported_from` if any). Values hidden unless `--reveal`. `--imports` uses the import-resolved view (`include_imports=true`). Human: a table; `--json`: array of objects.
- `cryptal secrets get <NAME> [--imports] [--json]`
  Prints the value to **stdout with no trailing decoration** (scripting: `X=$(cryptal secrets get X)`). `--json` prints the full object. Not-found → exit 4 + stderr message.
- `cryptal secrets set <NAME> [<VALUE> | --stdin] [--comment <c>]`
  Create/update. Value from arg or `--stdin` (read all of stdin; preferred for secrets so they don't hit shell history). Prints nothing on success unless `-v`.
- `cryptal secrets delete <NAME> [--yes]`
  Deletes; prompts unless `--yes` (or non-tty + `--yes`).
- `cryptal run [--recursive] [--imports] -- <cmd> [args…]`
  Fetches secrets at the resolved path (import-resolved when `--imports`), injects them as **environment variables on top of the current env**, and execs `<cmd>`. The child inherits stdio; the CLI propagates the child's exit code. Secret name → env var name **verbatim**; a name containing `=` or NUL is a hard error (illegal env var). On `--recursive`, names from multiple folders are flattened; **a duplicate name is an error** listing the conflicts (override later with an explicit policy flag — out of MVP scope, error is the safe default).
- `cryptal export [--recursive] [--imports] [--format dotenv|json|shell]`
  Same value set as `run`, written to stdout. `dotenv` (`NAME=value`, values quoted/escaped), `json` (`{NAME: value}`), `shell` (`export NAME='value'`). Default `dotenv`. Same collision/illegal-name rules as `run`.

**Value semantics (MVP):** `run`/`export`/`list --imports`/`get --imports` use the **shared import-resolved** view (`include_imports=true`). Combining per-identity **personal** overrides through imports is issue #39 (not yet built); until then `run`/`export` do not apply personal overrides. Documented as a known limitation.

## Output, errors, exit codes

- Human-readable by default; `--json` for `status`/`list`/`export`(json)/`get --json`. `--quiet` suppresses non-essential output.
- Errors go to **stderr**; never leak the token; secret values only appear where explicitly requested (`get`, `--reveal`, `run` child env, `export`).
- Exit codes: `0` success; `2` usage error (clap); `3` connection/auth error; `4` not found; `5` conflict (e.g. duplicate env name on `--recursive`); `1` other. `run` returns the child's exit code (or `127` if the command can't be executed).

## Testing

- **Integration** (`crates/cryptal-cli/tests/`, `assert_cmd` + a daemon booted over UDS in a tempdir, mirroring existing e2e scaffolding): per-command coverage — `status`; `login`/`logout` (asserts `cli.toml` written **0600**, token never printed); `init` (`.cryptal` written, walked-up discovery); `secrets set/get/list/delete` roundtrip; `--stdin` set; `run` (env injection visible to the child via a `printenv`-style probe, child exit-code propagation); `export` (dotenv/json/shell); `--recursive` flatten + **collision error**; illegal env name error; `--json` shapes.
- **Unit**: config load/save + 0600; context precedence (flag > env > `.cryptal` > default) including the upward `.cryptal` walk; dotenv/shell escaping.
- All gates the repo enforces locally: `cargo fmt --check`, `clippy -D warnings`, `cargo test`, `cargo deny`/`audit` (new deps: clap already in tree, `toml` for config — MIT/Apache).

## Distribution (noted; minimal in MVP)

MVP delivers the `cryptal` crate + binary, installable via `cargo build -p cryptal-cli` / `cargo install`. Bundling the `cryptal` binary into the Python wheel (mirroring `scripts/bundle-daemon.sh`) and a pip console-entry is a **fast follow**, not in this cut.

## Deferred (explicitly out of MVP)

- Full management surface (project/env/folder/tag/identity/token CRUD) — CLI cut 2.
- Personal overrides in `run`/`export` (blocked on #39).
- OS-keychain token storage; `run` conflict-resolution policies beyond error; shell completions; wheel bundling.

## Module/responsibility summary

| Unit | Responsibility | Depends on |
|---|---|---|
| `config.rs` | read/write `cli.toml` (0600), remote target | `toml`, `dirs` |
| `context.rs` | resolve project/env/path + `.cryptal` walk | `toml` |
| `connect.rs` | build `Client` (UDS auto-spawn vs TCP) | `cryptal-client` |
| `output.rs` | human/json rendering, error → exit code | `serde_json` |
| `commands/*` | one command group each, pure orchestration | the above + client |
