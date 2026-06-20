# Cryptal Phase 2.D — CLI cut 2 (management surface) Design + Plan

> **Status:** Approved (autonomous). 2026-06-20. Extends the CLI MVP (`crates/cryptal-cli`) with resource-management subcommands so the CLI is self-sufficient (no dropping to the SDK to create a project/identity/token).

## Goal

Add management subcommands wrapping the existing, tested `cryptal-client` methods. Pure orchestration — clap subcommand → client call → `output` render. Reuse the MVP foundation (`config`/`context`/`connect`/`output`, `CliError`/exit codes, `--json`/`--quiet`, table helper).

## Command tree (new top-level groups)

Context: project-scoped commands use the resolved `--project` (flag > env > `.cryptal`); env-scoped also use `--env`; folder/path use `--path`. Reuse `context::resolve` where project/env are needed; where only a project is needed, resolve just that field.

- **projects**: `list` · `create <slug> --name <n>` · `get <slug>` · `update <slug> --name <n>` · `delete <slug> [--yes]`
- **environments** (alias `env`): `list` · `create <slug> --name <n> [--position <i>]` · `get <slug>` · `update <slug> [--name <n>] [--position <i>]` · `delete <slug> [--yes]` (project from context)
- **folders**: `list [--path <p>]` · `create --parent <path> --name <n>` · `update <path> [--name <n>] [--parent <new>]` · `delete <path> [--yes]` (project+env from context)
- **tags**: `list` · `create <slug> [--color <c>]` · `get <slug>` · `update <slug> [--slug <new>] [--color <c>]` · `delete <slug> [--yes]` · `attach <secret-name> --tag <slug> [--path <p>]` · `detach <secret-name> --tag <slug> [--path <p>]` (attach/detach need project+env+path)
- **imports**: `list` · `create --source-env <e> --source-path <p> [--recursive] [--position <i>]` · `update <id> [...]` · `delete <id> [--yes]` (project+env+path = target folder)
- **identities**: `list` · `create --name <n> --kind <k>` · `get <id>` · `update <id> [--name <n>] [--kind <k>]` · `delete <id> [--yes]`
- **identity-kinds**: `list` · `create <slug> [--description <d>]` · `delete <slug> [--yes]`
- **tokens**: `list --identity <id>` · `mint --identity <id> --scope <s,...> [--expires-in <duration>]` · `revoke <token-id> [--yes]`
- **audit**: `list [--actor <id>] [--action <a>] [--since <ts>] [--until <ts>] [--limit <n>] [--offset <n>]` (uses `client.list_audit_events`)

## Conventions (match the MVP)

- Output: human table by default (resource-appropriate columns), `--json` emits the DTO(s). `get`/`list` print to stdout; mutation confirmations (`created`/`updated`/`deleted`) to **stderr**, gated on `--quiet`.
- `tokens mint`: print the **plaintext token to stdout** (the only time it's available — scripting: `TOK=$(cryptal tokens mint --identity X --scope '*:*:*')`); print the metadata (id, scope, expiry) to stderr unless `--quiet`. Never store it.
- Destructive (`delete`/`revoke`): prompt on a tty unless `--yes`; non-tty without `--yes` → `CliError::Usage`. Honor `--quiet`.
- Exit codes reuse `CliError` (Usage=2, Connection=3, NotFound=4, Conflict=5, Other=1). 404 → NotFound (exit 4).
- `--expires-in`: parse a simple duration (`30d`,`12h`,`90m`,`3600s`) → the client's expiry param (confirm whether it takes seconds/epoch — match `mint_token`'s signature).

## Client method reference (confirm exact signatures in `crates/cryptal-client/src/lib.rs`)

`create_project(slug,name)`, `get_project(slug)`, `list_projects()`, `update_project(slug,name)`, `delete_project(slug)`; `create_environment(...)`, `get/list/update/delete_environment`; `create_folder(project,env,parent_path,name)`, `list_folders`, `update_folder`, `delete_folder`; `create_tag(project,slug,color)`, `get/list/update/delete_tag`, `attach_tag`/`detach_tag`; `create_folder_import(...)`, `list/update/delete_folder_import`; `create_identity(name,kind)`, `get/list/update/delete_identity`; `create_identity_kind(slug,description)`, `list/delete_identity_kind`; `mint_token(identity_id, scopes:&[String], expires_at: Option<...>)`, `list_tokens(identity_id)`, `revoke_token(token_id)`; `list_audit_events(...)`.

## Execution chunks (subagent-driven; each: clap subcommands + handlers + output + integration tests + clippy/fmt clean)

1. **projects + environments + folders** — the core hierarchy.
2. **tags + imports + audit**.
3. **identities + identity-kinds + tokens**.
4. **docs + verify + review + PR + merge** — update `docs/cli.md` (new command groups), CHANGELOG, roadmap; full local gate; commit-by-commit review.

## Testing

Per group, `assert_cmd` integration tests over a UDS daemon (mirror `crates/cryptal-cli/tests/secrets.rs`): create→get→list→update→delete roundtrips; `--json` shapes; `delete --yes`; not-found exit 4; `tokens mint` prints a usable token to stdout (then use it to auth a follow-up call); `audit list` returns events after a mutation.

## Out of scope

Interactive wizards; bulk ops; output paging. Personal-secret CLI management (personal secrets are a get/set concern already covered by the MVP `secrets` + a future flag, not this cut).
