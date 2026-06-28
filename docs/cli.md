# CLI Reference

The `cryptal` binary is the daily-driver interface to the daemon. It provides
zero-config local access over a Unix-domain socket, plus an explicit `login`
command for remote TCP targets.

## Install

**From source (development):**

```bash
cargo build -p cryptal-cli
# binary at target/debug/cryptal
```

**Install to Cargo bin dir:**

```bash
cargo install --path crates/cryptal-cli
```

Bundling the `cryptal` binary into the Python wheel (mirroring
`scripts/bundle-daemon.sh`) is a planned fast-follow and is not yet available.

---

## Local-first model

No configuration is required to use cryptal locally. When you run any command
that needs the daemon, the CLI:

1. Checks whether the daemon socket is alive.
2. If not, finds the `cryptal-daemon` binary (via `CRYPTAL_DAEMON` env var,
   sibling of the `cryptal` executable, or PATH) and spawns it as a detached
   background process.
3. Waits up to 3 seconds for the socket to become ready.

Use `cryptal login` only when you want to connect to a remote daemon over TCP.

---

## Connection precedence

The CLI resolves the connection target in this order:

1. **Flags** — `--socket` (UDS) or `--url` + `--token` + one trust flag.
2. **Environment variables** — `CRYPTAL_SOCKET` (UDS) or `CRYPTAL_URL` +
   `CRYPTAL_TOKEN` + one of `CRYPTAL_TRUST_CERT` / `CRYPTAL_TRUST_FINGERPRINT`
   / `CRYPTAL_TRUST_SYSTEM`.
3. **`cli.toml`** — the `[remote]` section written by `cryptal login`.
4. **Default** — local UDS at the platform default socket path (same path used
   by the daemon and the Python SDK).

### Environment variables

| Variable | Purpose |
|---|---|
| `CRYPTAL_SOCKET` | Override UDS socket path |
| `CRYPTAL_URL` | Remote daemon base URL, e.g. `https://host:8443` |
| `CRYPTAL_TOKEN` | Bearer token for TCP connections |
| `CRYPTAL_TRUST_CERT` | Path to a CA/server certificate file (PEM) |
| `CRYPTAL_TRUST_FINGERPRINT` | SHA-256 fingerprint of the server certificate (64 hex chars; colons accepted) |
| `CRYPTAL_TRUST_SYSTEM` | Set to `1` or `true` to use the OS certificate store |
| `CRYPTAL_PROJECT` | Project slug (context, see below) |
| `CRYPTAL_ENV` | Environment slug (context) |
| `CRYPTAL_PATH` | Secret path prefix (context) |
| `CRYPTAL_DAEMON` | Path to the `cryptal-daemon` binary for auto-spawn |
| `CRYPTAL_CONFIG` | Override `cli.toml` path (tests / CI) |

### `cli.toml`

Written by `cryptal login`; read automatically when no connection flags or env
vars are present. Location:

| Platform | Path |
|---|---|
| macOS | `~/Library/Application Support/cryptal/cli.toml` |
| Linux | `$XDG_CONFIG_HOME/cryptal/cli.toml` (default `~/.config/cryptal/cli.toml`) |
| Windows | `%APPDATA%\cryptal\cli.toml` |

The file is always written **mode 0600** — the token must not be world-readable.
Shape:

```toml
[remote]
url = "https://host:8443"
token = "cryp_…"

# Exactly one trust option must be present:
trust_cert = "/path/to/ca.pem"          # pin by CA / server certificate file
# trust_fingerprint = "ab12cd34…"       # pin by SHA-256 hex fingerprint (64 chars)
# trust_system = true                   # use the OS certificate store
```

---

## Project / environment context

Most commands require a **project slug**, **environment slug**, and an optional
**path prefix** (the secret folder path within the environment; default `/`).

Resolution precedence for each field:

1. `--project`/`--env`/`--path` flags (short: `-p`/`-e`).
2. `CRYPTAL_PROJECT`/`CRYPTAL_ENV`/`CRYPTAL_PATH` environment variables.
3. `.cryptal` file — a TOML file in the current directory or any ancestor,
   discovered by walking upward (like `.git`).
4. Default — `/` for path; no default for project or env (an error is printed
   with instructions to pass the flags or run `cryptal init`).

`cryptal status` reports the resolved value and its source for every field.

### `.cryptal` file format

```toml
project = "myapp"
env = "dev"
path = "/"        # optional — defaults to /
```

Write this file automatically with `cryptal init`.

---

## Global flags

All subcommands accept these flags in addition to their own options:

| Flag | Short | Env | Description |
|---|---|---|---|
| `--project` | `-p` | `CRYPTAL_PROJECT` | Project slug |
| `--env` | `-e` | `CRYPTAL_ENV` | Environment slug |
| `--path` | | `CRYPTAL_PATH` | Secret path prefix (default `/`) |
| `--socket` | | `CRYPTAL_SOCKET` | UDS socket path |
| `--url` | | `CRYPTAL_URL` | Remote daemon URL |
| `--token` | | `CRYPTAL_TOKEN` | Bearer token |
| `--trust-cert PATH` | | `CRYPTAL_TRUST_CERT` | Trust a CA/server certificate file (PEM) |
| `--trust-fingerprint HEX` | | `CRYPTAL_TRUST_FINGERPRINT` | Trust by SHA-256 fingerprint |
| `--trust-system` | | `CRYPTAL_TRUST_SYSTEM` | Trust the OS certificate store |
| `--json` | | | Output as JSON |
| `--quiet` / `-q` | | | Suppress non-essential output |

---

## Commands

### `cryptal status`

Show the active connection target, token presence, and resolved context.

```
cryptal status [--json]
```

Human-readable output prints the connection target (local UDS path or remote
URL), whether a token is present, and a table of project / env / path with the
source of each value (flag / env / .cryptal / default). The token value is
never printed.

**Example:**

```
$ cryptal status
target:        local UDS /tmp/cryptal-501.sock
token_present: false

field    value    source
-------  -------  --------
project  myapp    .cryptal
env      dev      .cryptal
path     /        default
```

**JSON schema** (`--json`):

```json
{
  "target": "local UDS /tmp/cryptal-501.sock",
  "token_present": false,
  "project": { "value": "myapp", "source": ".cryptal" },
  "env":     { "value": "dev",   "source": ".cryptal" },
  "path":    { "value": "/",     "source": "default"  }
}
```

---

### `cryptal login`

Authenticate to a remote daemon and save credentials to `cli.toml`.

```
cryptal login --url <URL> --token <TOKEN>
              ( --trust-cert <PATH> | --trust-fingerprint <HEX> | --trust-system )
```

The CLI validates the credentials by calling a lightweight authenticated API
method before writing `cli.toml`. If validation fails the file is not written.
Exactly one trust option must be supplied.

**Example:**

```bash
cryptal login \
  --url https://remote-host:8443 \
  --token cryp_abc123 \
  --trust-fingerprint aabb1122…  # 64 hex chars; colons accepted
```

---

### `cryptal logout`

Remove saved remote credentials from `cli.toml`. Idempotent — no error if
already logged out.

```
cryptal logout
```

---

### `cryptal init`

Write a `.cryptal` context file in the current directory.

```
cryptal init --project <SLUG> --env <SLUG> [--path <PATH>] [--force]
```

| Flag | Default | Description |
|---|---|---|
| `--project`/`-p` | required | Project slug |
| `--env`/`-e` | required | Environment slug |
| `--path` | `/` | Secret path prefix |
| `--force` | off | Overwrite an existing `.cryptal` without prompting |

If `.cryptal` already exists and `--force` is not given, the command exits with
an error (no interactive prompt).

**Example:**

```bash
cd ~/my-project
cryptal init --project myapp --env dev
# writes .cryptal in the current directory
```

---

### `cryptal secrets list`

List secrets at the resolved path.

```
cryptal secrets list [--recursive] [--reveal] [--tags <SLUG,…>] [--imports] [--json]
```

| Flag | Description |
|---|---|
| `--recursive` | Include secrets in sub-folders |
| `--reveal` | Print secret values (hidden by default) |
| `--tags SLUG,…` | Filter by tag slugs (comma-separated) |
| `--imports` | Use the import-resolved view (`include_imports=true`) |
| `--json` | Output as a JSON array of objects |

Human output is a table with columns `NAME`, `VERSION`, `UPDATED`, `FROM` (the
source environment:path for imported secrets, `-` otherwise), and optionally
`VALUE` when `--reveal` is used.

**Example:**

```bash
cryptal secrets list --recursive --imports
```

---

### `cryptal secrets get`

Print a secret's value to stdout.

```
cryptal secrets get <NAME> [--expand] [--imports] [--json]
```

The value is printed with a single trailing newline and no other decoration,
making it suitable for shell capture:

```bash
DB_URL=$(cryptal secrets get DATABASE_URL)
```

| Flag | Description |
|---|---|
| `--expand` | Expand `${...}` secret references in the returned value. See [References](references.md) |
| `--imports` | Use the import-resolved view (`include_imports=true`) |
| `--resolve` | Apply personal-shadow resolution. Combined with `--imports`, returns the personal override of an imported secret (#39) |
| `--json` | Output the full object as JSON |

With `--json`, the full object is printed (includes `name`, `path`,
`current_version`, `updated_at`, `value`, `imported_from`, `is_personal`).

If the secret is not found, the CLI exits with code 4 and prints a diagnostic
to stderr.

**Example:**

```bash
# Capture value into a variable
DB_URL=$(cryptal secrets get DATABASE_URL)

# Expand ${...} references in the returned value
cryptal secrets get DB_URL --expand

# Include import-resolved view
cryptal secrets get MY_SECRET --imports

# Resolve personal override through imports (compose personal + imports)
cryptal secrets get MY_SECRET --resolve --imports
```

---

### `cryptal secrets set`

Create or update a secret.

```
cryptal secrets set <NAME> [<VALUE>] [--stdin] [--comment <TEXT>]
```

Exactly one of the positional `VALUE` argument or `--stdin` must be provided.
Prefer `--stdin` for sensitive values to avoid the value appearing in shell
history:

```bash
# From a positional argument
cryptal secrets set API_KEY sk-abc123

# From stdin (recommended for secrets)
echo "sk-abc123" | cryptal secrets set API_KEY --stdin

# With a comment
cryptal secrets set DATABASE_URL "postgres://…" --comment "production DB"
```

On success, `set <NAME> (v<VERSION>)` is printed to stderr. No stdout output.

---

### `cryptal secrets delete`

Delete a secret.

```
cryptal secrets delete <NAME> [--yes / -y]
```

Without `--yes`, an interactive `delete <NAME>? [y/N]` prompt is shown. On a
non-interactive terminal (no TTY), `--yes` is required; without it the command
exits with an error.

**Example:**

```bash
cryptal secrets delete OLD_SECRET --yes
```

---

### `cryptal run`

Fetch secrets and exec a command with them injected as environment variables.

```
cryptal run [--recursive] [--imports] [--expand] -- <CMD> [ARGS…]
```

Secrets are fetched at the resolved path and merged on top of the current
environment (`PATH`, `HOME`, etc. are preserved). The child process inherits
stdin/stdout/stderr. The CLI exits with the child's exit code; if the command
cannot be executed, exit code 127 is used.

Secret name → env-var name mapping is **verbatim** (no prefix, no
transformation). Two validation rules apply before execution:

- A name containing `=` or a NUL byte is rejected with exit 2 (usage error).
- With `--recursive`, duplicate names from multiple sub-folders produce a
  conflict error (exit 5) listing every conflicting name. A future release
  will add conflict-resolution policies.

With `--expand`, each secret's value is expanded (resolving `${...}` references)
before being injected into the child process environment.
See [References](references.md).

**Example:**

```bash
cryptal run -- node app.js
cryptal run --recursive --imports -- python manage.py runserver
cryptal run --expand -- node app.js
```

**Note:** `run` uses the shared import-resolved view. For per-identity personal
overrides through imports, use `cryptal secrets get --resolve --imports` or
`client.secrets.get(resolve=True, include_imports=True)` from the Python SDK.

---

### `cryptal export`

Print secrets in a scriptable format.

```
cryptal export [--recursive] [--imports] [--expand] [--format dotenv|shell|json]
```

| Flag | Default | Description |
|---|---|---|
| `--recursive` | off | Include secrets from sub-folders |
| `--imports` | off | Use the import-resolved view |
| `--expand` | off | Expand `${...}` references in exported values. See [References](references.md) |
| `--format` | `dotenv` | Output format: `dotenv`, `shell`, or `json` |

**Formats:**

- `dotenv` — `NAME="value"` per line; backslashes, double-quotes, and newlines
  are escaped.
- `shell` — `export NAME='value'` per line; single-quotes are escaped with
  `'\''`.
- `json` — compact JSON object `{"NAME":"value",…}` on a single line.

The same illegal-name and duplicate-name rules as `run` apply.

**Examples:**

```bash
# Source secrets into the current shell
eval "$(cryptal export --format shell)"

# Write a .env file
cryptal export --format dotenv > .env

# JSON for programmatic use
cryptal export --format json | jq '.DATABASE_URL'
```

**Note:** `export` uses the shared import-resolved view. For per-identity personal
overrides through imports, use `cryptal secrets get --resolve --imports` or
`client.secrets.get(resolve=True, include_imports=True)` from the Python SDK.

---

## Resource management

The commands in this section manage the structural resources that secrets live
inside: projects, environments, folders, tags, folder imports, identities,
identity kinds, and access tokens. An audit-log reader is also included.

**Scope summary:**

| Group | Context required |
|---|---|
| `projects` | Global (no `--project`/`--env` needed) |
| `identities` | Global |
| `identity-kinds` | Global |
| `tokens` | Global |
| `audit` | Global; optional `--project` to filter |
| `environments` | Requires `--project` (or env/`.cryptal`) |
| `tags` | Requires `--project` (or env/`.cryptal`) |
| `folders` | Requires `--project` + `--env` (or env/`.cryptal`) |
| `imports` | Requires `--project` + `--env` + `--path` (or env/`.cryptal`) |

Destructive subcommands (`delete`, `revoke`) prompt interactively unless
`--yes` / `-y` is supplied. On a non-interactive terminal (no TTY) `--yes` is
required; without it the command exits with a usage error.

All subcommands accept `--json` to emit machine-readable output.

---

### `cryptal projects`

Manage projects. Projects are the top-level namespace for environments and
secrets.

```
cryptal projects <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list` | List all projects |
| `create <SLUG> --name <NAME>` | Create a project |
| `get <SLUG>` | Show a project |
| `update <SLUG> --name <NAME>` | Rename a project |
| `delete <SLUG> [--yes]` | Delete a project (destructive, prompts) |

**Example:**

```bash
# Create a project then inspect it
cryptal projects create acme --name "Acme Corp"
cryptal projects get acme

# List all projects as JSON
cryptal projects list --json

# Delete (non-interactive)
cryptal projects delete acme --yes
```

---

### `cryptal environments` (alias: `env`)

Manage environments within a project. The `--project`/`-p` flag (or
`CRYPTAL_PROJECT` / `.cryptal`) selects which project to act on.

```
cryptal environments <SUBCOMMAND>
cryptal env <SUBCOMMAND>   # alias
```

| Subcommand | Synopsis |
|---|---|
| `list` | List environments in the project |
| `create <SLUG> --name <NAME> [--position <INT>]` | Create an environment |
| `get <SLUG>` | Show an environment |
| `update <SLUG> [--name <NAME>] [--position <INT>]` | Update name and/or position |
| `delete <SLUG> [--yes]` | Delete an environment (prompts) |

`--position` controls display order (lower = earlier).

**Example:**

```bash
# Create dev and staging environments for project "acme"
cryptal -p acme environments create dev --name "Development" --position 1
cryptal -p acme environments create staging --name "Staging" --position 2

# Update display order
cryptal -p acme environments update staging --position 10

# Delete using alias
cryptal -p acme env delete dev --yes
```

---

### `cryptal folders`

Manage secret folders within a project + environment. Requires `--project`
(`-p`) and `--env` (`-e`) to be set (or resolved from the environment /
`.cryptal` file).

```
cryptal folders <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list [--path <PATH>]` | List direct child folders; `--path` overrides context path |
| `create --parent <PATH> --name <NAME>` | Create a folder |
| `update <PATH> [--name <NAME>] [--parent <PATH>]` | Rename and/or reparent a folder |
| `delete <PATH> [--yes]` | Delete a folder (prompts) |

`folders update` requires at least one of `--name` or `--parent`.

**Example:**

```bash
# List folders at root in acme/dev
cryptal -p acme -e dev folders list

# Create a sub-folder
cryptal -p acme -e dev folders create --parent /backend --name config

# Rename it
cryptal -p acme -e dev folders update /backend/config --name settings

# Delete
cryptal -p acme -e dev folders delete /backend/settings --yes
```

---

### `cryptal tags`

Manage tags in a project, and attach/detach them to individual secrets.

`list`, `create`, `get`, `update`, `delete` require only `--project` (`-p`).
`attach` and `detach` additionally require `--env` (`-e`) and `--path` to
identify the secret.

```
cryptal tags <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list` | List tags in the project |
| `create <SLUG> [--color <HEX>]` | Create a tag; `--color` e.g. `#ff0000` |
| `get <SLUG>` | Show a tag |
| `update <SLUG> [--slug <NEW_SLUG>] [--color <HEX>]` | Rename and/or recolor a tag |
| `delete <SLUG> [--yes]` | Delete a tag (prompts) |
| `attach <NAME> --tag <SLUG> [--path <PATH>]` | Attach a tag to a secret |
| `detach <NAME> --tag <SLUG> [--path <PATH>]` | Detach a tag from a secret |

`tags update` requires at least one of `--slug` or `--color`.
`attach`/`detach` resolve the path from context but `--path` overrides it.

**Example:**

```bash
# Create a tag
cryptal -p acme tags create infra --color "#3b82f6"

# Attach it to a secret in acme/dev at path /
cryptal -p acme -e dev tags attach DATABASE_URL --tag infra

# Detach
cryptal -p acme -e dev tags detach DATABASE_URL --tag infra

# Rename the tag slug
cryptal -p acme tags update infra --slug infrastructure
```

---

### `cryptal imports`

Manage folder imports at the context path (project + env + path). A folder
import pulls secrets from a source environment + folder into the destination
path, optionally recursively.

```
cryptal imports <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list` | List imports at the context path |
| `create --source-env <SLUG> --source-path <PATH> [--recursive] [--position <INT>]` | Create an import |
| `update <ID> [--source-env <SLUG>] [--source-path <PATH>] [--recursive <BOOL>] [--position <INT>]` | Update an import |
| `delete <ID> [--yes]` | Delete an import (prompts) |

`imports update` requires at least one of `--source-env`, `--source-path`,
`--recursive`, or `--position`.

**Example:**

```bash
# Pull /shared/ from staging into the root of acme/dev
cryptal -p acme -e dev imports create \
  --source-env staging \
  --source-path /shared \
  --recursive

# List the imports just created (ID shown in output)
cryptal -p acme -e dev imports list

# Update position of import abc123
cryptal -p acme -e dev imports update abc123 --position 5

# Remove
cryptal -p acme -e dev imports delete abc123 --yes
```

---

### `cryptal identities`

Manage identities. Identities are named principals that can hold access tokens
for TCP authentication. They are global (no project context needed).

```
cryptal identities <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list` | List all identities |
| `create --name <NAME> --kind <KIND_SLUG>` | Create an identity |
| `get <ID>` | Show an identity |
| `update <ID> [--name <NAME>] [--kind <KIND_SLUG>]` | Update name and/or kind |
| `delete <ID> [--yes]` | Delete an identity (prompts) |

**Example:**

```bash
# Create a CI identity of kind "ci"
cryptal identities create --name "GitHub Actions" --kind ci

# List all identities
cryptal identities list --json

# Delete (the ID is the UUID printed on create)
cryptal identities delete a1b2c3d4 --yes
```

---

### `cryptal identity-kinds`

Manage identity kinds — named categories for grouping identities (e.g. `ci`,
`human`, `service`). Global, no project context needed.

```
cryptal identity-kinds <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list` | List all identity kinds |
| `create <SLUG> [--description <TEXT>]` | Create an identity kind |
| `delete <SLUG> [--yes]` | Delete an identity kind (prompts) |

**Example:**

```bash
cryptal identity-kinds create ci --description "Continuous-integration runners"
cryptal identity-kinds list
cryptal identity-kinds delete ci --yes
```

---

### `cryptal tokens`

Manage access tokens for an identity. Tokens carry scoped capabilities for
authenticating TCP requests.

```
cryptal tokens <SUBCOMMAND>
```

| Subcommand | Synopsis |
|---|---|
| `list --identity <ID>` | List tokens for an identity |
| `mint --identity <ID> --scope <CAP,…> [--expires-in <DURATION>]` | Mint a new token |
| `revoke <TOKEN_ID> [--yes]` | Revoke a token (prompts) |

**`tokens mint` output:**

The plaintext token is printed to **stdout once** and never again — capture it
immediately. Token metadata (ID, scope, expiry) is printed to **stderr** and
suppressed by `--quiet`.

```bash
TOK=$(cryptal tokens mint --identity a1b2c3d4 --scope 'secrets:*:read')
```

**`--scope`:** Comma-separated capability strings, e.g.
`secrets:*:read,projects:*:read`. Wildcards are supported (`*:*:*` for full
access).

**`--expires-in`:** Optional token lifetime in `<int><unit>` format where unit
is `s` (seconds), `m` (minutes), `h` (hours), or `d` (days). Omit for a
non-expiring token.

```bash
# Mint a 30-day read-only token
TOK=$(cryptal tokens mint \
        --identity a1b2c3d4 \
        --scope 'secrets:*:read,projects:*:read' \
        --expires-in 30d)

# Mint a short-lived admin token for a one-off task
TOK=$(cryptal tokens mint \
        --identity a1b2c3d4 \
        --scope '*:*:*' \
        --expires-in 1h)

# List tokens and revoke one
cryptal tokens list --identity a1b2c3d4
cryptal tokens revoke tok_xyz --yes
```

---

### `cryptal audit`

Query the server-side audit log. The audit command is global; the optional
`--project` filter narrows results to events for a specific project.

```
cryptal audit list [OPTIONS]
```

| Flag | Description |
|---|---|
| `--actor <ID>` | Filter by actor identity ID |
| `--action <STRING>` | Filter by action (e.g. `secret:put`) |
| `--since <UNIX_TS>` | Events after this Unix timestamp (epoch **milliseconds**) |
| `--until <UNIX_TS>` | Events before this Unix timestamp (epoch **milliseconds**) |
| `--limit <INT>` | Maximum number of events to return |
| `--offset <INT>` | Pagination offset |
| `--json` | Output as a JSON array |

Human output columns: `TS`, `ACTOR`, `ACTION`, `RESOURCE`.

**Example:**

```bash
# Recent events
cryptal audit list

# Filtered to a project, last 50, as JSON
cryptal -p acme audit list --limit 50 --json

# Events by a specific identity since a point in time (epoch ms)
cryptal audit list --actor a1b2c3d4 --since 1750000000000
```

---

### members

Manage RBAC role assignments. `--project` is optional — omit for instance scope.

```bash
# Assign a viewer role on a project
cryptal members assign --identity <id> --role viewer --project myapp

# Assign an instance-scoped owner (no --project)
cryptal members assign --identity <id> --role owner

# List project members
cryptal members list --project myapp

# List instance-scope roles
cryptal members list

# Remove all roles for an identity in a project (prompts unless --yes)
cryptal members remove --identity <id> --project myapp --yes

# Remove a specific role
cryptal members remove --identity <id> --role viewer --project myapp --yes
```

Roles: `owner` | `admin` | `member` | `viewer`. See [RBAC](rbac.md) for the capability matrix.

---

### `cryptal admin`

Key-rotation commands. **Owner only.** Destructive commands prompt unless `--yes` (or non-tty).

```bash
# Rotate the KMS key (re-wraps all project DEKs; secrets untouched)
cryptal admin rotate-kms-key [--yes] [--json]

# Rotate the root key. If env-backed (CRYPTAL_ROOT_KEY), the new key is printed
# to stdout ONCE — save it and restart with it set. If file-backed, it is
# persisted to root.key.
cryptal admin rotate-root-key [--new-key <BASE64>] [--yes] [--json]

# Per-key rotation status (age, policy, due, count) for kms + root
cryptal admin rotation-status [--json] [--quiet]
```

---

### `cryptal dynamic-secrets`

Manage dynamic-secret providers and issue/revoke short-lived credentials. Project-scoped (`--project` or `CRYPTAL_PROJECT`/`.cryptal`). Provider management is Admin/Owner; listing is available to Member/Viewer.

```bash
# Register / update a Postgres provider (admin DSN is sealed at rest, never returned)
cryptal dynamic-secrets provider set <NAME> --project myapp --kind postgres \
  --ttl 3600 --dsn 'postgres://admin:pw@localhost:5432/db' \
  [--creation-sql <FILE>] [--revocation-sql <FILE>]

# List / delete providers
cryptal dynamic-secrets provider list --project myapp
cryptal dynamic-secrets provider delete <NAME> --project myapp [--yes]

# Issue credentials (prints username/password/expires_at ONCE to stdout)
cryptal dynamic-secrets creds <PROVIDER> --project myapp [--ttl <SECS>]

# List / revoke leases
cryptal dynamic-secrets leases list --project myapp [--all]
cryptal dynamic-secrets leases revoke <LEASE_ID> --project myapp [--yes]
```

The Postgres provider connects with `NoTls` — use trusted/loopback databases only. See [dynamic-secrets.md](dynamic-secrets.md).

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Unexpected / other error |
| `2` | Usage error (bad flags, missing arguments, invalid config) |
| `3` | Connection or authentication failure |
| `4` | Resource not found |
| `5` | Conflict (e.g. duplicate env-var name across sub-folders on `--recursive`) |

`cryptal run` exits with the child process's exit code (or `127` if the command
could not be executed).

---

## Scripting patterns

```bash
# Capture a secret into a variable
DB_URL=$(cryptal secrets get DATABASE_URL)

# Set a secret from a file without exposing it in shell history
cat secret.txt | cryptal secrets set MY_SECRET --stdin

# Run a process with secrets injected
cryptal run -- node server.js

# Recursively inject all secrets, including imports
cryptal run --recursive --imports -- ./start.sh

# Write a dotenv file for local development
cryptal export --format dotenv > .env

# Source shell exports directly
eval "$(cryptal export --format shell)"

# Pipe JSON secrets to another tool
cryptal export --format json | jq -r 'to_entries[] | "\(.key)=\(.value)"'
```
