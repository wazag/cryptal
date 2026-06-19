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
token = "cryptal_…"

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
  --token cryptal_abc123 \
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
cryptal secrets get <NAME> [--imports] [--json]
```

The value is printed with a single trailing newline and no other decoration,
making it suitable for shell capture:

```bash
DB_URL=$(cryptal secrets get DATABASE_URL)
```

With `--json`, the full object is printed (includes `name`, `path`,
`current_version`, `updated_at`, `value`, `imported_from`, `is_personal`).

If the secret is not found, the CLI exits with code 4 and prints a diagnostic
to stderr.

**Example:**

```bash
# Capture value into a variable
DB_URL=$(cryptal secrets get DATABASE_URL)

# Include import-resolved view
cryptal secrets get MY_SECRET --imports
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
cryptal run [--recursive] [--imports] -- <CMD> [ARGS…]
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

**Example:**

```bash
cryptal run -- node app.js
cryptal run --recursive --imports -- python manage.py runserver
```

**Known limitation:** `run` uses the shared import-resolved view. Per-identity
personal secret overrides are not applied through imports (issue #39).

---

### `cryptal export`

Print secrets in a scriptable format.

```
cryptal export [--recursive] [--imports] [--format dotenv|shell|json]
```

| Flag | Default | Description |
|---|---|---|
| `--recursive` | off | Include secrets from sub-folders |
| `--imports` | off | Use the import-resolved view |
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

**Known limitation:** `export` uses the shared import-resolved view.
Per-identity personal secret overrides are not applied through imports
(issue #39).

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
