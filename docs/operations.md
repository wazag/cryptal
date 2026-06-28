# Operations

## Data directory layout

cryptal uses two per-user directories resolved via the `dirs` crate. No system-wide files are written. No root privileges are required.

| File | macOS | Linux | Windows | Purpose |
|---|---|---|---|---|
| `cryptal.db` | `~/Library/Application Support/cryptal/` | `$XDG_DATA_HOME/cryptal/` (default `~/.local/share/cryptal/`) | `%LOCALAPPDATA%\cryptal\` | SQLite database: all projects, environments, folders, secrets, tokens, audit log |
| `cryptal.db-wal` / `cryptal.db-shm` | same as `cryptal.db` | same | same | SQLite WAL journal and shared-memory index. Auto-managed. Safe to delete when the daemon is stopped |
| `root.key` | `~/Library/Application Support/cryptal/` | `$XDG_CONFIG_HOME/cryptal/` (default `~/.config/cryptal/`) | `%APPDATA%\cryptal\` | Base64 32-byte Root Key, mode 0600. Wraps every other key. **Losing this file = permanent data loss** |
| `tls/server.cert.pem` | same config dir as root.key | same | same | Auto-generated TLS certificate (mode 0644). Created on first TCP start |
| `tls/server.key.pem` | same config dir as root.key | same | same | Auto-generated TLS private key (mode 0600) |
| `cryptal.sock` | `$TMPDIR/cryptal-<uid>.sock` | `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `/tmp/cryptal-<uid>.sock`) | `\\.\pipe\cryptal-<USERNAME>` (named pipe; no filesystem entry) | IPC socket / named pipe. Re-created on each daemon start |
| `cryptal.lock` | same dir as socket | same | `%LOCALAPPDATA%\cryptal\cryptal.lock` (opened on start; singleton enforced by named-pipe `first_pipe_instance`) | Advisory lock file (the socket path with its extension replaced by `.lock`, e.g. `cryptal.sock` → `cryptal.lock`). Prevents two daemon instances from racing the socket bind |

Override locations with CLI flags:
```bash
cryptal-daemon \
  --data-dir /path/to/data \
  --socket /path/to/cryptal.sock
```

Or with environment variables:
```bash
CRYPTAL_ROOT_KEY=<base64>  # load root key from env instead of file
CRYPTAL_LISTEN_TCP=127.0.0.1:8443
CRYPTAL_TLS_CERT=/path/to/cert.pem
CRYPTAL_TLS_KEY=/path/to/key.pem
CRYPTAL_NO_TLS=1  # loopback only
```

The daemon always serves two unauthenticated endpoints regardless of transport:
- `GET /v1/health` — liveness probe.
- `GET /v1/openapi.json` — auto-generated OpenAPI 3.x spec (utoipa).

The SSE event stream `GET /v1/events` is available on all transports and requires `secrets:*:read` scope on the TCP path.

---

## Daemon lifecycle

### Starting

```bash
# Build and run directly
cargo run --release -p cryptal-daemon

# Or after bundling the binary into the Python package
./scripts/bundle-daemon.sh
python -c "import cryptal; cryptal.Client()"  # auto-spawns
```

The Python SDK auto-spawns the daemon on first `Client()` construction if `auto_spawn=True` (the default). The daemon is launched as a detached background process (`start_new_session=True`) and the Python side waits up to 3 seconds for the socket to appear.

### Single-instance guarantee

The daemon acquires an advisory file lock at `<socket_path>.lock` on startup. A second attempt on the same socket will print:
```
cannot start cryptal-daemon: <lock error>. Another instance may be running.
```
and exit. The OS releases the lock automatically on clean or unclean exit.

### Stopping

The daemon listens for `SIGTERM` and `SIGINT` (Linux/macOS) or `Ctrl+C` (Windows) and shuts down gracefully:

```bash
# Linux / macOS
pkill -f cryptal-daemon
# or
kill $(lsof -t -U /tmp/cryptal-$(id -u).sock)
```

```powershell
# Windows (PowerShell)
Stop-Process -Name cryptal-daemon
```

### Checking if running

```bash
# The socket should be connectable
python -c "from cryptal.auto_daemon import socket_is_alive, default_socket_path; print(socket_is_alive(default_socket_path()))"
```

---

## Backup

**Critical:** the `root.key` file and the `cryptal.db` database must be backed up together. Backing up only the database is useless — without the root key, the data is permanently unrecoverable.

Recommended approach:
1. Back up `root.key` to a secure location (password manager, encrypted vault) separately from the database.
2. Back up `cryptal.db` as you would any other important file.

The WAL files (`cryptal.db-wal`, `cryptal.db-shm`) do not need to be backed up. If you back them up alongside the database, ensure the daemon is not running during the copy (or use SQLite's online backup API).

---

## Uninstall / cleanup

```bash
# 1. Stop any running daemon
pkill -f cryptal-daemon

# 2. Remove the socket
rm -f "${XDG_RUNTIME_DIR:-/tmp}/cryptal.sock" "/tmp/cryptal-$(id -u).sock"

# 3a. macOS: remove data + config
# Both cryptal.db (data_dir) and root.key (config_dir) resolve to Application Support on macOS.
rm -rf ~/Library/Application\ Support/cryptal

# 3b. Linux: remove data + config
rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/cryptal"
rm -rf "${XDG_CONFIG_HOME:-$HOME/.config}/cryptal"

# 4. Uninstall Python package
pip uninstall cryptal
```

Step 3 is destructive. After removing `root.key`, the database is permanently unrecoverable even if restored from backup.

---

## Troubleshooting

### Daemon does not start / socket not created

Check for a stale lock file:
```bash
ls -la /tmp/cryptal-$(id -u).lock   # Linux/macOS
```
If the daemon crashed and left a stale lock, you may need to remove it manually (the OS should release advisory locks on exit but file-based locks may persist if using a different locking scheme):
```bash
rm -f /tmp/cryptal-$(id -u).lock
```

Enable debug logging:
```bash
RUST_LOG=debug cryptal-daemon
```

### "AEAD open failed" on startup

The database was opened with a different root key than the one used to create it. Ensure `root.key` in your config directory matches the database. If you have multiple installs or moved files, restore the matching `root.key`.

### Python `FileNotFoundError: cryptal daemon binary not bundled`

The wheel was installed without the daemon binary (e.g. from a source checkout without running `./scripts/bundle-daemon.sh`). Run:
```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
maturin develop --release
```

### Daemon comes up but Python returns 404

Confirm the socket path matches. The Python SDK resolves the socket path from `CRYPTAL_SOCKET` or the platform default. If you started the daemon with a custom `--socket`, pass the same path to `Client(socket=...)`.

### TCP: TLS handshake failure

Verify the certificate fingerprint or path matches what the daemon printed at startup. Fingerprints are printed in `aa:bb:cc:...` colon-separated form; strip colons when passing to `trust_fingerprint`.

---

## Key Rotation

### Background

Cryptal uses a three-level key hierarchy:

1. **Root Key (RK)** — a 32-byte random key that protects everything else. Stored in `root.key` (file-backed) or `CRYPTAL_ROOT_KEY` (env-backed). Losing it means permanent data loss.
2. **KMS Key (KK)** — an intermediate key wrapped under the RK. Unwrapped in memory at startup. Wraps each project's DEK.
3. **Per-project Data Encryption Key (DEK)** — wraps secret values. Stored wrapped in the database.

Secret *values* are never re-encrypted during rotation — only the key-wrapping layers above them change.

### When to rotate

| Event | Rotation type |
|---|---|
| RK exposure (file or env leaked) | `rotate-root-key` |
| KK exposure (memory dump, internal breach) | `rotate-kms-key` |
| Scheduled key hygiene | Both |

### Rotate the KMS key (internal — no operator action needed)

Re-wraps all project DEKs under a fresh KMS key. Secrets stay online and readable throughout.

```bash
cryptal admin rotate-kms-key
```

Output: `re-wrapped N project DEKs`. The database is updated atomically.

### Rotate the root key

```bash
cryptal admin rotate-root-key [--new-key <base64>]
```

**File-backed daemon** (`root.key` on disk):

The daemon overwrites `root.key` with the new key at mode `0600`. No operator action required beyond the command.

```
root key rotated and persisted to root.key
```

**Env-backed daemon** (`CRYPTAL_ROOT_KEY` environment variable):

The daemon cannot mutate its process environment, so the new key is returned to stdout **once** and must be saved immediately:

```
<base64-key>

╔══════════════════════════════════════════════════════════════╗
║  SAVE THIS KEY — it will not be shown again.                ║
║  Set CRYPTAL_ROOT_KEY=<key> and restart the daemon.         ║
╚══════════════════════════════════════════════════════════════╝
  set CRYPTAL_ROOT_KEY=<base64-key>
```

Update your deployment configuration and restart the daemon before the old key is needed again.

### Authorization

Both rotation commands require the `owner` role (or a token with `*:*:*` scope). Over TCP, any identity without owner-level capabilities receives `403 Forbidden`. Over UDS the local trust model applies (always allowed).

### Scheduled rotation & reminders

The daemon supports proactive rotation via three environment variables (all optional; `0` or unset = disabled):

| Variable | Default | Meaning |
|---|---|---|
| `CRYPTAL_KMS_ROTATE_DAYS` | unset | Auto-rotate KMS key when it is ≥ N days old |
| `CRYPTAL_ROOT_REMIND_DAYS` | unset | Emit a `WARN` log when root key is ≥ N days old |
| `CRYPTAL_ROTATION_CHECK_INTERVAL_SECS` | 3600 | How often the scheduler wakes to check (minimum 1 s) |
| `CRYPTAL_LEASE_SWEEP_SECS` | unset | How often (in seconds) the dynamic-secret lease sweeper runs to revoke expired leases. 0 or unset = disabled. See [dynamic-secrets.md](dynamic-secrets.md) |

**KMS key** — the daemon automatically re-wraps all project DEKs when the key reaches the configured age. No operator action required.

**Root key** — the daemon cannot safely persist a new root key without operator involvement when the key is env-backed (loaded from `CRYPTAL_ROOT_KEY`). Instead, the scheduler emits a warning log entry with audit action `key:rotate-root-due` (metadata: `age_days`, `policy_days`, actor `scheduler`) so that operators can act on it via `cryptal admin rotate-root-key`.

### Querying rotation status

```bash
cryptal admin rotation-status
```

Output:

```
KIND  LAST ROTATED      AGE   POLICY  DUE  COUNT
----  ----------------  ----  ------  ---  -----
kms   2026-06-21 12:00  0d    90d     no   1
root  2026-03-01 09:00  112d  -       no   0
```

Use `--json` for machine-readable output. Use `--quiet` to suppress the table (exit-code only).
