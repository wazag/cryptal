# cryptal

Local, infrastructure-free secrets manager modelled on Infisical. Rust core + daemon, Python SDK, and a native `cryptal` CLI.

**Status:** Phase 1 complete (1.A through 1.E). Phase 2.D adds the `cryptal` CLI: an MVP (status/login/logout/init, secrets get/set/list/delete, run, export) plus a full management surface (projects, environments, folders, tags, imports, identities, identity-kinds, tokens, audit). There is no hosted CI; checks run locally (see `CONTRIBUTING.md`).

Full documentation in `docs/` — see [docs/index.md](docs/index.md).

## Quick start (dev)

```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin
maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

## Files & locations

cryptal stores everything under two per-user directories (resolved via the `dirs` crate) plus one runtime socket. No system-wide files, no root privileges, no network services.

| File | macOS | Linux | Windows | Purpose |
|---|---|---|---|---|
| `cryptal.db` | `~/Library/Application Support/cryptal/` | `$XDG_DATA_HOME/cryptal/` (default `~/.local/share/cryptal/`) | `%LOCALAPPDATA%\cryptal\` | SQLite database: all secrets, environments, tokens, audit log |
| `cryptal.db-wal`, `cryptal.db-shm` | same as `cryptal.db` | same | same | SQLite WAL journal + shared-memory index. Auto-managed; safe to leave in place. Deleting them while the daemon is stopped is harmless |
| `root.key` | `~/Library/Application Support/cryptal/` | `$XDG_CONFIG_HOME/cryptal/` (default `~/.config/cryptal/`) | `%APPDATA%\cryptal\` | Base64 32-byte Root Key, mode 0600. Wraps every other key in the hierarchy. **Losing this file = losing all encrypted data** |
| `cryptal.sock` | `$TMPDIR/cryptal-<uid>.sock` | `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `/tmp/cryptal-<uid>.sock`) | `\\.\pipe\cryptal-<USERNAME>` (named pipe) | Unix-domain socket / named pipe the daemon listens on. Auto-recreated on each daemon start |

Override locations with `cryptal-daemon --data-dir <path> --socket <path>` or the `CRYPTAL_SOCKET` / `CRYPTAL_ROOT_KEY` env vars.

## Uninstall / cleanup

To stop using cryptal completely:

```bash
# 1. Kill any running daemon
pkill -f cryptal-daemon

# 2. Remove the runtime socket
rm -f "${XDG_RUNTIME_DIR:-/tmp}/cryptal.sock" "/tmp/cryptal-$(id -u).sock"

# 3. macOS: wipe data + root key
rm -rf ~/Library/Application\ Support/cryptal

# 3. Linux: wipe data + root key
rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/cryptal" "${XDG_CONFIG_HOME:-$HOME/.config}/cryptal"

# 3. Windows (PowerShell)
Remove-Item -Recurse -Force "$env:LOCALAPPDATA\cryptal"
Remove-Item -Recurse -Force "$env:APPDATA\cryptal"

# 4. Uninstall the Python package
pip uninstall cryptal
```

Step 3 is destructive: once the root key is deleted, the database is unrecoverable even if you restore the `.db` file from backup. Back up `root.key` separately if you might come back.

## Documentation

See [docs/index.md](docs/index.md) for the full documentation set, including
the [CLI reference](docs/cli.md).
The original design document is at [docs/2026-04-22-cryptal-design.md](docs/2026-04-22-cryptal-design.md).

## License

Dual-licensed MIT / Apache-2.0.
