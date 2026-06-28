# cryptal

Local, infrastructure-free secrets manager modelled on Infisical. A Rust core + daemon storing every secret encrypted at rest in a single SQLite database, reached through four front ends — a native **CLI**, a **Python SDK**, an interactive **terminal UI**, and a browser **web dashboard** — all talking to the same daemon over a Unix socket (locally) or TCP+TLS+token (remotely).

No servers to run, no cloud account, no root privileges, no open ports by default.

**→ For a complete end-to-end tour of the project, read [docs/cryptal-explained.md](docs/cryptal-explained.md).**

## Status

The planned roadmap is shipped:

- **Backend** complete through Phase 4 — storage/crypto, versioning, references (`${…}`), personal secrets, folder imports, RBAC, audit log, SSE events, OpenAPI, **key rotation** (manual + scheduled), and **dynamic secrets** (on-demand expiring Postgres credentials).
- **CLI** (`cryptal`) and **Python SDK** — full management surface.
- **Terminal UI** (`cryptal-tui`) — browse, edit, and admin (incl. one-time-secret flows). Feature-complete.
- **Web dashboard** — browse + reveal, writes, and admin surfaces, served same-origin by the daemon. Feature-complete.

There is **no hosted CI**; checks run locally via the `justfile` (`just lint`, `just test`) — see [CONTRIBUTING.md](CONTRIBUTING.md). The Windows named-pipe transport is implemented but unverified. Full phase history: [docs/roadmap.md](docs/roadmap.md).

## Interfaces

| Interface | Binary / module | Use it for |
|---|---|---|
| CLI | `cryptal` (`cargo run -p cryptal-cli`) | scripting, `run`/`export`, day-to-day local use; auto-spawns the daemon |
| Python SDK | `import cryptal` (`cryptal-py`) | embedding secrets access in Python apps (`inject_env`, …) |
| Terminal UI | `cryptal-tui` | interactive browse/edit/admin in the terminal |
| Web dashboard | served by the daemon (`--features web-ui`) | a graphical browser dashboard |

## Quick start (dev)

**CLI (local-first — the daemon auto-spawns over the Unix socket):**
```bash
cargo run -p cryptal-cli -- status
cargo run -p cryptal-cli -- projects create demo "Demo"
cargo run -p cryptal-cli -- secrets set --project demo --env dev API_KEY s3cr3t
cargo run -p cryptal-cli -- secrets get --project demo --env dev API_KEY
cargo run -p cryptal-cli -- run --project demo --env dev -- printenv API_KEY   # inject + exec
```

**Python SDK:**
```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin && maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

**Terminal UI:**
```bash
cargo run -p cryptal-tui            # same local-first connection model as the CLI
```

**Web dashboard** (needs Node; the browser uses the TCP listener, not the socket):
```bash
cd web && npm ci && npm run build && cd ..
cargo build --release -p cryptal-daemon --features web-ui
./target/release/cryptal-daemon --listen-tcp 127.0.0.1:8443 --no-tls   # stop any running daemon first
# bootstrap an identity + mint a token over the socket, then open http://127.0.0.1:8443/
cargo run -p cryptal-cli -- identities create --name admin --kind user
cargo run -p cryptal-cli -- members assign --identity <id> --role owner
cargo run -p cryptal-cli -- tokens mint --identity <id> --scope '*:*:*'
```
Full web bring-up and security notes: [docs/web-ui.md](docs/web-ui.md).

## Files & locations

cryptal stores everything under two per-user directories (resolved via the `dirs` crate) plus one runtime socket. No system-wide files, no root privileges, no network services by default.

| File | macOS | Linux | Windows | Purpose |
|---|---|---|---|---|
| `cryptal.db` | `~/Library/Application Support/cryptal/` | `$XDG_DATA_HOME/cryptal/` (default `~/.local/share/cryptal/`) | `%LOCALAPPDATA%\cryptal\` | SQLite database: all secrets, environments, tokens, audit log |
| `cryptal.db-wal`, `cryptal.db-shm` | same as `cryptal.db` | same | same | SQLite WAL journal + shared-memory index. Auto-managed; safe to leave in place. Deleting them while the daemon is stopped is harmless |
| `root.key` | `~/Library/Application Support/cryptal/` | `$XDG_CONFIG_HOME/cryptal/` (default `~/.config/cryptal/`) | `%APPDATA%\cryptal\` | Base64 32-byte Root Key, mode 0600. Wraps every other key in the hierarchy. **Losing this file = losing all encrypted data** |
| `cryptal.sock` | `$TMPDIR/cryptal-<uid>.sock` | `$XDG_RUNTIME_DIR/cryptal.sock` (fallback `/tmp/cryptal-<uid>.sock`) | `\\.\pipe\cryptal-<USERNAME>` (named pipe) | Unix-domain socket / named pipe the daemon listens on. Auto-recreated on each daemon start |

When the TCP listener is enabled, a self-signed TLS cert/key are auto-generated under the config dir's `tls/` folder (unless you pass `--tls-cert`/`--tls-key`).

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

- **[docs/cryptal-explained.md](docs/cryptal-explained.md)** — the full end-to-end overview (start here).
- **[docs/index.md](docs/index.md)** — the documentation map (architecture, security model, RBAC, HTTP API, CLI, Python SDK, TUI, web UI, dynamic secrets, operations, roadmap).

The original design document is preserved at [docs/2026-04-22-cryptal-design.md](docs/2026-04-22-cryptal-design.md); per-phase design records are the dated `docs/*-design.md` files.

## License

Dual-licensed MIT / Apache-2.0.
