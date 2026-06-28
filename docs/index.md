# cryptal

Local, infrastructure-free secrets manager modelled on Infisical. Rust core + daemon, with four front ends: a native CLI, a Python SDK (PyO3/maturin), a terminal UI, and a browser web dashboard.

cryptal stores everything in a local SQLite database, encrypted with a local root key. No network services by default, no cloud dependencies, no root privileges.

**New here? Read [cryptal-explained.md](cryptal-explained.md) — the full end-to-end overview.**

## Install (development)

CLI (local-first; the daemon auto-spawns over the Unix socket):
```bash
cargo run -p cryptal-cli -- status
cargo run -p cryptal-cli -- projects create demo "Demo"
```

Python SDK:
```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin && maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

Terminal UI: `cargo run -p cryptal-tui`. Web dashboard: see [web-ui.md](web-ui.md).

## Status

The planned roadmap is shipped: backend complete through Phase 4 (storage/crypto, references, personal secrets, imports, RBAC, audit, SSE, OpenAPI, key rotation, dynamic secrets), the CLI + Python SDK, the terminal UI (5.A–5.D, feature-complete), and the web dashboard (3.A–3.C, feature-complete). No hosted CI; checks run locally via the `justfile`. Phase history: [roadmap.md](roadmap.md).

## Documentation map

| Document | What it covers |
|---|---|
| [cryptal-explained.md](cryptal-explained.md) | **End-to-end project overview — start here** |
| [architecture.md](architecture.md) | Crate layout, data model, 3-layer crypto hierarchy, transports, auth |
| [security-model.md](security-model.md) | Threat model, key hierarchy, token hashing, audit, TLS pinning |
| [rbac.md](rbac.md) | Roles, capabilities, token scopes, the role ∩ scope decision |
| [http-api.md](http-api.md) | Every registered HTTP route with method, path, auth requirement |
| [references.md](references.md) | Secret references (`${…}`) — grammar, resolution, cycle/depth rules |
| [dynamic-secrets.md](dynamic-secrets.md) | Dynamic-secret providers, credential issuance, lease lifecycle, sweeper, RBAC |
| [cli.md](cli.md) | `cryptal` CLI reference: install, connection model, all commands and flags |
| [python-sdk.md](python-sdk.md) | Install, quick-start, full API reference, env-var config |
| [tui.md](tui.md) | `cryptal-tui` terminal UI: navigation, keymap, reveal security, live feed, admin |
| [web-ui.md](web-ui.md) | Web dashboard: build/run, auth model, security posture, admin surfaces |
| [operations.md](operations.md) | File locations, daemon lifecycle, backup, troubleshooting |
| [roadmap.md](roadmap.md) | Phase history and status |
| [2026-04-22-cryptal-design.md](2026-04-22-cryptal-design.md) | Original design document (preserved) |
| [2026-06-01-cryptal-delivery-plan.md](2026-06-01-cryptal-delivery-plan.md) | Living delivery plan (detailed phases + workstreams) |
| `*-design.md` (dated) | Per-phase design records (the "why" behind each phase) |

## Crates at a glance

| Crate | Role |
|---|---|
| `cryptal-core` | Storage (SQLite), crypto primitives + key hierarchy, domain types, RBAC, references, migrations |
| `cryptal-proto` | Shared request/response DTO types (serde + utoipa schemas) |
| `cryptal-daemon` | Axum HTTP server; UDS / named-pipe / optional TCP+TLS listeners; auth, scheduler, embedded web UI |
| `cryptal-client` | Async HTTP client (UDS and TCP/TLS) + SSE consumer, used by the CLI, TUI, and Python binding |
| `cryptal-connect` | Connection/config/context resolution shared by the CLI and TUI |
| `cryptal-cli` | The `cryptal` command-line binary |
| `cryptal-tui` | The `cryptal-tui` terminal UI binary (ratatui) |
| `cryptal-py` | PyO3 extension module; wraps `cryptal-client` for Python |

(The web dashboard lives in `web/` and is embedded into the daemon behind the `web-ui` feature.)

## License

Dual-licensed MIT / Apache-2.0.
