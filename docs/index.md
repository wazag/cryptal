# cryptal

Local, infrastructure-free secrets manager modelled on Infisical. Rust core + daemon, Python SDK via PyO3/maturin.

cryptal stores everything in a local SQLite database, encrypted with a local root key. No network services, no cloud dependencies, no root privileges.

## Install (development)

```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin
maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

## Status

Phase 1 complete (1.A through 1.E, including audit API, OpenAPI, SSE events, inject_env, Windows transport). Phase 1.E in final review.
Full feature and delivery details: [delivery plan](2026-06-01-cryptal-delivery-plan.md).

## Documentation map

| Document | What it covers |
|---|---|
| [architecture.md](architecture.md) | Crate layout, data model, 3-layer crypto hierarchy, transports, auth |
| [http-api.md](http-api.md) | Every registered HTTP route with method, path, auth requirement |
| [python-sdk.md](python-sdk.md) | Install, quick-start, full API reference, env-var config |
| [cli.md](cli.md) | `cryptal` CLI reference: install, connection model, all commands and flags |
| [tui.md](tui.md) | `cryptal-tui` terminal UI: navigation, keymap, reveal security, live feed |
| [security-model.md](security-model.md) | Threat model, key hierarchy, token hashing, audit, TLS pinning |
| [operations.md](operations.md) | File locations, daemon lifecycle, backup, troubleshooting |
| [dynamic-secrets.md](dynamic-secrets.md) | Dynamic-secret providers, credential issuance, lease lifecycle, sweeper, RBAC |
| [roadmap.md](roadmap.md) | Phase history and forward plan |
| [2026-04-22-cryptal-design.md](2026-04-22-cryptal-design.md) | Original design document (preserved) |
| [2026-06-01-cryptal-delivery-plan.md](2026-06-01-cryptal-delivery-plan.md) | Living delivery plan (detailed phases + workstreams) |
| [history/](history/) | Archived per-phase design/plan docs (superseded) |

## Crates at a glance

| Crate | Role |
|---|---|
| `cryptal-core` | Storage (SQLite), crypto primitives, domain types, migrations |
| `cryptal-daemon` | Axum HTTP server; UDS + optional TCP/TLS listeners |
| `cryptal-client` | Async HTTP client (UDS and TCP/TLS) used by the Python binding |
| `cryptal-proto` | Shared request/response DTO types (serde) |
| `cryptal-py` | PyO3 extension module; wraps `cryptal-client` for Python |

## License

Dual-licensed MIT / Apache-2.0.
