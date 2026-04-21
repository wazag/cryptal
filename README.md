# cryptal

Local, infrastructure-free secrets manager modeled on Infisical. Rust core + daemon, Python SDK.

**Status:** Phase 1.A — vertical skeleton. Project CRUD end-to-end only.

## Quick start (dev)

```bash
cargo build --release -p cryptal-daemon
./scripts/bundle-daemon.sh
python -m venv .venv && . .venv/bin/activate
pip install maturin
maturin develop --release
python -c "import cryptal; c = cryptal.Client(); print(c.projects.create('demo', 'Demo'))"
```

## Design

See [docs/2026-04-22-cryptal-design.md](docs/2026-04-22-cryptal-design.md).

## License

Dual-licensed MIT / Apache-2.0.
