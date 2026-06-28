# Contributing to Cryptal

Thank you for your interest in contributing. Cryptal is a local, infrastructure-free
secrets manager written in Rust with a Python SDK. This document covers everything
you need to get a working development environment and submit a pull request.

## Prerequisites

| Tool | Notes |
|------|-------|
| **Rust** | Toolchain pinned to `1.96.0` via `rust-toolchain.toml`. `rustup` installs it automatically on first `cargo` invocation. |
| **Python ≥ 3.10** | Required for the Python SDK and integration tests. |
| **uv** | Python package/virtualenv manager. Install from <https://docs.astral.sh/uv/>. |
| **maturin** | Builds the Rust extension for the Python SDK (`pip install maturin` or via `uv`). |
| **just** | Task runner. Install from <https://just.systems/> (`cargo install just` or via your system package manager). |
| **cargo-deny** | Dependency policy checker. `cargo install cargo-deny`. |
| **cargo-audit** | Advisory vulnerability checker. `cargo install cargo-audit`. |

## Repository Layout

```
crates/
  cryptal-core/    — domain types, crypto + key hierarchy, RBAC, references, storage, migrations
  cryptal-proto/   — shared request/response DTO types (serde + utoipa schemas)
  cryptal-daemon/  — the local daemon binary (UDS / named-pipe / TCP+TLS; scheduler; embedded web UI)
  cryptal-client/  — async Rust client library (+ SSE consumer)
  cryptal-connect/ — connection/config/context resolution shared by the CLI and TUI
  cryptal-cli/     — the `cryptal` command-line binary (clap)
  cryptal-tui/     — the `cryptal-tui` terminal UI binary (ratatui)
  cryptal-py/      — PyO3 extension module (cdylib)
web/               — React + Vite + TypeScript dashboard (embedded into the daemon behind `web-ui`)
python/
  cryptal/         — Python package (wraps cryptal-py + ships the daemon binary)
tests/
  python/          — pytest integration tests
docs/              — architecture + topic documentation
```

## Setting Up

```bash
# Clone and enter the repo
git clone https://github.com/wazag/cryptal.git
cd cryptal

# Set up Python virtualenv
uv sync --dev

# Activate (optional — just/pytest invocations below use the venv automatically)
source .venv/bin/activate
```

## Building

```bash
# Build all Rust crates
cargo build

# Build in release mode
cargo build --release

# Build the Python wheel (release)
just build-wheel
```

### Python SDK Caveat

`cryptal-py` is a PyO3 `extension-module` cdylib. Running `cargo test -p cryptal-py`
directly will fail at the link stage because the pyo3 `extension-module` feature
is incompatible with `cargo test`'s test harness. **Do not run `cargo test -p cryptal-py`.**
Test the Python SDK via `maturin develop` + `pytest` instead (see below).

## Testing

```bash
# Run Rust unit tests for all crates except cryptal-py
cargo test -p cryptal-core
cargo test -p cryptal-proto
cargo test -p cryptal-daemon
cargo test -p cryptal-client

# Or run all workspace tests (skips cryptal-py automatically via no test targets)
cargo test --workspace

# Python SDK integration tests
just test-py
```

`just test-py` builds the release daemon, copies it into `python/cryptal/bin/`,
builds the Python extension with `maturin develop`, then runs `pytest`.

## Linting and Formatting

```bash
# Check and fix formatting
just fmt

# Check everything (fmt, clippy, ruff, ty)
just lint

# Run security audits
just audit
```

Individual commands:

```bash
# Rust
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings

# Python
ruff check python tests
ruff format python tests
ty check python/cryptal
```

## Commit Style

Cryptal uses **Conventional Commits** (<https://www.conventionalcommits.org/>).

```
<type>(<scope>): <description>

[optional body]

[optional footer]
```

Common types: `feat`, `fix`, `chore`, `refactor`, `test`, `docs`, `ci`, `perf`.

Examples:
- `feat(daemon): add GET /v1/secrets/:id endpoint`
- `fix(core): prevent nonce reuse on concurrent writes`
- `chore: bump pyo3 to 0.29`

## Pull Requests

1. Fork the repository and create a branch from `main`.
2. Make your changes. Add tests for new behaviour.
3. Run the full local check suite before pushing — there is **no hosted CI**, so this is the gate:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace --exclude cryptal-py` (then `just test-py` for the Python extension)
   - `cargo deny check` and `cargo audit`
   - `ruff check` + `ruff format --check`, and `ty check`
   - `pytest tests/python`

   `just lint` and `just test` run most of these for you.
4. Open a pull request against `main`. Fill in the PR template and state which checks you ran locally.

Reviewers rely on your local results — keep them green.

## Security Issues

Please do not open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md).

## Architecture

See the `docs/` directory for architecture overviews, the daemon trust model,
and protocol documentation.
