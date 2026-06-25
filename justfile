# Cryptal task runner — https://just.systems
# Run `just` (or `just --list`) to see available recipes.

# Default recipe: list all recipes.
default:
    @just --list

# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

# Format Rust (all crates) and Python source.
fmt:
    cargo fmt --all
    ruff format python tests

# ---------------------------------------------------------------------------
# Linting
# ---------------------------------------------------------------------------

# Run all lint checks (Rust fmt, clippy, Python ruff + ty).
# This is what CI runs; all checks must pass before merging.
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    ruff check python tests
    ty check python/cryptal

# ---------------------------------------------------------------------------
# Testing
# ---------------------------------------------------------------------------

# Run Rust unit tests for all crates (excludes cryptal-py — see test-py).
test:
    cargo test -p cryptal-core
    cargo test -p cryptal-proto
    cargo test -p cryptal-daemon
    cargo test -p cryptal-client

# Build the daemon, bundle it into the Python package, build the Python
# extension with maturin, then run the pytest integration tests.
# NOTE: uses `ditto` for binary bundling — requires macOS.
test-py:
    cargo build --release -p cryptal-daemon
    mkdir -p python/cryptal/bin
    ditto target/release/cryptal-daemon python/cryptal/bin/cryptal-daemon
    maturin develop
    pytest tests/python

# Run all tests (Rust + Python).
test-all: test test-py

# ---------------------------------------------------------------------------
# Security audits
# ---------------------------------------------------------------------------

# Run cargo-audit (RUSTSEC advisories) and cargo-deny (license + supply chain).
audit:
    cargo audit
    cargo deny check

# ---------------------------------------------------------------------------
# Build artifacts
# ---------------------------------------------------------------------------

# Build the Python wheel in release mode.
build-wheel:
    maturin build --release

# ---------------------------------------------------------------------------
# Documentation
# ---------------------------------------------------------------------------

# Build the MkDocs documentation site (strict mode — no warnings).
docs:
    mkdocs build --strict

# ---------------------------------------------------------------------------
# Web UI (phase 3.A.x) — requires Node.js
# ---------------------------------------------------------------------------

# Build the React SPA into web/dist/ (requires Node.js + npm).
build-web:
    cd web && npm ci && npm run build

# Build the daemon binary with the embedded SPA (requires web/dist to exist — run build-web first).
build-daemon-web:
    cargo build --release -p cryptal-daemon --features web-ui

# Lint the frontend TypeScript/React source (placeholder — wired in 3.A.1).
web-lint:
    cd web && npm run lint && npx tsc --noEmit

# Run frontend unit tests (placeholder — wired in 3.A.1).
web-test:
    cd web && npm run test
