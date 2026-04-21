#!/usr/bin/env bash
set -euo pipefail
cargo build --release -p cryptal-daemon
mkdir -p python/cryptal/bin
case "$(uname -s)" in
  Linux*|Darwin*) cp target/release/cryptal-daemon python/cryptal/bin/ ;;
  *) echo "Unsupported platform for 1.A"; exit 1 ;;
esac
