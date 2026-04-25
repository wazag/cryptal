#!/usr/bin/env bash
set -euo pipefail
cargo build --release -p cryptal-daemon
mkdir -p python/cryptal/bin
case "$(uname -s)" in
  Darwin*)
    # strip -x creates a new inode, shedding the com.apple.provenance xattr
    # that macOS uses to SIGKILL unsigned binaries spawned from subprocess.
    strip -x target/release/cryptal-daemon -o python/cryptal/bin/cryptal-daemon
    chmod 755 python/cryptal/bin/cryptal-daemon
    ;;
  Linux*) cp target/release/cryptal-daemon python/cryptal/bin/ ;;
  *) echo "Unsupported platform for 1.A"; exit 1 ;;
esac
