"""Socket discovery + daemon spawn.

Keeps daemon lifecycle transparent to the Python caller. First import tries
to connect to the default socket; if the socket is absent, forks the
bundled daemon binary and waits for readiness.
"""

from __future__ import annotations

import getpass
import os
import socket
import subprocess
import sys
import time
from importlib.resources import files
from pathlib import Path


def default_socket_path() -> Path:
    env = os.environ.get("CRYPTAL_SOCKET")
    if env:
        return Path(env)
    if sys.platform == "win32":
        # Windows: named-pipe IPC. Pipe name is \\.\pipe\cryptal-<username>.
        # --socket X passes X as-is so CRYPTAL_SOCKET overrides above.
        user = getpass.getuser()
        return Path(rf"\\.\pipe\cryptal-{user}")
    run_dir = os.environ.get("XDG_RUNTIME_DIR")
    if run_dir:
        return Path(run_dir) / "cryptal.sock"
    return Path(f"/tmp/cryptal-{os.getuid()}.sock")


def bundled_daemon_path() -> Path:
    binary = "cryptal-daemon.exe" if sys.platform == "win32" else "cryptal-daemon"
    candidate = files("cryptal").joinpath("bin").joinpath(binary)
    path = Path(str(candidate))
    if not path.exists():
        raise FileNotFoundError(
            f"cryptal daemon binary not bundled at {path}. "
            "Build with `maturin develop` or install a released wheel."
        )
    return path


def socket_is_alive(path: Path) -> bool:
    if sys.platform == "win32":
        # Named pipes do not exist as filesystem entries that path.exists() can
        # probe. Instead, try to open the pipe:
        #   - FileNotFoundError (winerror 2)   → pipe not running
        #   - OSError with winerror 231        → ERROR_PIPE_BUSY, all instances
        #                                        occupied → daemon is running
        #   - Successful open                  → daemon is running
        try:
            with path.open("r+b"):
                pass
            return True
        except FileNotFoundError:
            return False
        except OSError:
            # Any other OSError (including ERROR_PIPE_BUSY = winerror 231)
            # means the server process is up.
            return True
    if not path.exists():
        return False
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect(str(path))
        s.close()
        return True
    except OSError:
        return False


def ensure_daemon(socket_path: Path | None = None, timeout_s: float = 3.0) -> Path:
    path = socket_path or default_socket_path()
    if socket_is_alive(path):
        return path
    daemon = bundled_daemon_path()
    env = os.environ.copy()
    env["CRYPTAL_SOCKET"] = str(path)
    if sys.platform == "win32":
        # Detach the daemon on Windows: new process group + no inherited
        # console, so it outlives the spawning Python process. (POSIX uses
        # start_new_session below.) Constants are Windows-only, so fetch them
        # via getattr to keep this module importable/type-checkable elsewhere.
        creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        subprocess.Popen(
            [str(daemon), "--socket", str(path)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    else:
        subprocess.Popen(
            [str(daemon), "--socket", str(path)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if socket_is_alive(path):
            return path
        time.sleep(0.1)
    raise RuntimeError(f"cryptal daemon did not come up on {path} within {timeout_s}s")
