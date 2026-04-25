import base64
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest


def random_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode().rstrip("=")


def wait_socket(path: Path, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect(str(path))
            s.close()
            return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"daemon socket {path} did not appear")


@pytest.fixture
def cryptal_client(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows support lands in phase 1.E")
    import cryptal  # noqa: F401 — ensures package imports

    # macOS tmp_path is under /private/var/folders/… which exceeds the 104-char
    # SUN_LEN limit for Unix-domain sockets. Use a short path in /tmp instead.
    # TemporaryDirectory cleans up everything (socket file, daemon-created
    # .lock file) on exit even when assertions fail.
    with tempfile.TemporaryDirectory(prefix="cx", dir="/tmp") as short_dir:
        socket_path = Path(short_dir) / "c.sock"
        data_dir = tmp_path / "data"
        daemon = Path(cryptal.__file__).parent / "bin" / "cryptal-daemon"
        assert daemon.exists(), f"daemon not bundled at {daemon}"

        proc = subprocess.Popen(
            [str(daemon), "--data-dir", str(data_dir), "--socket", str(socket_path)],
            env={**os.environ, "CRYPTAL_ROOT_KEY": random_key_b64()},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_socket(socket_path)
            yield cryptal.Client(socket=socket_path, auto_spawn=False)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
