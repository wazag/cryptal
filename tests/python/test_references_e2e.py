"""E2E tests for secret-reference expansion (Phase 2.B)."""

import base64
import os
import shutil
import socket as _socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest


# ---------------------------------------------------------------------------
# SDK tests
# ---------------------------------------------------------------------------


@pytest.fixture()
def ref_daemon(cryptal_client):
    """Return a cryptal client that has a project with reference secrets set up."""
    c = cryptal_client
    c.projects.create("reftest", "Ref Test")
    # project auto-creates dev/staging/prod environments; just create the folder
    c.folders.create("reftest", "dev", parent_path="/", name="svc")
    # Shared value: /svc/HOST = "db.internal"
    c.secrets.put("reftest", "dev", path="/svc", name="HOST", value="db.internal")
    # Reference: /svc/URL = "${HOST}" (same folder → /svc/HOST)
    c.secrets.put("reftest", "dev", path="/svc", name="URL", value="${HOST}")
    # Escaped reference: should remain literal "literally ${HOST}"
    c.secrets.put("reftest", "dev", path="/svc", name="ESC", value="literally $${HOST}")
    return c


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_expand_same_folder_reference(ref_daemon):
    """${HOST} in /svc/URL expands to the value of /svc/HOST."""
    c = ref_daemon
    result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=True)
    assert result["value"] == "db.internal"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_expand_false_returns_raw_reference(ref_daemon):
    """Without expand=True the stored ${...} literal is returned unchanged."""
    c = ref_daemon
    result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=False)
    assert result["value"] == "${HOST}"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_expand_dollar_dollar_escape(ref_daemon):
    """$${HOST} expands to the literal string ${HOST} (escape sequence)."""
    c = ref_daemon
    result = c.secrets.get("reftest", "dev", path="/svc", name="ESC", expand=True)
    assert result["value"] == "literally ${HOST}"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_expand_absolute_path_reference(ref_daemon):
    """${/svc/HOST} (absolute path reference) expands correctly."""
    c = ref_daemon
    # Put a secret at / that references /svc/HOST via absolute path
    c.secrets.put("reftest", "dev", path="/", name="ABSREF", value="${/svc/HOST}")
    result = c.secrets.get("reftest", "dev", path="/", name="ABSREF", expand=True)
    assert result["value"] == "db.internal"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_expand_composes_with_resolve(ref_daemon):
    """expand=True with resolve=True still works (uses expanded shared value when no personal override)."""
    c = ref_daemon
    result = c.secrets.get("reftest", "dev", path="/svc", name="URL", expand=True, resolve=True)
    # No personal secret → same as shared expanded
    assert result["value"] == "db.internal"


# ---------------------------------------------------------------------------
# CLI integration tests
# ---------------------------------------------------------------------------


def _cli_bin() -> Path | None:
    """Find the cryptal CLI binary."""
    repo = Path(__file__).parent.parent.parent
    release = repo / "target" / "release" / "cryptal"
    debug = repo / "target" / "debug" / "cryptal"
    for p in (release, debug):
        if p.exists():
            return p
    found = shutil.which("cryptal")
    if found:
        return Path(found)
    return None


@pytest.fixture()
def cli_ref_env(tmp_path):
    """Spawn a daemon + create reference secrets; yield (cli_path, env_vars)."""
    if sys.platform == "win32":
        pytest.skip("Windows support lands in phase 1.E")
    cli = _cli_bin()
    if cli is None:
        pytest.skip("cryptal CLI binary not found — run `cargo build -p cryptal-cli` first")

    import cryptal

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    with tempfile.TemporaryDirectory(prefix="cx", dir="/tmp") as short:
        sock = Path(short) / "c.sock"
        daemon = Path(cryptal.__file__).parent / "bin" / "cryptal-daemon"
        root_key = base64.b64encode(os.urandom(32)).decode().rstrip("=")
        proc = subprocess.Popen(
            [str(daemon), "--data-dir", str(data_dir), "--socket", str(sock)],
            env={**os.environ, "CRYPTAL_ROOT_KEY": root_key},
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # Wait for socket
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
                    s.settimeout(0.5)
                    s.connect(str(sock))
                    s.close()
                    break
                except OSError:
                    time.sleep(0.1)

            # Seed data via SDK (project auto-creates dev/staging/prod envs)
            c = cryptal.Client(socket=sock, auto_spawn=False)
            c.projects.create("cli-ref", "CLI Ref")
            c.folders.create("cli-ref", "dev", parent_path="/", name="svc")
            c.secrets.put("cli-ref", "dev", path="/svc", name="HOST", value="db.internal")
            c.secrets.put("cli-ref", "dev", path="/svc", name="URL", value="${HOST}")

            cli_env = {
                **os.environ,
                "CRYPTAL_SOCKET": str(sock),
                "CRYPTAL_PROJECT": "cli-ref",
                "CRYPTAL_ENV": "dev",
                "CRYPTAL_PATH": "/svc",
            }
            yield cli, cli_env
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_cli_secrets_get_expand(cli_ref_env):
    """cryptal secrets get URL --expand prints the expanded value."""
    cli, env = cli_ref_env
    result = subprocess.run(
        [str(cli), "secrets", "get", "URL", "--expand"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert result.stdout.strip() == "db.internal"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support lands in phase 1.E")
def test_cli_run_expand(cli_ref_env):
    """cryptal run --expand injects expanded values."""
    cli, env = cli_ref_env
    result = subprocess.run(
        [str(cli), "run", "--expand", "--", "sh", "-c", 'printf "%s" "$URL"'],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"
    assert result.stdout == "db.internal"
