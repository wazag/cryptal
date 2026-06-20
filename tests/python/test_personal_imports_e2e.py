"""E2E test: secrets.get(resolve=True, include_imports=True) composes personal
shadow through folder imports.

This test requires TCP + a minted token because personal-secret operations are
TCP-only (UDS callers are anonymous and the daemon rejects personal writes).
"""

import base64
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest


def random_key_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode().rstrip("=")


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_tcp(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect(("127.0.0.1", port))
            s.close()
            return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"TCP {port} never came up")


def gen_cert(out_dir: Path) -> tuple[Path, Path]:
    if not shutil.which("openssl"):
        pytest.skip("openssl not on PATH")
    key_path = out_dir / "key.pem"
    cert_path = out_dir / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "30",
            "-nodes",
            "-subj",
            "/CN=cryptal-test",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert_path, key_path


def cert_fingerprint_sha256(cert_path: Path) -> str:
    der = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return hashlib.sha256(der).hexdigest()


@pytest.fixture
def imports_resolve_daemon(tmp_path):
    if sys.platform == "win32":
        pytest.skip("Windows support lands in phase 1.E")
    import cryptal

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    cert_dir = tmp_path / "certs"
    cert_dir.mkdir()
    cert_path, key_path = gen_cert(cert_dir)
    port = free_port()

    with tempfile.TemporaryDirectory(prefix="cx", dir="/tmp") as short:
        uds = Path(short) / "c.sock"
        daemon = Path(cryptal.__file__).parent / "bin" / "cryptal-daemon"
        proc = subprocess.Popen(
            [
                str(daemon),
                "--data-dir",
                str(data_dir),
                "--socket",
                str(uds),
                "--listen-tcp",
                f"127.0.0.1:{port}",
                "--tls-cert",
                str(cert_path),
                "--tls-key",
                str(key_path),
            ],
            env={
                **os.environ,
                "CRYPTAL_ROOT_KEY": random_key_b64(),
            },
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_tcp(port)
            uds_client = cryptal.Client(socket=uds, auto_spawn=False)
            yield {
                "uds": uds_client,
                "port": port,
                "fingerprint": cert_fingerprint_sha256(cert_path),
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def test_resolved_through_imports_returns_personal_value(imports_resolve_daemon):
    """resolve=True + include_imports=True returns the personal override of an imported secret."""
    import cryptal

    uds = imports_resolve_daemon["uds"]
    port = imports_resolve_daemon["port"]
    fingerprint = imports_resolve_daemon["fingerprint"]

    # Set up: source env (staging) has the shared secret in /shared.
    uds.projects.create("myapp", "My App")
    uds.folders.create("myapp", "staging", parent_path="/", name="shared")
    uds.secrets.put("myapp", "staging", path="/shared", name="API_KEY", value="shared-val")

    # Target env (dev) has a folder /api that imports from staging:/shared.
    uds.folders.create("myapp", "dev", parent_path="/", name="api")
    uds.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )

    # Create an identity (alice) and grant her membership.
    ident = uds.identities.create(name="alice", kind="service-account")
    uds.members.assign(identity_id=ident["id"], role="member", project="myapp")
    mint = uds.tokens.mint(identity_id=ident["id"], scope=["*:*:*"])

    alice = cryptal.Client(
        url=f"https://127.0.0.1:{port}",
        token=mint.token,
        trust_fingerprint=fingerprint,
    )

    # Alice sets a personal override for the imported secret.
    alice.personal_secrets.put("myapp", "dev", path="/api", name="API_KEY", value="alice-personal")

    # resolve=True + include_imports=True → personal value returned.
    r = alice.secrets.get(
        "myapp", "dev", path="/api", name="API_KEY", resolve=True, include_imports=True
    )
    assert r["value"] == "alice-personal", f"expected alice-personal, got {r['value']}"
    assert r["is_personal"] is True, "expected is_personal=True"

    # include_imports=True without resolve → shared (imported) value returned.
    r2 = alice.secrets.get("myapp", "dev", path="/api", name="API_KEY", include_imports=True)
    assert r2["value"] == "shared-val", f"expected shared-val, got {r2['value']}"
    assert r2["is_personal"] is False, "expected is_personal=False for plain import"


def test_resolved_through_imports_falls_back_to_shared(imports_resolve_daemon):
    """resolve+include_imports falls back to the shared imported value with no personal override."""
    import cryptal

    uds = imports_resolve_daemon["uds"]
    port = imports_resolve_daemon["port"]
    fingerprint = imports_resolve_daemon["fingerprint"]

    uds.projects.create("myapp2", "My App 2")
    uds.folders.create("myapp2", "staging", parent_path="/", name="shared")
    uds.secrets.put("myapp2", "staging", path="/shared", name="DB_URL", value="postgres://shared")
    uds.folders.create("myapp2", "dev", parent_path="/", name="api")
    uds.imports.create(
        "myapp2",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )

    ident = uds.identities.create(name="bob", kind="service-account")
    uds.members.assign(identity_id=ident["id"], role="member", project="myapp2")
    mint = uds.tokens.mint(identity_id=ident["id"], scope=["*:*:*"])

    bob = cryptal.Client(
        url=f"https://127.0.0.1:{port}",
        token=mint.token,
        trust_fingerprint=fingerprint,
    )

    # Bob has no personal override — should fall back to shared import.
    r = bob.secrets.get(
        "myapp2", "dev", path="/api", name="DB_URL", resolve=True, include_imports=True
    )
    assert r["value"] == "postgres://shared", f"expected postgres://shared, got {r['value']}"
    assert r["is_personal"] is False
