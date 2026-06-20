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
def personal_daemon(tmp_path):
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


def test_personal_secret_crud_and_resolve(personal_daemon):
    import cryptal

    uds = personal_daemon["uds"]
    port = personal_daemon["port"]
    fingerprint = personal_daemon["fingerprint"]

    uds.projects.create("myapp", "My App")
    uds.folders.create("myapp", "dev", parent_path="/", name="db")
    uds.secrets.put("myapp", "dev", path="/db", name="host", value="shared-val")

    ident = uds.identities.create(name="alice", kind="service-account")
    # Assign member role so RBAC enforcement on the TCP path allows
    # secrets read/write/delete that the test exercises.
    uds.members.assign(identity_id=ident["id"], role="member", project="myapp")
    mint = uds.tokens.mint(identity_id=ident["id"], scope=["*:*:*"])

    alice = cryptal.Client(
        url=f"https://127.0.0.1:{port}",
        token=mint.token,
        trust_fingerprint=fingerprint,
    )

    alice.personal_secrets.put("myapp", "dev", path="/db", name="host", value="alice-val")
    got = alice.personal_secrets.get("myapp", "dev", path="/db", name="host")
    assert got["value"] == "alice-val"

    r = alice.secrets.get("myapp", "dev", path="/db", name="host", resolve=True)
    assert r["value"] == "alice-val"
    assert r["is_personal"] is True

    alice.personal_secrets.delete("myapp", "dev", path="/db", name="host")
    r2 = alice.secrets.get("myapp", "dev", path="/db", name="host", resolve=True)
    assert r2["value"] == "shared-val"
    assert r2["is_personal"] is False


def test_personal_secret_over_uds_raises(personal_daemon):
    uds = personal_daemon["uds"]

    uds.projects.create("myapp2", "My App 2")
    uds.folders.create("myapp2", "dev", parent_path="/", name="db")
    with pytest.raises(ValueError):
        uds.personal_secrets.put("myapp2", "dev", path="/db", name="host", value="x")
