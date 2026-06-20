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
    """Generate a self-signed cert+key via openssl. Skip if openssl unavailable."""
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
    """SHA-256 hex of the cert's DER bytes."""
    der = subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return hashlib.sha256(der).hexdigest()


@pytest.fixture
def tcp_daemon(tmp_path):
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
            ident = uds_client.identities.create(name="ci-root", kind="service-account")
            # Assign owner role so RBAC enforcement on the TCP path allows
            # any operation (projects:write etc.) the test exercises.
            uds_client.members.assign(identity_id=ident["id"], role="owner")
            mint = uds_client.tokens.mint(identity_id=ident["id"], scope=["*:*:*"])
            yield {
                "port": port,
                "cert_path": str(cert_path),
                "fingerprint": cert_fingerprint_sha256(cert_path),
                "token": mint.token,
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def test_tcp_happy_path(tcp_daemon):
    import cryptal

    c = cryptal.Client(
        url=f"https://127.0.0.1:{tcp_daemon['port']}",
        token=tcp_daemon["token"],
        trust_fingerprint=tcp_daemon["fingerprint"],
    )
    p = c.projects.create("myapp", "My App")
    assert p["slug"] == "myapp"
    c.projects.delete("myapp")


def test_tcp_missing_token_raises(tcp_daemon):
    import cryptal

    with pytest.raises(ValueError):
        cryptal.Client(
            url=f"https://127.0.0.1:{tcp_daemon['port']}",
            trust_cert_path=tcp_daemon["cert_path"],
        )


def test_tcp_missing_trust_mode_raises(tcp_daemon):
    import cryptal

    with pytest.raises(ValueError):
        cryptal.Client(
            url=f"https://127.0.0.1:{tcp_daemon['port']}",
            token=tcp_daemon["token"],
        )


def test_tcp_multiple_trust_modes_raises(tcp_daemon):
    import cryptal

    with pytest.raises(ValueError):
        cryptal.Client(
            url=f"https://127.0.0.1:{tcp_daemon['port']}",
            token=tcp_daemon["token"],
            trust_cert_path=tcp_daemon["cert_path"],
            trust_system_roots=True,
        )


def test_tcp_url_and_socket_mutually_exclusive(tcp_daemon):
    import cryptal

    with pytest.raises(ValueError):
        cryptal.Client(
            url=f"https://127.0.0.1:{tcp_daemon['port']}",
            token=tcp_daemon["token"],
            trust_cert_path=tcp_daemon["cert_path"],
            socket="/dev/null",
        )


def test_tcp_unauthorized_raises_permission_error(tcp_daemon):
    import cryptal

    c = cryptal.Client(
        url=f"https://127.0.0.1:{tcp_daemon['port']}",
        token="cryp_unknown",
        trust_fingerprint=tcp_daemon["fingerprint"],
    )
    with pytest.raises(PermissionError):
        c.projects.list()
