"""Unit tests for Client.inject_env — no daemon required."""
from __future__ import annotations

from unittest.mock import MagicMock


def _make_client() -> "cryptal.Client":
    """Return a Client backed by a MagicMock native so no daemon is needed."""
    import cryptal

    c = cryptal.Client.__new__(cryptal.Client)
    c.native = MagicMock()
    c.secrets = cryptal.SecretsAPI(c.native)
    return c


def test_inject_env_basic_into_fresh_dict():
    """Secrets are injected into the supplied dict."""
    import cryptal

    c = _make_client()
    c.secrets.native.list_secrets.return_value = [
        {"name": "HOST", "value": "localhost"},
        {"name": "PORT", "value": "5432"},
    ]
    target: dict[str, str] = {}
    result = c.inject_env("myapp", "dev", path="/db", into=target)
    assert target == {"HOST": "localhost", "PORT": "5432"}
    assert result == {"HOST": "localhost", "PORT": "5432"}


def test_inject_env_prefix():
    """Prefix is prepended to each key."""
    import cryptal

    c = _make_client()
    c.secrets.native.list_secrets.return_value = [
        {"name": "KEY", "value": "val"},
    ]
    target: dict[str, str] = {}
    result = c.inject_env("myapp", "dev", prefix="APP_", into=target)
    assert "APP_KEY" in target
    assert result == {"APP_KEY": "val"}


def test_inject_env_preserves_existing_by_default():
    """With override=False (default), pre-set keys are left untouched."""
    import cryptal

    c = _make_client()
    c.secrets.native.list_secrets.return_value = [
        {"name": "HOST", "value": "new-value"},
    ]
    target: dict[str, str] = {"HOST": "existing"}
    result = c.inject_env("myapp", "dev", into=target, override=False)
    assert target["HOST"] == "existing"
    assert result == {}  # nothing was injected


def test_inject_env_override_replaces_existing():
    """With override=True, pre-set keys are overwritten."""
    import cryptal

    c = _make_client()
    c.secrets.native.list_secrets.return_value = [
        {"name": "HOST", "value": "new-value"},
    ]
    target: dict[str, str] = {"HOST": "existing"}
    result = c.inject_env("myapp", "dev", into=target, override=True)
    assert target["HOST"] == "new-value"
    assert result == {"HOST": "new-value"}


def test_inject_env_returns_only_injected_keys():
    """Return dict includes only keys that were actually written."""
    import cryptal

    c = _make_client()
    c.secrets.native.list_secrets.return_value = [
        {"name": "A", "value": "1"},
        {"name": "B", "value": "2"},
    ]
    target: dict[str, str] = {"A": "already-set"}
    result = c.inject_env("myapp", "dev", into=target)
    assert result == {"B": "2"}
    assert target["A"] == "already-set"
    assert target["B"] == "2"
