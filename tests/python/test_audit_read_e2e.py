"""E2E tests for GET /v1/audit via the Python client."""

from __future__ import annotations

import sys

import pytest


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support in phase 1.E")
def test_audit_list_returns_events(cryptal_client):
    """After creating a project, the audit log should have at least one event."""
    cryptal_client.projects.create("audit-e2e", "Audit E2E")
    events = cryptal_client.audit.list()
    assert len(events) > 0, "expected at least one audit event"
    cryptal_client.projects.delete("audit-e2e")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support in phase 1.E")
def test_audit_list_empty_on_fresh_store(cryptal_client):
    """A fresh store with no operations may have 0 or >0 audit events depending on
    what conftest does, but the call should not raise."""
    events = cryptal_client.audit.list()
    assert isinstance(events, list)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support in phase 1.E")
def test_audit_list_limit_respected(cryptal_client):
    """limit=1 should return at most 1 event."""
    # Create some activity.
    cryptal_client.projects.create("audit-limit-test", "Audit Limit")
    events = cryptal_client.audit.list(limit=1)
    assert len(events) <= 1
    cryptal_client.projects.delete("audit-limit-test")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows support in phase 1.E")
def test_audit_event_shape(cryptal_client):
    """Each audit event dict should have the expected keys."""
    cryptal_client.projects.create("audit-shape", "Audit Shape")
    events = cryptal_client.audit.list(limit=10)
    assert len(events) > 0
    e = events[0]
    assert "id" in e
    assert "ts" in e
    assert "action" in e
    assert "resource_path" in e
    cryptal_client.projects.delete("audit-shape")
