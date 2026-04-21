import pytest


def test_project_lifecycle(cryptal_client):
    c = cryptal_client
    created = c.projects.create("myapp", "My App")
    assert created["slug"] == "myapp"
    assert created["name"] == "My App"

    got = c.projects.get("myapp")
    assert got == created

    items = c.projects.list()
    assert len(items) == 1
    assert items[0]["slug"] == "myapp"

    renamed = c.projects.update("myapp", name="Renamed")
    assert renamed["name"] == "Renamed"
    assert renamed["updated_at"] >= created["updated_at"]

    c.projects.delete("myapp")
    with pytest.raises(KeyError):
        c.projects.get("myapp")


def test_duplicate_slug_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("dup", "Dup")
    with pytest.raises(ValueError):
        c.projects.create("dup", "Other")
    c.projects.delete("dup")


def test_invalid_slug_rejected(cryptal_client):
    c = cryptal_client
    with pytest.raises(ValueError):
        c.projects.create("Bad Slug", "X")
