import pytest


def test_default_envs_seeded(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    envs = c.environments.list("myapp")
    slugs = [e["slug"] for e in envs]
    assert slugs == ["dev", "staging", "prod"]


def test_create_custom_env(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    qa = c.environments.create("myapp", "qa", "QA")
    assert qa["slug"] == "qa"
    assert qa["position"] == 3


def test_duplicate_env_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.environments.create("myapp", "dev", "Dev2")


def test_invalid_env_slug_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.environments.create("myapp", "Bad Slug", "x")


def test_update_and_delete_env(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    renamed = c.environments.update("myapp", "staging", name="Stage 2")
    assert renamed["name"] == "Stage 2"
    c.environments.delete("myapp", "staging")
    with pytest.raises(KeyError):
        c.environments.get("myapp", "staging")
