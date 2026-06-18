import pytest


def test_import_crud_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    imp = c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    assert imp["source_env_slug"] == "staging"
    assert imp["source_path"] == "/shared"
    assert imp["source_recursive"] is False
    listed = c.imports.list("myapp", "dev", parent_path="/api")
    assert len(listed) == 1
    c.imports.delete("myapp", "dev", imp["id"])
    after = c.imports.list("myapp", "dev", parent_path="/api")
    assert len(after) == 0


def test_local_wins_over_import(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.secrets.put("myapp", "staging", path="/shared", name="db_url", value="staging")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.secrets.put("myapp", "dev", path="/api", name="db_url", value="local")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    got = c.secrets.get("myapp", "dev", path="/api", name="db_url", include_imports=True)
    assert got["value"] == "local"
    assert got["imported_from"] is None


def test_position_orders_imports(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="a")
    c.folders.create("myapp", "staging", parent_path="/", name="b")
    c.secrets.put("myapp", "staging", path="/a", name="k", value="from-a")
    c.secrets.put("myapp", "staging", path="/b", name="k", value="from-b")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/a",
        position=0,
    )
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/b",
        position=1,
    )
    got = c.secrets.get("myapp", "dev", path="/api", name="k", include_imports=True)
    assert got["value"] == "from-b"
    assert got["imported_from"]["path"] == "/b"


def test_recursive_import_pulls_subtree(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "staging", parent_path="/shared", name="nested")
    c.secrets.put(
        "myapp",
        "staging",
        path="/shared/nested",
        name="nested_key",
        value="nv",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
        recursive=True,
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    names = [s["name"] for s in listed]
    assert "nested_key" in names


def test_transitive_chain(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "prod", parent_path="/", name="base")
    c.secrets.put("myapp", "prod", path="/base", name="po", value="pv")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.imports.create(
        "myapp",
        "staging",
        parent_path="/shared",
        source_env="prod",
        source_path="/base",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    names = [s["name"] for s in listed]
    assert "po" in names


def test_cycle_raises_value_error(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    c.imports.create(
        "myapp",
        "staging",
        parent_path="/shared",
        source_env="dev",
        source_path="/api",
    )
    with pytest.raises(ValueError):
        c.secrets.list("myapp", "dev", path="/api", include_imports=True)


def test_imported_from_metadata(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "prod", parent_path="/", name="base")
    c.secrets.put("myapp", "prod", path="/base", name="po", value="pv")
    c.folders.create("myapp", "staging", parent_path="/", name="shared")
    c.imports.create(
        "myapp",
        "staging",
        parent_path="/shared",
        source_env="prod",
        source_path="/base",
    )
    c.folders.create("myapp", "dev", parent_path="/", name="api")
    c.imports.create(
        "myapp",
        "dev",
        parent_path="/api",
        source_env="staging",
        source_path="/shared",
    )
    listed = c.secrets.list("myapp", "dev", path="/api", include_imports=True)
    po = next(s for s in listed if s["name"] == "po")
    # imported_from is the DIRECT edge — staging:/shared, not prod:/base.
    assert po["imported_from"]["env"] == "staging"
    assert po["imported_from"]["path"] == "/shared"
