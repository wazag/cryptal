import pytest


def test_put_get_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    put = c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    assert put["value"] == "localhost"
    assert put["current_version"] == 1
    got = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert got["value"] == "localhost"


def test_put_again_bumps_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    v2 = c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    assert v2["current_version"] == 2
    assert v2["value"] == "v2"


def test_recursive_list(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="outer")
    c.secrets.put("myapp", "dev", path="/db/postgres", name="host", value="inner")
    flat = c.secrets.list("myapp", "dev", path="/", recursive=True)
    by_path = {(s["path"], s["name"]): s["value"] for s in flat}
    assert by_path == {
        ("/db", "host"): "outer",
        ("/db/postgres", "host"): "inner",
    }


def test_missing_secret_keyerror(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    with pytest.raises(KeyError):
        c.secrets.get("myapp", "dev", path="/db", name="missing")


def test_invalid_secret_name_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    with pytest.raises(ValueError):
        c.secrets.put("myapp", "dev", path="/db", name="Bad Name!", value="x")


def test_delete_secret(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.delete("myapp", "dev", path="/db", name="host")
    with pytest.raises(KeyError):
        c.secrets.get("myapp", "dev", path="/db", name="host")
