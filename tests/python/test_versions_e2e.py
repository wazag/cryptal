import pytest


def test_put_with_comment_stored_on_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1", comment="initial")
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert len(versions) == 1
    assert versions[0]["version"] == 1
    assert versions[0]["comment"] == "initial"


def test_list_versions_desc_order(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2", comment="dns flip")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v3")
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert [v["version"] for v in versions] == [3, 2, 1]
    assert versions[1]["comment"] == "dns flip"


def test_get_old_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    v1 = c.secrets.get_version("myapp", "dev", path="/db", name="host", version=1)
    assert v1["value"] == "v1"
    assert v1["version"] == 1


def test_restore_old_version(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v2")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v3")
    restored = c.secrets.restore(
        "myapp", "dev", path="/db", name="host", version=1, comment="revert"
    )
    assert restored["current_version"] == 4
    assert restored["value"] == "v1"
    live = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert live["value"] == "v1"
    assert live["current_version"] == 4
    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert versions[0]["comment"] == "revert"


def test_get_nonexistent_version_keyerror(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="v1")
    with pytest.raises(KeyError):
        c.secrets.get_version("myapp", "dev", path="/db", name="host", version=99)
