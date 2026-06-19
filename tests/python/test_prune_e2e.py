def test_prune_versions_basic(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")

    for i in range(1, 6):
        c.secrets.put("myapp", "dev", path="/db", name="host", value=f"v{i}")

    result = c.secrets.prune_versions("myapp", "dev", path="/db", name="host", keep_last=2)
    assert result["deleted"] == 3

    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert len(versions) == 2
    assert versions[0]["version"] == 5
    assert versions[1]["version"] == 4


def test_prune_current_version_survives(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")

    for i in range(1, 4):
        c.secrets.put("myapp", "dev", path="/db", name="host", value=f"v{i}")

    c.secrets.prune_versions("myapp", "dev", path="/db", name="host", keep_last=1)

    live = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert live["value"] == "v3"
    assert live["current_version"] == 3


def test_prune_older_than_zero_deletes_nothing(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")

    for i in range(1, 4):
        c.secrets.put("myapp", "dev", path="/db", name="host", value=f"v{i}")

    result = c.secrets.prune_versions(
        "myapp", "dev", path="/db", name="host", keep_last=1, older_than=0
    )
    assert result["deleted"] == 0

    versions = c.secrets.list_versions("myapp", "dev", path="/db", name="host")
    assert len(versions) == 3
