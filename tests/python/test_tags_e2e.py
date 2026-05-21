import pytest


def test_tag_crud_round_trip(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    t = c.tags.create("myapp", "db", color="#3aa")
    assert t["slug"] == "db"
    assert t["color"] == "#3aa"

    listed = c.tags.list("myapp")
    assert len(listed) == 1

    renamed = c.tags.update("myapp", "db", new_slug="database", new_color="#ffffff")
    assert renamed["slug"] == "database"
    assert renamed["color"] == "#ffffff"

    c.tags.delete("myapp", "database")
    with pytest.raises(KeyError):
        c.tags.get("myapp", "database")


def test_attach_get_with_include_tags(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")

    with_tags = c.secrets.get(
        "myapp", "dev", path="/db", name="host", include_tags=True
    )
    assert len(with_tags["tags"]) == 1
    assert with_tags["tags"][0]["slug"] == "db"

    plain = c.secrets.get("myapp", "dev", path="/db", name="host")
    assert plain["tags"] == []


def test_detach_then_get_tags_empty(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="localhost")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.detach("myapp", "dev", path="/db", name="host", tag="db")
    s = c.secrets.get("myapp", "dev", path="/db", name="host", include_tags=True)
    assert s["tags"] == []


def test_list_filter_by_tag_and_match(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="h")
    c.secrets.put("myapp", "dev", path="/db", name="user", value="u")
    c.tags.create("myapp", "db")
    c.tags.create("myapp", "prod")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.attach("myapp", "dev", path="/db", name="user", tag="db")
    c.tags.attach("myapp", "dev", path="/db", name="user", tag="prod")

    only_user = c.secrets.list(
        "myapp", "dev", path="/", recursive=True, tags=["db", "prod"]
    )
    names = [s["name"] for s in only_user]
    assert names == ["user"]


def test_delete_tag_cascades(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.secrets.put("myapp", "dev", path="/db", name="host", value="h")
    c.tags.create("myapp", "db")
    c.tags.attach("myapp", "dev", path="/db", name="host", tag="db")
    c.tags.delete("myapp", "db")
    s = c.secrets.get("myapp", "dev", path="/db", name="host", include_tags=True)
    assert s["tags"] == []


def test_duplicate_tag_value_error(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.tags.create("myapp", "db")
    with pytest.raises(ValueError):
        c.tags.create("myapp", "db")


def test_invalid_color_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.tags.create("myapp", "db", color="red")
