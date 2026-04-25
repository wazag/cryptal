import pytest


def test_create_and_list_root(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    f = c.folders.create("myapp", "dev", parent_path="/", name="db")
    assert f["path"] == "/db"
    kids = c.folders.list("myapp", "dev", path="/")
    assert [k["name"] for k in kids] == ["db"]


def test_nested_create(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    nested = c.folders.list("myapp", "dev", path="/db")
    assert [k["path"] for k in nested] == ["/db/postgres"]


def test_rename_folder(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    c.folders.create("myapp", "dev", parent_path="/", name="db")
    c.folders.create("myapp", "dev", parent_path="/db", name="postgres")
    c.folders.update("myapp", "dev", path="/db", new_name="dbs")
    kids = c.folders.list("myapp", "dev", path="/dbs")
    assert [k["name"] for k in kids] == ["postgres"]


def test_delete_root_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.folders.delete("myapp", "dev", path="/")


def test_invalid_folder_name_rejected(cryptal_client):
    c = cryptal_client
    c.projects.create("myapp", "My App")
    with pytest.raises(ValueError):
        c.folders.create("myapp", "dev", parent_path="/", name="Bad Name")
