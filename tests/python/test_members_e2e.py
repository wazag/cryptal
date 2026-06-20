"""e2e tests for client.members (MembersAPI)."""

import pytest


def test_members_project_assign_list_remove(cryptal_client):
    c = cryptal_client

    c.projects.create("mb-app", "Members App")
    identity = c.identities.create(name="mb-runner", kind="service-account")
    identity_id = identity["id"]

    # assign
    dto = c.members.assign(identity_id=identity_id, role="viewer", project="mb-app")
    assert dto["role"] == "viewer"
    assert dto["identity_id"] == identity_id
    assert dto["project"] == "mb-app"

    # list
    members = c.members.list(project="mb-app")
    assert len(members) == 1
    assert members[0]["identity_id"] == identity_id
    assert members[0]["role"] == "viewer"

    # remove
    c.members.remove(identity_id=identity_id, project="mb-app")

    # empty
    members = c.members.list(project="mb-app")
    assert len(members) == 0


def test_members_instance_scope(cryptal_client):
    c = cryptal_client

    identity = c.identities.create(name="instance-user", kind="service-account")
    identity_id = identity["id"]

    dto = c.members.assign(identity_id=identity_id, role="owner")
    assert dto["role"] == "owner"
    assert dto["project"] is None

    members = c.members.list()
    ids = [m["identity_id"] for m in members]
    assert identity_id in ids

    c.members.remove(identity_id=identity_id, role="owner")
    members = c.members.list()
    assert identity_id not in [m["identity_id"] for m in members]


def test_members_assign_bad_role_raises(cryptal_client):
    c = cryptal_client
    c.projects.create("bad-role-app", "Bad Role App")
    identity = c.identities.create(name="bad-role-user", kind="service-account")

    with pytest.raises(ValueError):
        c.members.assign(
            identity_id=identity["id"],
            role="superuser",
            project="bad-role-app",
        )


def test_members_remove_specific_role(cryptal_client):
    c = cryptal_client
    c.projects.create("rm-role-app", "Rm Role App")
    identity = c.identities.create(name="rm-role-user", kind="service-account")
    identity_id = identity["id"]

    c.members.assign(identity_id=identity_id, role="viewer", project="rm-role-app")
    c.members.remove(identity_id=identity_id, role="viewer", project="rm-role-app")

    members = c.members.list(project="rm-role-app")
    assert not any(m["identity_id"] == identity_id for m in members)
