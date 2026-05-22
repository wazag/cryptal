import pytest


def test_identity_kind_lifecycle(cryptal_client):
    c = cryptal_client
    kinds = c.identity_kinds.list()
    slugs = {k["slug"] for k in kinds}
    assert "user" in slugs
    assert "service-account" in slugs

    bot = c.identity_kinds.create("bot", description="CI bot")
    assert bot["slug"] == "bot"
    c.identity_kinds.delete("bot")


def test_identity_kind_in_use_cannot_delete(cryptal_client):
    c = cryptal_client
    c.identity_kinds.create("bot2", description="CI bot")
    c.identities.create(name="bot-x", kind="bot2")
    with pytest.raises(ValueError):
        c.identity_kinds.delete("bot2")
    # cleanup via cascade
    for i in c.identities.list():
        c.identities.delete(i["id"])
    c.identity_kinds.delete("bot2")


def test_identity_crud(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-prod", kind="service-account")
    assert ident["name"] == "ci-prod"
    assert ident["kind"] == "service-account"

    got = c.identities.get(ident["id"])
    assert got["id"] == ident["id"]

    listed = c.identities.list()
    assert len(listed) == 1

    renamed = c.identities.update(ident["id"], name="ci-prod-v2")
    assert renamed["name"] == "ci-prod-v2"

    c.identities.delete(ident["id"])
    with pytest.raises(KeyError):
        c.identities.get(ident["id"])


def test_identity_unknown_kind_rejected(cryptal_client):
    c = cryptal_client
    with pytest.raises(ValueError):
        c.identities.create(name="x", kind="nonexistent-kind")


def test_mint_token_redacts_plaintext_in_repr(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-mint", kind="service-account")
    mint = c.tokens.mint(
        identity_id=ident["id"],
        scope=["project:*:read"],
    )
    assert mint.token.startswith("cryp_")
    assert "cryp_" in mint.token
    assert mint.token not in repr(mint)
    assert "<redacted>" in repr(mint)


def test_token_list_returns_meta_only(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-list", kind="service-account")
    c.tokens.mint(identity_id=ident["id"], scope=["project:*:read"])
    tokens = c.tokens.list(identity_id=ident["id"])
    assert len(tokens) == 1
    assert "token" not in tokens[0], f"list leaked plaintext: {tokens[0]}"
    assert tokens[0]["scope"] == ["project:*:read"]


def test_token_revoke(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-revoke", kind="service-account")
    mint = c.tokens.mint(identity_id=ident["id"], scope=["project:*:read"])
    c.tokens.revoke(token_id=mint.meta["id"])
    with pytest.raises(KeyError):
        c.tokens.revoke(token_id=mint.meta["id"])


def test_token_bad_scope_rejected(cryptal_client):
    c = cryptal_client
    ident = c.identities.create(name="ci-bad", kind="service-account")
    with pytest.raises(ValueError):
        c.tokens.mint(identity_id=ident["id"], scope=["not-a-cap"])
