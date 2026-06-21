-- A registered dynamic-secret provider, scoped to a project.
-- Admin connection material (DSN incl. password) is sealed under the project DEK.
CREATE TABLE dynamic_provider_config (
    id                      TEXT PRIMARY KEY,                 -- ulid
    project_id              TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,                    -- unique per project
    kind                    TEXT NOT NULL,                    -- 'postgres' (only kind this cut)
    default_ttl_secs        INTEGER NOT NULL,
    -- Sealed JSON { "dsn": "postgres://admin:pw@host/db" }. nonce || ct in `sealed`.
    sealed_connection       BLOB NOT NULL,
    -- Operator-provided SQL templates (NOT secret). Placeholders:
    --   {{username}} {{password}} {{expiration}}  (expiration = RFC3339 UTC)
    creation_sql            TEXT NOT NULL,
    revocation_sql          TEXT NOT NULL,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_dynamic_provider_config_project_name
    ON dynamic_provider_config(project_id, name);

-- One issued credential. The password is NEVER stored (returned once, like a minted token).
CREATE TABLE dynamic_lease (
    id            TEXT PRIMARY KEY,                            -- ulid
    config_id     TEXT NOT NULL REFERENCES dynamic_provider_config(id) ON DELETE CASCADE,
    project_id    TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    username      TEXT NOT NULL,                               -- generated role name
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    revoked_at    INTEGER,                                     -- NULL = active
    revoke_error  TEXT                                         -- set if revocation failed
);
CREATE INDEX idx_dynamic_lease_expiry ON dynamic_lease(revoked_at, expires_at);
