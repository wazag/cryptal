PRAGMA foreign_keys = ON;

CREATE TABLE project (
  id           TEXT PRIMARY KEY,
  slug         TEXT UNIQUE NOT NULL,
  name         TEXT NOT NULL,
  dek_wrapped  BLOB NOT NULL,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE environment (
  id             TEXT PRIMARY KEY,
  project_id     TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug           TEXT NOT NULL,
  name           TEXT NOT NULL,
  position       INTEGER NOT NULL,
  UNIQUE(project_id, slug)
);

CREATE TABLE folder (
  id             TEXT PRIMARY KEY,
  environment_id TEXT NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
  parent_id      TEXT REFERENCES folder(id) ON DELETE CASCADE,
  name           TEXT NOT NULL,
  path           TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  UNIQUE(environment_id, path)
);

CREATE TABLE secret (
  id                      TEXT PRIMARY KEY,
  folder_id               TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  value_ct                BLOB NOT NULL,
  value_nonce             BLOB NOT NULL,
  comment                 TEXT,
  type                    TEXT NOT NULL DEFAULT 'shared',
  skip_multiline_encoding INTEGER NOT NULL DEFAULT 0,
  current_version         INTEGER NOT NULL DEFAULT 1,
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL,
  UNIQUE(folder_id, name, type)
);

CREATE TABLE secret_version (
  id          TEXT PRIMARY KEY,
  secret_id   TEXT NOT NULL REFERENCES secret(id) ON DELETE CASCADE,
  version     INTEGER NOT NULL,
  value_ct    BLOB NOT NULL,
  value_nonce BLOB NOT NULL,
  comment     TEXT,
  actor_id    TEXT,
  created_at  INTEGER NOT NULL,
  UNIQUE(secret_id, version)
);

CREATE TABLE tag (
  id         TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  slug       TEXT NOT NULL,
  color      TEXT,
  UNIQUE(project_id, slug)
);
CREATE TABLE secret_tag (
  secret_id TEXT NOT NULL REFERENCES secret(id) ON DELETE CASCADE,
  tag_id    TEXT NOT NULL REFERENCES tag(id) ON DELETE CASCADE,
  PRIMARY KEY(secret_id, tag_id)
);

CREATE TABLE folder_import (
  id            TEXT PRIMARY KEY,
  folder_id     TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  source_env_id TEXT NOT NULL REFERENCES environment(id) ON DELETE CASCADE,
  source_path   TEXT NOT NULL,
  position      INTEGER NOT NULL
);

CREATE TABLE identity (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  kind       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE access_token (
  id           TEXT PRIMARY KEY,
  identity_id  TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  token_hash   BLOB NOT NULL UNIQUE,
  scope        TEXT NOT NULL,
  expires_at   INTEGER,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE audit_log (
  id             TEXT PRIMARY KEY,
  ts             INTEGER NOT NULL,
  actor_id       TEXT,
  action         TEXT NOT NULL,
  project_id     TEXT,
  environment_id TEXT,
  resource_path  TEXT,
  metadata_json  TEXT
);
CREATE INDEX audit_ts ON audit_log(ts);
CREATE INDEX audit_project_ts ON audit_log(project_id, ts);

CREATE TABLE kms_key (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  key_wrapped BLOB NOT NULL,
  created_at  INTEGER NOT NULL
);
