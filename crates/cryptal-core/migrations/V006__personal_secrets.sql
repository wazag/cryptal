PRAGMA foreign_keys = OFF;

CREATE TABLE secret_new (
  id                      TEXT PRIMARY KEY,
  folder_id               TEXT NOT NULL REFERENCES folder(id) ON DELETE CASCADE,
  name                    TEXT NOT NULL,
  value_ct                BLOB NOT NULL,
  value_nonce             BLOB NOT NULL,
  comment                 TEXT,
  type                    TEXT NOT NULL DEFAULT 'shared',
  owner_identity_id       TEXT REFERENCES identity(id) ON DELETE CASCADE,
  skip_multiline_encoding INTEGER NOT NULL DEFAULT 0,
  current_version         INTEGER NOT NULL DEFAULT 1,
  created_at              INTEGER NOT NULL,
  updated_at              INTEGER NOT NULL
);
INSERT INTO secret_new
  (id, folder_id, name, value_ct, value_nonce, comment, type,
   owner_identity_id, skip_multiline_encoding, current_version, created_at, updated_at)
  SELECT id, folder_id, name, value_ct, value_nonce, comment, type,
         NULL, skip_multiline_encoding, current_version, created_at, updated_at
    FROM secret;
DROP TABLE secret;
ALTER TABLE secret_new RENAME TO secret;

CREATE UNIQUE INDEX secret_shared_unique
  ON secret (folder_id, name) WHERE type = 'shared';
CREATE UNIQUE INDEX secret_personal_unique
  ON secret (folder_id, name, owner_identity_id) WHERE type = 'personal';

PRAGMA foreign_keys = ON;
