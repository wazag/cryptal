ALTER TABLE environment ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE environment ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE folder      ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;

UPDATE environment
   SET created_at = (CAST(strftime('%s','now') AS INTEGER) * 1000),
       updated_at = (CAST(strftime('%s','now') AS INTEGER) * 1000)
 WHERE created_at = 0;

UPDATE folder SET updated_at = created_at WHERE updated_at = 0;
