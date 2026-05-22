-- 1. Lookup table for identity kinds (extensible without code changes).
CREATE TABLE identity_kind (
  slug        TEXT PRIMARY KEY,
  description TEXT,
  created_at  INTEGER NOT NULL
);

-- 2. Seed defaults.
INSERT INTO identity_kind (slug, description, created_at) VALUES
  ('user',            'Human user',                (CAST(strftime('%s','now') AS INTEGER) * 1000)),
  ('service-account', 'Machine / CI / automation', (CAST(strftime('%s','now') AS INTEGER) * 1000));

-- 3. Rebuild identity with FK to identity_kind(slug). V001's identity table
--    is empty in practice (never written), so the data copy is a no-op.
CREATE TABLE identity_new (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  kind        TEXT NOT NULL REFERENCES identity_kind(slug),
  created_at  INTEGER NOT NULL
);
INSERT INTO identity_new (id, name, kind, created_at)
  SELECT id, name, kind, created_at FROM identity;
DROP TABLE identity;
ALTER TABLE identity_new RENAME TO identity;
