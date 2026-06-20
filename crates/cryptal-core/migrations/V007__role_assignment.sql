CREATE TABLE role_assignment (
  id          TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identity(id) ON DELETE CASCADE,
  project_id  TEXT REFERENCES project(id) ON DELETE CASCADE,
  role        TEXT NOT NULL CHECK (role IN ('owner','admin','member','viewer')),
  created_at  INTEGER NOT NULL
);

-- SQLite treats NULL as distinct in multi-column UNIQUE constraints, so we
-- cannot use UNIQUE(identity_id, project_id, role) to cover both project-scoped
-- and instance-scoped (project_id IS NULL) rows. Two partial unique indexes
-- enforce the correct semantics instead.
CREATE UNIQUE INDEX role_assignment_project_unique
  ON role_assignment(identity_id, project_id, role)
  WHERE project_id IS NOT NULL;

CREATE UNIQUE INDEX role_assignment_instance_unique
  ON role_assignment(identity_id, role)
  WHERE project_id IS NULL;

CREATE INDEX role_assignment_identity ON role_assignment(identity_id);

-- Bootstrap: every identity that exists at migration time becomes an instance
-- owner (project_id NULL). This preserves the pre-RBAC behaviour where all
-- tokens had full access (owner ceiling ∩ token scope = token scope).
-- New identities created AFTER this migration start with no role and must be
-- explicitly assigned via the members API.
--
-- We use lower(hex(randomblob(16))) for the id (a random hex string) because
-- SQLite migrations cannot call Rust's ULID generator.
-- Timestamps are in milliseconds (the codebase convention: now_ms() =
-- SystemTime::as_millis(); see storage/mod.rs). We use
-- CAST(strftime('%s','now') AS INTEGER) * 1000 to match the same convention
-- (same expression used in V004__identity_kind.sql).
INSERT INTO role_assignment (id, identity_id, project_id, role, created_at)
SELECT
  lower(hex(randomblob(16))),
  id,
  NULL,
  'owner',
  (CAST(strftime('%s', 'now') AS INTEGER) * 1000)
FROM identity;
