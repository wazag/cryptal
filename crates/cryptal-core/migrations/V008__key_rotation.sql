CREATE TABLE key_rotation (
    kind            TEXT PRIMARY KEY,   -- 'kms' | 'root'
    last_rotated_at INTEGER NOT NULL,   -- unix ms
    rotation_count  INTEGER NOT NULL DEFAULT 0
);
