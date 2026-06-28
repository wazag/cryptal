-- SHA-256 prefilter column for the access_token table.
-- Storing an unsalted SHA-256 of the plaintext is safe because tokens are
-- high-entropy (256-bit CSPRNG), so the digest is not brute-forceable.
-- It is used only as an indexed lookup key; Argon2id remains the credential check.
-- Nullable so that rows minted before this migration (NULL) still authenticate
-- via the fallback scan in verify_token / verify_token_with_scopes.
ALTER TABLE access_token ADD COLUMN token_sha256 BLOB;
CREATE INDEX idx_access_token_sha256 ON access_token(token_sha256);
