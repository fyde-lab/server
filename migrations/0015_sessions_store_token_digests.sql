-- A session's token authenticates as its user, so the database keeps only its
-- digest (hex-encoded SHA-256, see `sessions::token_digest`): reading this
-- table no longer hands out every open session. Tokens are 256 random bits,
-- so a plain hash is enough. Existing tokens are hashed in place, so open
-- sessions stay valid.
ALTER TABLE sessions RENAME COLUMN token TO token_digest;
UPDATE sessions SET token_digest = encode(sha256(convert_to(token_digest, 'UTF8')), 'hex');
