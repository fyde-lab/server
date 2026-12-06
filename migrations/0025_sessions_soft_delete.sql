-- Sessions are soft-deleted: a session closed by a logout or revoked keeps
-- its row, with `revoked_at` set and its token's digest dropped (so it
-- authenticates nothing and the table keeps no token of a closed session).
-- Its id is never reused and stays a valid reference for rows naming the
-- session that wrote them. Rows go away only with their user.
ALTER TABLE sessions ADD COLUMN revoked_at BIGINT;
ALTER TABLE sessions ALTER COLUMN token_digest DROP NOT NULL;
ALTER TABLE sessions ADD CONSTRAINT sessions_revoked_have_no_token
    CHECK ((revoked_at IS NULL) = (token_digest IS NOT NULL));
CREATE INDEX IF NOT EXISTS idx_sessions_open_user_id ON sessions (user_id)
    WHERE revoked_at IS NULL;
