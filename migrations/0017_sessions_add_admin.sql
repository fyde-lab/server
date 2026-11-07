-- Sessions opened by an admin for administration (e.g. the admin panel,
-- see `FinishLoginRequest.admin_session`). They don't count toward the
-- account's plan session limit (`plans.max_sessions`), nor its usage, and
-- are closed when their user stops being an admin. Every existing session
-- is a regular one.
ALTER TABLE sessions ADD COLUMN admin BOOLEAN NOT NULL DEFAULT FALSE;
