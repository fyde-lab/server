-- When the user asked to delete its account (Unix seconds), NULL while it
-- hasn't. A marked user can no longer sign in nor use its sessions, and
-- `account_deletion`'s purge job deletes it with everything it holds.
ALTER TABLE users ADD COLUMN deleted_at BIGINT;

-- The purge job's listing, oldest first.
CREATE INDEX users_deleted_at_idx ON users (deleted_at) WHERE deleted_at IS NOT NULL;
