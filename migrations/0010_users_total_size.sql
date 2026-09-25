-- Tracks the total size, in bytes, of every changelog entry a user has
-- recorded. `0` at account creation, and incremented by
-- `changelog::DefaultService::record` as new entries come in (see
-- `UsersStorage::add_to_total_size`).
ALTER TABLE users ADD COLUMN total_size INTEGER NOT NULL DEFAULT 0;
