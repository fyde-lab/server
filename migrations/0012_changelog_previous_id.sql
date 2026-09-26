-- Records the id of the entry immediately preceding each one for the same
-- user, filled in by the service from
-- `ChangelogStorage::latest_id_for_user` (see `DefaultService::record`).
-- NULL for the first entry a user ever records, and for rows inserted
-- before this column existed.
ALTER TABLE changelog ADD COLUMN previous_id TEXT NULL;
