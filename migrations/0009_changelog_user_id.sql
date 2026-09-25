-- Records the id of the authenticated user who recorded each entry, filled
-- in by the service from the request's session (see `DefaultService::record`).
ALTER TABLE changelog ADD COLUMN user_id TEXT NOT NULL DEFAULT '';
