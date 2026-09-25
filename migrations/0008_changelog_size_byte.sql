-- Records the size, in bytes, of each entry's encrypted content, filled in
-- by the service on record creation (see `DefaultService::record`).
ALTER TABLE changelog ADD COLUMN size_byte INTEGER NOT NULL DEFAULT 0;
