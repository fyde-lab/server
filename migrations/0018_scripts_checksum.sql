-- A hex-encoded SHA-256 digest of the script's source, computed by the
-- server itself on create/update (see ScriptsService::create/update) --
-- never caller-supplied. Empty string for rows inserted before this
-- column existed; this migration does not backfill them.
ALTER TABLE scripts ADD COLUMN checksum TEXT NOT NULL DEFAULT '';
