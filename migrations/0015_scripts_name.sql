-- The script's display name, given by the caller at creation (see
-- `ScriptsService::create`).
ALTER TABLE scripts ADD COLUMN name TEXT NOT NULL DEFAULT '';
