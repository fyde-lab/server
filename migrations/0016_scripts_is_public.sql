-- Whether the script is visible to users other than its author, given by
-- the caller at creation (see `ScriptsService::create`).
ALTER TABLE scripts ADD COLUMN is_public INTEGER NOT NULL DEFAULT 0;
