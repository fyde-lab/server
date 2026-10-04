CREATE TABLE IF NOT EXISTS scripts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id),
    -- The script's display name, given by the caller at creation.
    name TEXT NOT NULL DEFAULT '',
    -- The script's own description, written by its author for display in
    -- a marketplace listing.
    description TEXT NOT NULL DEFAULT '',
    -- Whether the script is visible to users other than its author.
    is_public INTEGER NOT NULL DEFAULT 0,
    -- An optional small UI icon. NULL when the caller didn't provide one.
    icon BLOB NULL,
    -- A marketplace banner/logo image, distinct from `icon`.
    logo BLOB NOT NULL DEFAULT x'',
    version INTEGER NOT NULL,
    script TEXT NOT NULL,
    -- The script's declared configuration schema (see
    -- `ScriptSettings`/`ScriptParameter` in `models.rs`), stored as JSON
    -- since it's only ever read/written whole, never queried by field.
    settings TEXT NOT NULL DEFAULT '{"parameters":[]}',
    -- A hex-encoded SHA-256 digest of the script's source, computed by the
    -- server itself on create/update, never caller-supplied.
    checksum TEXT NOT NULL DEFAULT '',
    last_updated INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scripts_user_id ON scripts (user_id);

-- Supports `list_public`'s `WHERE is_public = TRUE ORDER BY last_updated DESC`.
CREATE INDEX IF NOT EXISTS idx_scripts_is_public_last_updated ON scripts (is_public, last_updated);
