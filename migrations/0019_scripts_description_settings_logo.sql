-- The script's own description, written by its author for display in a
-- marketplace listing. Empty string for rows inserted before this column
-- existed.
ALTER TABLE scripts ADD COLUMN description TEXT NOT NULL DEFAULT '';

-- A marketplace banner/logo image, distinct from `icon` (the script's
-- small UI icon). Empty blob for rows inserted before this column existed,
-- and for scripts without one.
ALTER TABLE scripts ADD COLUMN logo BLOB NOT NULL DEFAULT x'';

-- The script's declared configuration schema (see
-- `ScriptSettings`/`ScriptParameter` in `models.rs`), stored as JSON since
-- it's only ever read/written whole, never queried by field. Defaults to
-- an empty parameter list for rows inserted before this column existed.
ALTER TABLE scripts ADD COLUMN settings TEXT NOT NULL DEFAULT '{"parameters":[]}';
