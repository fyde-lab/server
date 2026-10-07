-- The marketplace banner/logo image is no longer part of a script; it has
-- been replaced by `allowed_domains` inside the `settings` column's JSON
-- (see `ScriptSettings` in `models.rs`).
ALTER TABLE scripts DROP COLUMN logo;
