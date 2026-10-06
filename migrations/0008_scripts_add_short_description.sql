-- A one-line summary of the script, shorter than `description`, for
-- display where space is limited (e.g. a marketplace list row). Rows
-- inserted before this column existed default to empty, same as
-- `description`.
ALTER TABLE scripts ADD COLUMN short_description TEXT NOT NULL DEFAULT '';
