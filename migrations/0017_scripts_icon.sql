-- An optional icon for the script, given by the caller at creation. NULL
-- when the caller didn't provide one, and for rows inserted before this
-- column existed.
ALTER TABLE scripts ADD COLUMN icon BLOB NULL;
