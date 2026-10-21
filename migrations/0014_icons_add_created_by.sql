-- The user who created each icon, taken from the session of the
-- `CreateIcon` call. Null for icons created before this column existed, and
-- for icons whose creator's account was since deleted: an icon outlives its
-- creator, as other users' scripts may still point at it.
ALTER TABLE icons ADD COLUMN created_by UUID NULL REFERENCES users (id) ON DELETE SET NULL;
