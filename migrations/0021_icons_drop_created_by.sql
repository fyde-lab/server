-- Icons are no longer linked to the admin who created them: nothing reads
-- the creator back, and an icon is shared, immutable reference data.
ALTER TABLE icons DROP COLUMN created_by;
