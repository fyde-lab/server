-- Entries are no longer chained by the server: clients order each writer's
-- events by a sequence number inside the encrypted content, and entries can
-- be pruned (hard-deleted) once a client finds them dead, which a chain
-- would forbid.
ALTER TABLE changelog DROP COLUMN IF EXISTS previous_id;
