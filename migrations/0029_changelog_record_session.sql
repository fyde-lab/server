-- Entries are no longer chained by the server: clients order each
-- session's events by a sequence number inside the encrypted content, and
-- entries can be pruned (hard-deleted) once a client finds them dead, which a
-- chain would forbid.
ALTER TABLE changelog DROP COLUMN IF EXISTS previous_id;

-- The session that recorded each entry, filled in from the request's
-- authenticated session (never client-supplied). Clients order and dedupe
-- entries per recording session, by the sequence number inside the
-- encrypted content. Sessions are soft-deleted, so the reference stays
-- valid after a logout or a revocation. Entries recorded before this column
-- have none; no client reads them back (their payload format is gone too).
ALTER TABLE changelog ADD COLUMN session_id UUID REFERENCES sessions (id);
