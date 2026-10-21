-- The images shown for other entities (e.g. a script's icon), each under
-- its own id. An icon is never updated once inserted.
CREATE TABLE IF NOT EXISTS icons (
    id UUID PRIMARY KEY,
    -- The encoded image, opaque to the server.
    content BYTEA NOT NULL,
    -- Hex-encoded SHA-256 digest of `content`, computed by the server, so
    -- storing the same image twice returns the existing icon.
    checksum TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    -- The user whose `CreateIcon` call stored the icon, taken from their
    -- session.
    created_by UUID NOT NULL REFERENCES users (id)
);

-- A script now points at its icon rather than embedding it. Embedded icons
-- are dropped, not migrated: publishing a script again sets its icon.
ALTER TABLE scripts DROP COLUMN icon;
ALTER TABLE scripts ADD COLUMN icon_id UUID NULL REFERENCES icons (id);
