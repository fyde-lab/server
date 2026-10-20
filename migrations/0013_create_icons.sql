-- The images shown for other entities (e.g. a script's icon), each under
-- its own id. An icon is never updated once inserted.
CREATE TABLE IF NOT EXISTS icons (
    id UUID PRIMARY KEY,
    -- The encoded image, opaque to the server.
    content BYTEA NOT NULL,
    -- Hex-encoded SHA-256 digest of `content`, computed by the server, so
    -- storing the same image twice returns the existing icon.
    checksum TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL
);

-- A script now points at its icon rather than embedding it.
ALTER TABLE scripts ADD COLUMN icon_id UUID NULL REFERENCES icons (id);

-- Move every embedded icon into `icons`, once per distinct image, and point
-- each script at it.
INSERT INTO icons (id, content, checksum, created_at)
SELECT gen_random_uuid(), icon, checksum, created_at
FROM (
    SELECT DISTINCT ON (encode(sha256(icon), 'hex'))
        icon,
        encode(sha256(icon), 'hex') AS checksum,
        last_updated AS created_at
    FROM scripts
    WHERE icon IS NOT NULL AND length(icon) > 0
    ORDER BY encode(sha256(icon), 'hex'), last_updated
) AS distinct_icons;

UPDATE scripts SET icon_id = icons.id
FROM icons
WHERE scripts.icon IS NOT NULL AND icons.checksum = encode(sha256(scripts.icon), 'hex');

ALTER TABLE scripts DROP COLUMN icon;
