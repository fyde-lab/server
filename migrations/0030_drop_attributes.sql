-- The server no longer holds attribute definitions: they live entirely
-- client-side, the defaults compiled into fyde-sdk and each user's own
-- recorded as client-encrypted changelog entries. Its indexes go with it.
DROP TABLE IF EXISTS attributes;
