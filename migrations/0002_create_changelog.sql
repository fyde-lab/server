-- The changelog is a blind relay: the server stores and forwards opaque,
-- client-encrypted event bytes and never reads their contents.
CREATE TABLE IF NOT EXISTS changelog (
    offset INTEGER PRIMARY KEY AUTOINCREMENT,
    encrypted_content BLOB NOT NULL
);
