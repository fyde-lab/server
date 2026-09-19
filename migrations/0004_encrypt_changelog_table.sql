-- The changelog is now a blind relay: the server stores and forwards
-- opaque, client-encrypted event bytes and never reads document_id/
-- event_type/created_at itself.
DROP TABLE changelog;

CREATE TABLE changelog (
    offset INTEGER PRIMARY KEY AUTOINCREMENT,
    encrypted_content BLOB NOT NULL
);
