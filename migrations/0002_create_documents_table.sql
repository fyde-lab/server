CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    content BLOB NOT NULL,
    dek BLOB NOT NULL,
    metadatas BLOB NOT NULL
);
