CREATE TABLE IF NOT EXISTS scripts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users (id),
    version INTEGER NOT NULL,
    script TEXT NOT NULL,
    last_updated INTEGER NOT NULL
);
