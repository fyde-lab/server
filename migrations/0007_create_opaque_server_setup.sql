CREATE TABLE IF NOT EXISTS opaque_server_setup (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data BLOB NOT NULL
);
