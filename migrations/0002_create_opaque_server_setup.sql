-- Single-row table holding the server's persistent OPAQUE key material
-- (an AKE keypair plus an OPRF seed). Must stay stable across restarts:
-- every account's registration record and login exchange is computed
-- relative to it.
CREATE TABLE IF NOT EXISTS opaque_server_setup (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data BYTEA NOT NULL
);
