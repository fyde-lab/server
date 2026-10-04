CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    -- Per-account data-encryption-key, wrapped under a key derived from the
    -- user's password. Opaque to the server.
    encrypted_master_key BLOB NOT NULL DEFAULT x'',
    -- Serialized opaque-ke registration record (the OPAQUE "password
    -- file"), used by the OPAQUE login exchange in place of a traditional
    -- password hash.
    opaque_record BLOB NOT NULL DEFAULT x'',
    -- Total size, in bytes, of every changelog entry this user has ever
    -- recorded. Maintained by `changelog::DefaultService::record`.
    total_size INTEGER NOT NULL DEFAULT 0,
    -- The user's preferred interface language, given by the SDK at account
    -- creation.
    language TEXT NOT NULL DEFAULT ''
);
