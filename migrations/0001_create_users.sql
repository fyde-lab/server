CREATE TABLE IF NOT EXISTS plans (
    -- A stable, human-readable identifier, e.g. "free", "basic".
    id TEXT PRIMARY KEY,
    -- Upper bound on the number of users an account on this plan may have.
    max_users BIGINT NOT NULL,
    -- Upper bound on the number of scripts an account on this plan may have
    -- enabled at once, across all of its users.
    max_scripts BIGINT NOT NULL,
    -- Upper bound on the number of sessions (logged-in devices) an account
    -- on this plan may have open at once, across all of its users.
    max_sessions BIGINT NOT NULL,
    -- Upper bound, in bytes, on an account's `total_size`.
    max_size BIGINT NOT NULL
);

-- `BIGINT` literals, since plain integer arithmetic is 32-bit and the admin
-- plan's 10 GiB would overflow it.
INSERT INTO plans (id, max_users, max_scripts, max_sessions, max_size) VALUES
    ('free', 1, 5, 1, 5::BIGINT * 1024 * 1024),
    ('basic', 1, 20, 3, 100::BIGINT * 1024 * 1024),
    ('admin', 1, 200, 3, 10::BIGINT * 1024 * 1024 * 1024);

CREATE TABLE IF NOT EXISTS accounts (
    id UUID PRIMARY KEY,
    -- Total size, in bytes, of everything stored by this account's users.
    -- Maintained by `accounts::AccountsService::reserve_size`.
    total_size BIGINT NOT NULL DEFAULT 0,
    -- The account's subscription plan, bounding its quotas.
    plan_id TEXT NOT NULL REFERENCES plans (id),
    created_at BIGINT NOT NULL,
    -- The user owning this account. Deliberately not a FOREIGN KEY: it and
    -- `users.account_id` reference each other, and both are NOT NULL, so
    -- no insertion order could satisfy both constraints across the two
    -- separate inserts registration performs. `users.account_id` carries
    -- the enforced side of the relationship.
    principal_user_id UUID NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    -- Per-account data-encryption-key, wrapped under a key derived from the
    -- user's password. Opaque to the server.
    encrypted_master_key BYTEA NOT NULL DEFAULT ''::BYTEA,
    -- Serialized opaque-ke registration record (the OPAQUE "password
    -- file"), used by the OPAQUE login exchange in place of a traditional
    -- password hash.
    opaque_record BYTEA NOT NULL DEFAULT ''::BYTEA,
    -- Total size, in bytes, of every changelog entry this user has ever
    -- recorded. Maintained by `changelog::DefaultService::record`.
    total_size BIGINT NOT NULL DEFAULT 0,
    -- The user's preferred interface language, given by the SDK at account
    -- creation.
    language TEXT NOT NULL DEFAULT '',
    -- The account this user belongs to. Every user has exactly one.
    account_id UUID NOT NULL REFERENCES accounts (id)
);

CREATE INDEX IF NOT EXISTS idx_users_account_id ON users (account_id);
