-- no-transaction
--
-- Runs outside sqlx's implicit transaction because rebuilding `users` (to
-- add a NOT NULL foreign key column, which `ALTER TABLE ADD COLUMN` can't
-- do) requires foreign key enforcement to be switched off, and
-- `PRAGMA foreign_keys` is a no-op inside a transaction. The rebuild itself
-- is still atomic: everything between BEGIN and COMMIT below. See
-- https://www.sqlite.org/lang_altertable.html#otheralter.
PRAGMA foreign_keys = OFF;

BEGIN;

CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    -- Total size, in bytes, of everything stored by this account's users.
    total_size INTEGER NOT NULL DEFAULT 0,
    -- Upper bound on `total_size`, in bytes. NULL when the account has no
    -- limit.
    max_size INTEGER NULL,
    -- The account's subscription plan, e.g. "free".
    plan TEXT NOT NULL DEFAULT 'free',
    created_at INTEGER NOT NULL,
    -- The user owning this account. Deliberately not a FOREIGN KEY: it and
    -- `users.account_id` reference each other, and both are NOT NULL, so
    -- no insertion order could satisfy both constraints across the two
    -- separate (autocommit) inserts registration performs. `users.account_id`
    -- carries the enforced side of the relationship.
    principal_user_id TEXT NOT NULL
);

-- Every user registered before accounts existed gets an account of its own,
-- reusing the user's id as the account id and carrying over its
-- `total_size`.
INSERT INTO accounts (id, total_size, max_size, plan, created_at, principal_user_id)
SELECT id, total_size, NULL, 'free', created_at, id FROM users;

CREATE TABLE users_new (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    encrypted_master_key BLOB NOT NULL DEFAULT x'',
    opaque_record BLOB NOT NULL DEFAULT x'',
    total_size INTEGER NOT NULL DEFAULT 0,
    language TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'user',
    -- The account this user belongs to. Every user has exactly one.
    account_id TEXT NOT NULL REFERENCES accounts (id)
);

INSERT INTO users_new (id, username, created_at, encrypted_master_key, opaque_record, total_size, language, role, account_id)
SELECT id, username, created_at, encrypted_master_key, opaque_record, total_size, language, role, id FROM users;

DROP TABLE users;

ALTER TABLE users_new RENAME TO users;

CREATE INDEX IF NOT EXISTS idx_users_account_id ON users (account_id);

COMMIT;

PRAGMA foreign_keys = ON;
