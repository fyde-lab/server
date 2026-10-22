-- At most one recovery key per user (regenerating one replaces it, and it
-- can be deleted), letting them regain access to their account (and its
-- master key) if they forget their password. The recovery key itself, a
-- BIP39 mnemonic, never reaches the server: the client derives two
-- independent keys from it, one proving knowledge of it at recovery and one
-- wrapping the master key. All three columns are NULL together when no
-- recovery key is set up.
ALTER TABLE users
    -- SHA-256 digest of the key the client presents at recovery.
    ADD COLUMN recovery_verifier BYTEA NULL,
    -- The master key, encrypted client-side under the other key derived from
    -- the recovery key. Opaque to the server.
    ADD COLUMN recovery_encrypted_master_key BYTEA NULL,
    -- When the current recovery key was set up, in Unix seconds.
    ADD COLUMN recovery_created_at BIGINT NULL,
    ADD CONSTRAINT users_recovery_key_all_or_nothing CHECK (
        (recovery_verifier IS NULL) = (recovery_encrypted_master_key IS NULL)
        AND (recovery_verifier IS NULL) = (recovery_created_at IS NULL)
    );
