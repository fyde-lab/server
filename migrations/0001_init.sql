-- The whole schema. Timestamps are Unix seconds in `BIGINT`s.

-- Every user, with its OPAQUE registration record in place of a password
-- hash, and its own quotas. The server knows of no account nor plan (the
-- admin panel keeps both in its own database): an admin sets a user's
-- quotas with `admin.v1.AdminService/SetUserLimits`.
CREATE TABLE users (
    id UUID PRIMARY KEY,
    -- OPAQUE's credential identifier: logins match it exactly.
    username TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    -- The user's master key, wrapped client-side under a key derived from
    -- its password. Opaque to the server.
    encrypted_master_key BYTEA NOT NULL DEFAULT ''::BYTEA,
    -- Serialized opaque-ke registration record (the OPAQUE "password
    -- file"), used by the OPAQUE login exchange in place of a traditional
    -- password hash.
    opaque_record BYTEA NOT NULL DEFAULT ''::BYTEA,
    -- Total size, in bytes, of every changelog entry the user stores.
    -- Maintained by `changelog::DefaultService::record` and `prune`.
    total_size BIGINT NOT NULL DEFAULT 0,
    -- The user's preferred interface language, a BCP 47 tag given by the
    -- SDK at registration.
    language TEXT NOT NULL DEFAULT '',
    -- "admin" or "user".
    role TEXT NOT NULL DEFAULT 'user',
    -- The user's quotas, which the defaults are a newly registered user's
    -- (`users::DEFAULT_USER_LIMITS`). Scripts the user may have enabled at
    -- once:
    max_scripts BIGINT NOT NULL DEFAULT 5,
    -- Sessions (logged-in devices) the user may have open at once, admin
    -- sessions aside:
    max_sessions BIGINT NOT NULL DEFAULT 1,
    -- Bytes the user may store (`total_size`), 5 MiB:
    max_size BIGINT NOT NULL DEFAULT 5242880,
    -- At most one recovery key per user (regenerating one replaces it, and
    -- it can be deleted), letting it regain access (and its master key) if
    -- it forgets its password. The recovery key itself, a BIP39 mnemonic,
    -- never reaches the server: the client derives two independent keys
    -- from it, one proving knowledge of it at recovery and one wrapping the
    -- master key. All three columns are NULL together when no recovery key
    -- is set up. SHA-256 digest of the key the client presents at recovery:
    recovery_verifier BYTEA NULL,
    -- The master key, encrypted client-side under the other key derived
    -- from the recovery key. Opaque to the server.
    recovery_encrypted_master_key BYTEA NULL,
    -- When the current recovery key was set up.
    recovery_created_at BIGINT NULL,
    -- When the user asked to delete itself, NULL while it hasn't. A marked
    -- user can no longer sign in nor use its sessions, and
    -- `user_deletion`'s purge job deletes it with everything it holds.
    deleted_at BIGINT NULL,
    CONSTRAINT users_recovery_key_all_or_nothing CHECK (
        (recovery_verifier IS NULL) = (recovery_encrypted_master_key IS NULL)
        AND (recovery_verifier IS NULL) = (recovery_created_at IS NULL)
    )
);

-- Registration refuses a username equal to an existing one ignoring case
-- ("Alice" once "alice" exists would pass for the same person wherever
-- usernames are shown), looking it up through this.
CREATE INDEX idx_users_lower_username ON users (lower(username));

-- The purge job's listing, earliest mark first.
CREATE INDEX users_deleted_at_idx ON users (deleted_at) WHERE deleted_at IS NOT NULL;

-- Single-row table holding the server's persistent OPAQUE key material (an
-- AKE keypair plus an OPRF seed). Must stay stable across restarts: every
-- user's registration record and login exchange is computed relative to
-- it.
CREATE TABLE opaque_server_setup (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    data BYTEA NOT NULL
);

-- The images shown for other entities (e.g. a script's icon), each under
-- its own id. An icon is never updated once inserted, nor linked to who
-- created it: it's shared, immutable reference data.
CREATE TABLE icons (
    id UUID PRIMARY KEY,
    -- The encoded image, opaque to the server.
    content BYTEA NOT NULL,
    -- Hex-encoded SHA-256 digest of `content`, computed by the server, so
    -- storing the same image twice returns the existing icon.
    checksum TEXT NOT NULL UNIQUE,
    created_at BIGINT NOT NULL
);

CREATE TABLE scripts (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    -- The script's display name.
    name TEXT NOT NULL DEFAULT '',
    -- The script's own description, written by its author for display in
    -- a marketplace listing.
    description TEXT NOT NULL DEFAULT '',
    -- A one-line summary, shorter than `description`, for display where
    -- space is limited (e.g. a marketplace list row).
    short_description TEXT NOT NULL DEFAULT '',
    -- Whether the script is visible to users other than its author.
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    icon_id UUID NULL REFERENCES icons (id),
    version BIGINT NOT NULL,
    script TEXT NOT NULL,
    -- The script's declared configuration schema (see
    -- `ScriptSettings`/`ScriptParameter` in `models.rs`), stored as JSON
    -- since it's only ever read/written whole, never queried by field.
    settings TEXT NOT NULL DEFAULT '{"parameters":[]}',
    -- A hex-encoded SHA-256 digest of the script's source, computed by the
    -- server itself on create/update, never caller-supplied.
    checksum TEXT NOT NULL DEFAULT '',
    -- The script's type ("scraper" or "parser"), checked by `service.rs`.
    type TEXT NOT NULL DEFAULT 'parser',
    -- Whether the script drives the embedded browser (`fyde.browser`), so
    -- a client can start it while setting a run up.
    uses_browser BOOLEAN NOT NULL DEFAULT FALSE,
    last_updated BIGINT NOT NULL
);

CREATE INDEX idx_scripts_user_id ON scripts (user_id);

-- Supports `list_public`'s `WHERE is_public = TRUE ORDER BY last_updated DESC`.
CREATE INDEX idx_scripts_is_public_last_updated ON scripts (is_public, last_updated);

-- Sessions are soft-deleted: a session closed by a logout or revoked keeps
-- its row, with `revoked_at` set and its token's digest dropped (so it
-- authenticates nothing and the table keeps no token of a closed session).
-- Its id is never reused and stays a valid reference for rows naming the
-- session that wrote them. Rows go away only with their user.
CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id),
    name TEXT NOT NULL,
    -- A session's token authenticates as its user, so the database keeps
    -- only its digest (hex-encoded SHA-256, see `sessions::token_digest`):
    -- reading this table hands out no open session. Tokens are 256 random
    -- bits, so a plain hash is enough.
    token_digest TEXT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    -- Opened by an admin for administration (e.g. the admin panel, see
    -- `FinishLoginRequest.admin_session`): it doesn't count toward its
    -- user's session limit (`users.max_sessions`), nor its usage, and is
    -- closed when its user stops being an admin.
    admin BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at BIGINT NULL,
    CONSTRAINT sessions_revoked_have_no_token
        CHECK ((revoked_at IS NULL) = (token_digest IS NOT NULL))
);

CREATE INDEX idx_sessions_user_id ON sessions (user_id);
CREATE INDEX idx_sessions_open_user_id ON sessions (user_id) WHERE revoked_at IS NULL;

-- The changelog is a blind relay: the server stores and forwards opaque,
-- client-encrypted event bytes and never reads their contents. Entries
-- aren't chained: clients order and dedupe each session's entries by a
-- sequence number inside the encrypted content, and prune (hard-delete)
-- the ones they find dead.
CREATE TABLE changelog (
    -- Generated by the service layer (see `DefaultService::record`) and
    -- MUST always be a UUIDv7 (or another strictly time-ordered id):
    -- `list_since`/`consume_since` order and paginate entries by comparing
    -- ids, relying on id order matching insertion order. Postgres compares
    -- `UUID`s bytewise, which for a UUIDv7 is timestamp order.
    id UUID PRIMARY KEY,
    -- The authenticated user who recorded this entry, filled in by the
    -- service from the request's session.
    user_id UUID NOT NULL REFERENCES users (id),
    encrypted_content BYTEA NOT NULL,
    -- Size, in bytes, of `encrypted_content`.
    size_byte BIGINT NOT NULL DEFAULT 0,
    -- The session that recorded the entry, filled in from the request's
    -- authenticated session (never client-supplied). Sessions are
    -- soft-deleted, so the reference stays valid after a logout or a
    -- revocation.
    session_id UUID NULL REFERENCES sessions (id)
);

-- Supports listing a user's entries in id order.
CREATE INDEX idx_changelog_user_id_id ON changelog (user_id, id);

CREATE TABLE user_scripts (
    user_id UUID NOT NULL REFERENCES users (id),
    script_id UUID NOT NULL REFERENCES scripts (id),
    enabled_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, script_id)
);

CREATE INDEX idx_user_scripts_script_id ON user_scripts (script_id);

-- The client applications known to talk to this server, managed by admins
-- through `clients.v1.ClientsService`.
CREATE TABLE clients (
    -- A stable identifier, lowercase ASCII letters, digits and '-', e.g.
    -- "fyde-cli".
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    -- Where the client's source code lives, an http(s) URL.
    source_url TEXT NOT NULL,
    contact_email TEXT NOT NULL
);

-- The clients that exist today. The contact address is a placeholder until
-- an admin sets each client's real one (`SetClient`).
INSERT INTO clients (id, display_name, source_url, contact_email) VALUES
    ('fyde-android', 'Fyde for Android', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-ios', 'Fyde for iOS', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-desktop', 'Fyde for desktop', 'https://github.com/fyde-lab/application', 'contact@fyde-lab.dev'),
    ('fyde-cli', 'Fyde CLI', 'https://github.com/fyde-lab/cli', 'contact@fyde-lab.dev');

-- Reports clients generate locally after running a script, uploaded for
-- troubleshooting. Deliberately not linked to any user: no user or session
-- column. `script_id` doesn't reference `scripts` either, so a report
-- outlives the script it's about.
CREATE TABLE reports (
    id UUID PRIMARY KEY,
    -- A JSON object, as validated by the reports service, stored as sent.
    report TEXT NOT NULL,
    user_note TEXT NULL,
    device_type TEXT NOT NULL CHECK (
        device_type IN ('android', 'ios', 'desktop', 'web')
    ),
    client_id TEXT NOT NULL,
    script_id UUID NOT NULL,
    script_version BIGINT NOT NULL,
    duration_ms BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    -- The client-generated id of the script run the report is about, so a
    -- client uploading the same run's report twice (it lost the answer, or
    -- crashed before noting it uploaded) stores it once. Random, and known
    -- only to the client and here: it links a report to no user.
    run_id UUID NOT NULL
);

CREATE UNIQUE INDEX reports_run_id ON reports (run_id);

-- Admins list reports most recently uploaded first, all of them or a
-- script's (`admin.v1.AdminService/ListReports`).
CREATE INDEX reports_created_at ON reports (created_at DESC, id DESC);
CREATE INDEX reports_script_id_created_at ON reports (script_id, created_at DESC, id DESC);

-- Admin actions the server recorded (`admin.v1.AdminService/ListAuditEvents`):
-- every admin-only call that changes something, once it's answered.
-- `actor_user_id` doesn't reference `users`, so the trail outlives a deleted
-- admin.
CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    -- When the call was answered.
    at BIGINT NOT NULL,
    actor_user_id UUID NOT NULL,
    -- e.g. "/admin.v1.AdminService/DeleteUser", or "mcp/delete_user".
    method TEXT NOT NULL,
    -- What the call targeted, NULL when there's nothing to name.
    target_id TEXT NULL,
    -- "OK", or the name of the gRPC code the call failed with.
    status_code TEXT NOT NULL
);

CREATE INDEX audit_events_at ON audit_events (at DESC, id DESC);
CREATE INDEX audit_events_actor_at ON audit_events (actor_user_id, at DESC, id DESC);
CREATE INDEX audit_events_target_at ON audit_events (target_id, at DESC, id DESC);

-- One sample a day (UTC) of every server-wide counter `GetStats` returns,
-- for `admin.v1.AdminService/GetStatsHistory`.
CREATE TABLE stats_samples (
    -- Days since the Unix epoch, UTC: at most one sample a day.
    day BIGINT PRIMARY KEY,
    -- When the sample was taken.
    taken_at BIGINT NOT NULL,
    user_count BIGINT NOT NULL,
    admin_count BIGINT NOT NULL,
    open_session_count BIGINT NOT NULL,
    script_count BIGINT NOT NULL,
    public_script_count BIGINT NOT NULL,
    changelog_entry_count BIGINT NOT NULL,
    total_size BIGINT NOT NULL
);
