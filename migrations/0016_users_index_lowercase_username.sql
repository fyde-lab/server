-- Registration refuses a username equal to an existing one ignoring case
-- ("Alice" once "alice" exists: an impersonation in the admin listings and
-- anywhere else usernames are shown). Logins still match the exact username,
-- which is OPAQUE's credential identifier. Not UNIQUE: rows registered before
-- this check may already differ only by case, and must not stop the server
-- from starting.
CREATE INDEX IF NOT EXISTS idx_users_lower_username ON users (lower(username));
