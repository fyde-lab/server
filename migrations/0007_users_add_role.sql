-- The user's role, "admin" or "user". The very first account ever
-- registered is promoted to "admin" by `UsersService::finish_registration`;
-- every account after that defaults to "user". Rows inserted before this
-- column existed default to "user" too.
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
