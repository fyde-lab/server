-- The user's preferred interface language, given by the SDK at account
-- creation (see `UsersService::finish_registration`).
ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT '';
