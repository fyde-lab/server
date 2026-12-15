-- `scripts.settings` defaults to the shape `ScriptSettings` serializes to
-- (parameters keyed by machine name, and the allowed domains), the only one
-- it reads.
ALTER TABLE scripts ALTER COLUMN settings SET DEFAULT '{"parameters":{},"allowed_domains":[]}';
