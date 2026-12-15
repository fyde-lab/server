-- Every changelog entry is recorded by a session (`changelog::record` sets
-- it from the request's), so none can lack one.
ALTER TABLE changelog ALTER COLUMN session_id SET NOT NULL;
