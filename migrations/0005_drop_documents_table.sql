-- Documents no longer have their own server-side table: the server only
-- ever relays encrypted changelog events, and the SDK reconstructs
-- documents client-side from those events.
DROP TABLE documents;
