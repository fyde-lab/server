-- Whether the script drives the embedded browser (`fyde.browser`), so a
-- client can start it while setting a run up. Rows inserted before this
-- column existed default to false: a client still starts the browser
-- lazily, on the script's first `fyde.browser` call.
ALTER TABLE scripts ADD COLUMN uses_browser BOOLEAN NOT NULL DEFAULT FALSE;
