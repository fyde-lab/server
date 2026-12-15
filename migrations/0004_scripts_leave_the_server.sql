-- Scripts live in the script store (fyde-lab/store), which clients list and
-- fetch from directly: the server knows nothing of them any more. Which
-- scripts a user installed travels in its encrypted changelog only, so
-- `user_scripts` and the script quota go, and so do the script counters of
-- the stats history.
--
-- The `scripts` and `icons` tables stay, unread, until
-- `fyde-store import-from-server` has copied them into the store; a later
-- migration drops them.
DROP TABLE user_scripts;
ALTER TABLE users DROP COLUMN max_scripts;
ALTER TABLE stats_samples DROP COLUMN script_count, DROP COLUMN public_script_count;
-- Unread, they must not keep a user from being deleted.
ALTER TABLE scripts DROP CONSTRAINT IF EXISTS scripts_user_id_fkey;
