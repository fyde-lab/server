-- Scripts now live in the script store (fyde-lab/store, `FYDE_STORE_URL`):
-- a user's enabled scripts name store ids, which no row here backs. The
-- `scripts` and `icons` tables stay until `fyde-store import-from-server`
-- has copied them, and a later migration drops them.
ALTER TABLE user_scripts DROP CONSTRAINT IF EXISTS user_scripts_script_id_fkey;
