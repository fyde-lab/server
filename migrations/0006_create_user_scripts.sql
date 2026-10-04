CREATE TABLE IF NOT EXISTS user_scripts (
    user_id TEXT NOT NULL REFERENCES users (id),
    script_id TEXT NOT NULL REFERENCES scripts (id),
    enabled_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, script_id)
);

CREATE INDEX IF NOT EXISTS idx_user_scripts_script_id ON user_scripts (script_id);
