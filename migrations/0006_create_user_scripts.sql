CREATE TABLE IF NOT EXISTS user_scripts (
    user_id UUID NOT NULL REFERENCES users (id),
    script_id UUID NOT NULL REFERENCES scripts (id),
    enabled_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, script_id)
);

CREATE INDEX IF NOT EXISTS idx_user_scripts_script_id ON user_scripts (script_id);
