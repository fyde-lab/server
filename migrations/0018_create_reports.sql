-- Reports clients generate locally after running a script, uploaded for
-- troubleshooting. Deliberately not linked to any user: no user, account or
-- session column. `script_id` doesn't reference `scripts` either, so a
-- report outlives the script it's about.
CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY,
    -- A JSON object, as validated by the reports service, stored as sent.
    report TEXT NOT NULL,
    user_note TEXT NULL,
    device_type TEXT NOT NULL CHECK (
        device_type IN ('android', 'ios', 'desktop', 'web')
    ),
    client_id TEXT NOT NULL,
    script_id UUID NOT NULL,
    script_version BIGINT NOT NULL,
    duration_ms BIGINT NOT NULL,
    created_at BIGINT NOT NULL
);
