-- One sample a day (UTC) of every server-wide counter `GetStats` returns,
-- for `admin.v1.AdminService/GetStatsHistory`.
CREATE TABLE IF NOT EXISTS stats_samples (
    -- Days since the Unix epoch, UTC: at most one sample a day.
    day BIGINT PRIMARY KEY,
    -- Unix seconds of when the sample was taken.
    taken_at BIGINT NOT NULL,
    user_count BIGINT NOT NULL,
    admin_count BIGINT NOT NULL,
    account_count BIGINT NOT NULL,
    open_session_count BIGINT NOT NULL,
    script_count BIGINT NOT NULL,
    public_script_count BIGINT NOT NULL,
    changelog_entry_count BIGINT NOT NULL,
    total_size BIGINT NOT NULL
);
