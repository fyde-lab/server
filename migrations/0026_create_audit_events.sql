-- Admin actions the server recorded (`admin.v1.AdminService/ListAuditEvents`):
-- every admin-only call that changes something, once it's answered.
-- `actor_user_id` doesn't reference `users`, so the trail outlives a deleted
-- admin.
CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    -- Unix seconds of when the call was answered.
    at BIGINT NOT NULL,
    actor_user_id UUID NOT NULL,
    -- e.g. "/admin.v1.AdminService/DeleteUser", or "mcp/delete_user".
    method TEXT NOT NULL,
    -- What the call targeted, NULL when there's nothing to name.
    target_id TEXT NULL,
    -- "OK", or the name of the gRPC code the call failed with.
    status_code TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_events_at ON audit_events (at DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_events_actor_at ON audit_events (actor_user_id, at DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_events_target_at ON audit_events (target_id, at DESC, id DESC);
