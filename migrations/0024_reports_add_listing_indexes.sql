-- Admins list reports most recently uploaded first, all of them or a
-- script's (`admin.v1.AdminService/ListReports`).
CREATE INDEX IF NOT EXISTS reports_created_at ON reports (created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS reports_script_id_created_at ON reports (script_id, created_at DESC, id DESC);
