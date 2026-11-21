-- The client-generated id of the script run a report is about, so a client
-- uploading the same run's report twice (it lost the answer, or crashed
-- before noting it uploaded) stores it once. Reports stored before have
-- none. Random, and known only to the client and here: it links a report
-- to no user.
ALTER TABLE reports ADD COLUMN run_id UUID NULL;

CREATE UNIQUE INDEX reports_run_id ON reports (run_id);
