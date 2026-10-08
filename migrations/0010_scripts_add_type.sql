-- A script's type (e.g. "parser"), currently the only value `service.rs`
-- accepts. Rows inserted before this column existed default to 'parser',
-- the only kind of script that existed until now.
ALTER TABLE scripts ADD COLUMN type TEXT NOT NULL DEFAULT 'parser';
