ALTER TABLE users ADD COLUMN opaque_record BLOB NOT NULL DEFAULT x'';
ALTER TABLE users DROP COLUMN password_hash;
