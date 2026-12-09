-- Idempotent DB bootstrap for the e2sp e2e container (run as root over the socket).
-- e2sp grants each `wp_<site>` database to this user but never creates it, so
-- a QA host must provide it; credentials mirror DB_USER / DB_PASSWORD in
-- src/constants.rs (test-only, not a secret).
CREATE USER IF NOT EXISTS 'wordpress'@'localhost' IDENTIFIED BY 'pleaseadvise';
