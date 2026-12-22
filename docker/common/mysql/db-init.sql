-- MySQL-only part of the DB bootstrap: root logs in over the Unix socket as
-- system root, without a password (the default for MariaDB; on MySQL hosts the
-- Debian/Ubuntu packages set it up like this when no password is chosen).
-- The plugin is loaded by my.cnf. Idempotent.
ALTER USER 'root'@'localhost' IDENTIFIED WITH auth_socket;
