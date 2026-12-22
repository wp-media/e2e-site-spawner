#!/bin/sh
# e2sp e2e container entrypoint (web-server agnostic).
#
# Starts the image's database server (MariaDB or MySQL), every installed
# PHP-FPM version, the web server (via the image's start-web hook) and, in an
# ACME=pebble image, the ACME test server (start-acme hook), waits until each
# is ready, then `exec "$@"`.
# No service manager: daemons are plain background processes. The image runs
# this script under tini (PID 1), which reaps them and forwards signals.
#
# Env: E2SP_E2E_TIMEOUT  seconds to wait for each service (positive integer,
#                        default 30).
#      E2SP_E2E_DB       database server installed in the image: `mariadb` or
#                        `mysql`. Set by the Dockerfile, not a runtime choice.
#      E2SP_E2E_ACME     acme.sh installed in the image: `fake` or `pebble`
#                        (the real one). Also set by the Dockerfile.
set -eu

LIB_DIR=/usr/local/lib/e2sp-e2e
TIMEOUT="${E2SP_E2E_TIMEOUT:-30}"
LOG_DIR=/var/log/e2sp-e2e

# log MSG... — progress line on stderr (stdout belongs to the command).
log() { printf '[e2sp-e2e] %s\n' "$*" >&2; }

# die MSG... — log and abort the container start.
die() { log "ERROR: $*"; exit 1; }

# check_timeout — abort unless $TIMEOUT is a positive integer (1-3600).
check_timeout() {
    case "$TIMEOUT" in
        '' | *[!0-9]* | 0*) die "E2SP_E2E_TIMEOUT must be a positive integer, got '$TIMEOUT'" ;;
    esac
    [ "$TIMEOUT" -le 3600 ] || die "E2SP_E2E_TIMEOUT must be at most 3600, got '$TIMEOUT'"
}

# wait_for_socket PATH NAME [PID] — poll until PATH is a Unix socket; fail
# after $TIMEOUT s, or at once if the background process PID has exited.
wait_for_socket() {
    i=0
    while [ ! -S "$1" ]; do
        if [ -n "${3:-}" ] && ! kill -0 "$3" 2>/dev/null; then
            die "$2 exited before creating $1"
        fi
        i=$((i + 1))
        [ "$i" -le "$((TIMEOUT * 10))" ] || die "$2 did not create $1 within ${TIMEOUT}s"
        sleep 0.1
    done
}

# db_die MSG — abort like die, after showing the end of the database log (with
# `docker run --rm` the log file is gone with the container).
db_die() {
    log "last lines of $db_log:"
    tail -n 20 "$db_log" >&2 || true
    die "$1 (log: $db_log)"
}

# db_client ARG... — the server's client as MySQL root over the Unix socket.
db_client() { "$client" --protocol=socket --connect-timeout=5 -uroot "$@"; }

# wait_for_db PID — poll until a client can log in and query; fail after
# $TIMEOUT s, or at once if the server process PID has exited. The socket file
# alone proves nothing: the server creates it before it accepts logins.
wait_for_db() {
    deadline=$(($(date +%s) + TIMEOUT))
    until db_error=$(db_client -e 'SELECT 1' 2>&1 >/dev/null); do
        kill -0 "$1" 2>/dev/null || db_die "$daemon exited during startup"
        [ "$(date +%s)" -lt "$deadline" ] \
            || db_die "$daemon accepts no client within ${TIMEOUT}s: $db_error"
        sleep 0.1
    done
}

# start_db — start the image's database server as `mysql`, wait until it
# answers, then apply its idempotent bootstrap files, all of which must exist.
# Files of a previous run (`docker stop` + `start`) are removed first: a stale
# socket or lock file must not count as, or block, the new server.
start_db() {
    case "${E2SP_E2E_DB:-}" in
        mariadb) daemon=mariadbd client=mariadb init_files=db-init.sql ;;
        mysql) daemon=/usr/libexec/mysqld client=mysql init_files="db-init.sql db-init-mysql.sql" ;;
        *) die "E2SP_E2E_DB must be 'mariadb' or 'mysql', got '${E2SP_E2E_DB:-}'" ;;
    esac
    db_log="$LOG_DIR/$E2SP_E2E_DB.log"
    install -d -o mysql -g mysql -m 0755 /run/mysqld
    rm -f /run/mysqld/*
    "$daemon" --user=mysql >"$db_log" 2>&1 &
    wait_for_db "$!"
    for sql in $init_files; do
        db_client <"$LIB_DIR/$sql" || db_die "DB bootstrap failed: $sql"
    done
    db_version=$(db_client -N -e 'SELECT VERSION()') || db_die "cannot query $daemon"
    log "$E2SP_E2E_DB $db_version ready"
}

# start_php_fpm — start every installed php-fpmX.Y (Debian layout); each pool
# listens on /run/php/phpX.Y-fpm.sock, which is what e2sp discovers.
start_php_fpm() {
    install -d -m 0755 /run/php
    found=0
    for bin in /usr/sbin/php-fpm[0-9]*; do
        [ -x "$bin" ] || continue
        version="${bin#/usr/sbin/php-fpm}"
        "$bin" --daemonize || die "php-fpm$version failed to start"
        wait_for_socket "/run/php/php$version-fpm.sock" "php-fpm$version"
        found=$((found + 1))
        log "PHP-FPM $version ready"
    done
    [ "$found" -gt 0 ] || die "no PHP-FPM installed"
}

# start_web — run the image's web-server hook; it must return 0 only once the
# server is up (contract shared by every web-server flavour).
start_web() {
    [ -x "$LIB_DIR/start-web" ] || die "missing $LIB_DIR/start-web"
    "$LIB_DIR/start-web" || die "web server failed to start"
}

# start_acme — run the ACME hook of an ACME=pebble image (contract: 0 only once
# acme.sh can reach Pebble and no real CA); the fake needs no server.
start_acme() {
    case "${E2SP_E2E_ACME:-}" in
        fake) ;;
        pebble) "$LIB_DIR/pebble/start-acme" || die "ACME test server failed to start" ;;
        *) die "E2SP_E2E_ACME must be 'fake' or 'pebble', got '${E2SP_E2E_ACME:-}'" ;;
    esac
}

[ "$(id -u)" -eq 0 ] || die "must run as root (the stack and e2sp need it)"
check_timeout
install -d -m 0755 "$LOG_DIR"
start_db
start_php_fpm
start_web
start_acme
exec "$@"
