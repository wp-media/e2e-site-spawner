#!/bin/sh
# e2sp e2e container entrypoint (web-server agnostic).
#
# Starts MariaDB, every installed PHP-FPM version and the web server (via the
# image's start-web hook), waits until each is ready, then `exec "$@"`.
# No service manager: daemons are plain background processes. The image runs
# this script under tini (PID 1), which reaps them and forwards signals.
#
# Env: E2SP_E2E_TIMEOUT  seconds to wait for each service (positive integer,
#                        default 30).
set -eu

LIB_DIR=/usr/local/lib/e2sp-e2e
TIMEOUT="${E2SP_E2E_TIMEOUT:-30}"
DB_SOCKET=/run/mysqld/mysqld.sock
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

# start_mariadb — start mariadbd as `mysql`, wait for its socket, then apply
# the idempotent DB bootstrap (e2sp's `wordpress` user).
start_mariadb() {
    install -d -o mysql -g mysql -m 0755 /run/mysqld
    mariadbd --user=mysql >"$LOG_DIR/mariadb.log" 2>&1 &
    wait_for_socket "$DB_SOCKET" "MariaDB (log: $LOG_DIR/mariadb.log)" "$!"
    mariadb --protocol=socket -uroot <"$LIB_DIR/db-init.sql" || die "DB bootstrap failed"
    log "MariaDB ready"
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

[ "$(id -u)" -eq 0 ] || die "must run as root (the stack and e2sp need it)"
check_timeout
install -d -m 0755 "$LOG_DIR"
start_mariadb
start_php_fpm
start_web
exec "$@"
