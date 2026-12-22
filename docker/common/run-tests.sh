#!/usr/bin/env bash
# Runs e2sp's system-dependent (`#[ignore]`d) tests as root inside the e2e
# container. Test binaries are built OUTSIDE the container and mounted at the
# same absolute path (integration tests embed CARGO_BIN_EXE_e2sp at compile time).
#
# Usage: see usage() below (or run with --help).
set -euo pipefail

readonly FIXTURE_SITE="qa-fixture.e2sp.test"
readonly FIXTURE_DB="wp_qa_fixture_e2sp_test" # e2sp's create_db_name(FIXTURE_SITE)
readonly SITES_ROOT="/var/www/html"
readonly CONF_D="/etc/nginx/conf.d"

# Tests of the Pebble leg, one name per line (in ACME=pebble images only).
readonly PEBBLE_TESTS="/usr/local/lib/e2sp-e2e/pebble/tests.txt"

# Splits and counts the tests for --shard (in the image only).
readonly SHARDS="/usr/local/lib/e2sp-e2e/shards.sh"
# Its report; docker/run-shards.sh copies it out of the container.
readonly SHARD_REPORT="/var/log/e2sp-e2e/shard"

e2sp=""
expected_db=""
expected_acme="fake"
shard=""
bins=()
extra=()

# log MSG... — progress line on stderr.
log() { printf '[e2sp-e2e] %s\n' "$*" >&2; }

# db_client ARG... — run the server's command-line client (`mariadb`, else
# `mysql`) as MySQL root over the Unix socket. Same choice as the tests'
# `db_client` (tests/support/mod.rs).
db_client() {
    if command -v mariadb >/dev/null; then mariadb "$@"; else mysql "$@"; fi
}

# usage — print the usage text on stdout.
usage() {
    cat <<EOF
Usage: e2sp-e2e-run-tests --db SERVER [--acme KIND] [--shard I/N] --e2sp PATH TEST_BIN... [-- LIBTEST_ARG...]
  --db SERVER   the database server this run is meant for: mariadb or mysql
                (incl. MySQL derivatives). If the running server is another
                one, the run aborts (exit 1) before any test.
  --acme KIND   the acme.sh this run is meant for: fake (default) or pebble
                (the real one). If the image was built with the other one, the
                run aborts (exit 1). pebble runs only the tests that depend on
                acme.sh ($PEBBLE_TESTS),
                without the fixture.
  --shard I/N   run only part I of N (e2e image only; not with --acme pebble or
                LIBTEST_ARGs). One part alone does not prove a full run: use
                docker/run-shards.sh, which runs and checks all of them.
  --e2sp PATH   e2sp binary used to spawn/delete the WordPress fixture site
  TEST_BIN      libtest executables from 'cargo test --no-run'
  LIBTEST_ARG   extra args for every binary (e.g. a test-name filter; with
                --acme pebble only name filters)
  -h, --help    show this help

Spawns a fresh, NOT installed WordPress site ($FIXTURE_SITE), exported as
E2SP_TEST_SITE / E2SP_TEST_SITE_ROOT for the qa_* WP-CLI/setup tests, and
deletes it on exit. If a fixture leftover exists or the spawn fails, the run
aborts (exit 1) before any test. Every binary then runs its ignored tests
(--ignored --test-threads=1), even after an earlier failure.
Exit: 0 all passed, 1 a test or the fixture failed, 2 usage error.
EOF
}

# usage_error MSG — print MSG + usage on stderr, exit 2.
usage_error() {
    log "ERROR: $1"
    usage >&2
    exit 2
}

# parse_args ARG... — fill $e2sp, $bins and $extra.
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            --db) [ $# -ge 2 ] || usage_error "--db needs a server"; expected_db="$2"; shift 2 ;;
            --acme) [ $# -ge 2 ] || usage_error "--acme needs a kind"; expected_acme="$2"; shift 2 ;;
            --shard) [ $# -ge 2 ] || usage_error "--shard needs I/N"; shard="$2"; shift 2 ;;
            --e2sp) [ $# -ge 2 ] || usage_error "--e2sp needs a path"; e2sp="$2"; shift 2 ;;
            --) shift; extra=("$@"); break ;;
            -*) usage_error "unknown option $1" ;;
            *) bins+=("$1"); shift ;;
        esac
    done
    case "$expected_db" in
        mariadb|mysql) ;;
        *) usage_error "--db must be 'mariadb' or 'mysql', got '$expected_db'" ;;
    esac
    case "$expected_acme" in
        fake) ;;
        pebble)
            for arg in "${extra[@]}"; do
                case "$arg" in -*) usage_error "--acme pebble takes only name filters after --, got '$arg'" ;; esac
            done ;;
        *) usage_error "--acme must be 'fake' or 'pebble', got '$expected_acme'" ;;
    esac
    if [ -n "$shard" ]; then
        [ "$expected_acme" = fake ] || usage_error "--shard does not work with --acme $expected_acme"
        [ ${#extra[@]} -eq 0 ] || usage_error "--shard takes no arguments after --"
        [ -x "$SHARDS" ] || usage_error "--shard works only in the e2e image"
    fi
    [ -n "$e2sp" ] || usage_error "--e2sp is required"
    [ -x "$e2sp" ] || usage_error "not executable: $e2sp"
    [ ${#bins[@]} -gt 0 ] || usage_error "no test binaries given"
    for bin in "${bins[@]}"; do
        [ -x "$bin" ] || usage_error "not executable: $bin"
    done
}

# check_db — abort unless the running server is $expected_db, judged by what
# the server itself reports. The tests accept either server's behaviour, so an
# image with the wrong one would otherwise pass unnoticed.
check_db() {
    local reported actual=mysql
    reported=$(db_client -N -e "SELECT CONCAT(VERSION(), ' (', @@version_comment, ')')") \
        || { log "ERROR: cannot query the database server"; exit 1; }
    [[ "${reported,,}" != *mariadb* ]] || actual=mariadb
    if [ "$actual" != "$expected_db" ]; then
        log "ERROR: expected a $expected_db server (--db), but it reports: $reported"
        exit 1
    fi
    log "database server: $reported"
}

# check_acme — abort unless the image was built with $expected_acme. That its
# acme.sh really is that one is checked by the entrypoint (pebble) and by every
# test that requests a certificate (tests/support/mod.rs). Outside the image
# (a QA VM) those tests skip a real acme.sh, so the default is accepted there.
check_acme() {
    if [ "${E2SP_E2E:-}" != 1 ] && [ "$expected_acme" = fake ]; then
        log "acme.sh: not the e2e image, tests that request a certificate need the fake"
        return
    fi
    if [ "${E2SP_E2E:-}" != 1 ]; then
        log "ERROR: --acme $expected_acme runs only in the e2e image (E2SP_E2E=1)"
        exit 1
    fi
    if [ "${E2SP_E2E_ACME:-}" != "$expected_acme" ]; then
        log "ERROR: expected an image built with ACME=$expected_acme (--acme), but this one has '${E2SP_E2E_ACME:-}'"
        exit 1
    fi
    log "acme.sh: $expected_acme"
}

# delete_fixture — best-effort removal of the fixture site (EXIT trap).
delete_fixture() {
    "$e2sp" delete "$FIXTURE_SITE" >/dev/null 2>&1 \
        || log "WARNING: fixture cleanup failed; run: e2sp delete $FIXTURE_SITE"
}

# fixture_leftover — print the first leftover of an earlier fixture (site
# dir, active/deactivated conf, DB). Return 0 = found, 1 = none, 2 = the DB
# could not be queried (callers fail closed).
fixture_leftover() {
    local path db
    for path in "$SITES_ROOT/$FIXTURE_SITE" "$CONF_D/$FIXTURE_SITE.conf" \
        "$CONF_D/$FIXTURE_SITE.conf.deactivated"; do
        [ -e "$path" ] && { echo "$path"; return 0; }
    done
    db=$(db_client -N -e "SELECT 1 FROM information_schema.schemata WHERE schema_name = '$FIXTURE_DB'") \
        || return 2
    [ -n "$db" ] && { echo "database $FIXTURE_DB"; return 0; }
    return 1
}

# spawn_fixture — create the not-installed WP site the `qa_*` tests need.
# Refuses to reuse leftovers: a stale (maybe installed) site would fail them.
# The cleanup trap is armed only after a successful spawn (e2sp reverts a
# failed spawn itself), so a refused or failed run never deletes anything.
spawn_fixture() {
    local leftover rc=0
    leftover=$(fixture_leftover) || rc=$?
    case "$rc" in
        0) log "ERROR: fixture leftover found ($leftover); run: e2sp delete $FIXTURE_SITE (add --force when no config is left)"; exit 1 ;;
        2) log "ERROR: cannot query the database server for a leftover fixture DB"; exit 1 ;;
    esac
    log "spawning WordPress fixture $FIXTURE_SITE (downloads wordpress.org)"
    "$e2sp" spawn "$FIXTURE_SITE" >/dev/null || { log "ERROR: fixture spawn failed"; exit 1; }
    trap delete_fixture EXIT
    export E2SP_TEST_SITE="$FIXTURE_SITE"
    export E2SP_TEST_SITE_ROOT="$SITES_ROOT/$FIXTURE_SITE"
}

# run_bins — run every test binary's ignored tests serially (readable
# output; they share nginx, the database server and acme.sh, and also serialize
# on a per-binary lock); return 1 if any failed.
run_bins() {
    local failed=0
    for bin in "${bins[@]}"; do
        log "running ignored tests: $bin"
        "$bin" --ignored --test-threads=1 "${extra[@]}" || { failed=1; log "FAILED: $bin"; }
    done
    return "$failed"
}

# selected NAME — whether NAME matches one of the user's name filters ($extra;
# none = every name).
selected() {
    local filter
    [ ${#extra[@]} -gt 0 ] || return 0
    for filter in "${extra[@]}"; do
        [[ "$1" != *"$filter"* ]] || return 0
    done
    return 1
}

# run_pebble_bins — run the tests named in $PEBBLE_TESTS, each found in exactly
# one binary (else abort before any test: a renamed test must not vanish);
# return 1 if any failed or was SKIPPED: every listed test can run here, so a
# skip (which libtest reports as "ok") means a broken gate or environment.
run_pebble_bins() {
    local bin name path failed=0 run=0
    local -A bin_of=() path_of=()
    for bin in "${bins[@]}"; do
        while IFS= read -r path; do
            name="${path##*::}"
            [ -z "${bin_of[$name]:-}" ] || bin_of[$name]="several binaries"
            bin_of[$name]="${bin_of[$name]:-$bin}"
            path_of[$name]="$path"
        done < <("$bin" --ignored --list --format terse | sed -n 's/: test$//p')
    done
    local names=()
    mapfile -t names < <(grep -v -e '^#' -e '^$' "$PEBBLE_TESTS")
    local output
    output=$(mktemp)
    [ ${#names[@]} -gt 0 ] || { log "ERROR: no test in $PEBBLE_TESTS"; exit 1; }
    for name in "${names[@]}"; do
        [ -x "${bin_of[$name]:-}" ] \
            || { log "ERROR: $name ($PEBBLE_TESTS) is in ${bin_of[$name]:-no given binary}"; exit 1; }
    done
    for bin in "${bins[@]}"; do
        local paths=()
        for name in "${names[@]}"; do
            [ "${bin_of[$name]}" = "$bin" ] && selected "$name" && paths+=("${path_of[$name]}")
        done
        [ ${#paths[@]} -gt 0 ] || continue
        run=$((run + ${#paths[@]}))
        log "running ${#paths[@]} acme.sh tests: $bin"
        "$bin" --ignored --test-threads=1 --exact "${paths[@]}" 2>&1 | tee "$output" \
            || { failed=1; log "FAILED: $bin"; }
        # `print_skip`'s marker (tests/support/mod.rs).
        if grep -qF 'SKIPPED (' "$output"; then
            failed=1
            log "FAILED: tests were SKIPPED: $bin"
        fi
    done
    rm -f "$output"
    [ "$run" -gt 0 ] || { log "ERROR: no test matches: ${extra[*]}"; exit 1; }
    return "$failed"
}

parse_args "$@"
[ "$(id -u)" -eq 0 ] || { log "ERROR: must run as root"; exit 1; }
check_db
check_acme
if [ "$expected_acme" = pebble ]; then
    run_pebble_bins
elif [ -n "$shard" ]; then
    # Planned first: a bad split must fail before anything is spawned.
    "$SHARDS" plan "$shard" "$SHARD_REPORT" "${bins[@]}"
    spawn_fixture
    "$SHARDS" run "$SHARD_REPORT" "${bins[@]}"
else
    spawn_fixture
    run_bins
fi
