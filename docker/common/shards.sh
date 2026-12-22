#!/usr/bin/env bash
# Splits the ignored tests of all test binaries into shards and proves that
# none is lost. Used by run-tests.sh (`--shard`, in the image) and by
# docker/run-shards.sh (on the host). Needs neither root nor services.
#
# Files in a shard's report directory, one "BIN_INDEX TEST_PATH" per line,
# sorted: all.txt (every test of every binary), mine.txt (assigned to this
# shard), ran.txt (ran and passed; missing if the shard did not finish).
set -euo pipefail

SLOW_TESTS="$(dirname "$(readlink -f "$0")")/slow-tests.txt"
readonly SLOW_TESTS
# Assumed seconds of a test that is not in $SLOW_TESTS.
readonly DEFAULT_SECONDS=2.5
# The only accepted skip (`pebble_acme_or_skip`, tests/support/mod.rs): these
# tests run in the Pebble leg. libtest reports every skip as "ok".
readonly ALLOWED_SKIP='needs the real acme.sh with Pebble'

# die MSG... — print an error on stderr, exit 1.
die() { printf '[shards] ERROR: %s\n' "$*" >&2; exit 1; }

# usage — print the usage text on stdout.
usage() {
    cat <<USAGE
Usage: shards.sh plan I/N DIR TEST_BIN...   assign the tests, write DIR/{all,mine}.txt
       shards.sh run DIR TEST_BIN...        run DIR/mine.txt, write DIR/ran.txt
       shards.sh check N DIR...             N reports together ran every test once
Exit: 0 ok, 1 a test or a check failed, 2 usage error.
USAGE
}

# usage_error — print the usage on stderr, exit 2.
usage_error() { usage >&2; exit 2; }

# list_tests BIN... — every ignored test, sorted. Fails if a binary cannot list
# its tests or prints anything but tests: a line dropped here would be a test
# that nobody misses.
list_tests() {
    local index=0 bin listed
    for bin in "$@"; do
        listed=$("$bin" --ignored --list --format terse) || die "cannot list the tests of $bin"
        if grep -v -e ': test$' -e '^$' <<<"$listed" >&2; then
            die "unexpected line in the test list of $bin"
        fi
        sed -n "s/^\(.*\): test\$/$index \1/p" <<<"$listed"
        index=$((index + 1))
    done | LC_ALL=C sort
}

# estimate — prefix each test on stdin with its estimated seconds; fails on a
# name in $SLOW_TESTS that is no test.
estimate() {
    awk -v default_seconds="$DEFAULT_SECONDS" '
        FILENAME == ARGV[1] { if ($0 !~ /^(#|$)/) seconds[$1] = $2; next }
        { name = $2; sub(/.*::/, "", name); found[name] = 1
          print (name in seconds ? seconds[name] : default_seconds), $0 }
        END { for (name in seconds) if (!(name in found)) {
                  print "[shards] ERROR: no such test: " name > "/dev/stderr"; bad = 1 }
              exit bad }
    ' "$SLOW_TESTS" -
}

# assign N — print "SHARD TEST" for every estimated test on stdin: the slowest
# first, each to the shard with the least work so far. Deterministic, so all
# shards compute the same split. A wrong estimate only unbalances it.
assign() {
    LC_ALL=C sort -k1,1nr -k2 | awk -v n="$1" '
        { least = 1
          for (i = 2; i <= n; i++) if (load[i] < load[least]) least = i
          load[least] += $1; print least, $2, $3 }'
}

# plan I/N DIR BIN... — see usage.
plan() {
    [ $# -ge 3 ] || usage_error
    [[ "$1" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || usage_error
    local shard="${BASH_REMATCH[1]}" count="${BASH_REMATCH[2]}" dir="$2"
    [ "$shard" -le "$count" ] || usage_error
    shift 2
    mkdir -p "$dir"
    rm -f "$dir/all.txt" "$dir/mine.txt" "$dir/ran.txt"
    list_tests "$@" >"$dir/all.txt"
    [ -s "$dir/all.txt" ] || die "the test binaries hold no ignored test"
    estimate <"$dir/all.txt" | assign "$count" | sed -n "s/^$shard //p" | LC_ALL=C sort >"$dir/mine.txt"
    [ -s "$dir/mine.txt" ] || die "shard $shard/$count has no test"
    printf '[shards] shard %s/%s: %s of %s ignored tests\n' "$shard" "$count" \
        "$(wc -l <"$dir/mine.txt")" "$(wc -l <"$dir/all.txt")" >&2
}

# all_passed COUNT OUTPUT — whether the libtest output in file OUTPUT reports
# exactly COUNT passed tests and no skip but $ALLOWED_SKIP. The exit status is
# not enough: libtest ignores an --exact name it does not know.
all_passed() {
    local passed
    passed=$(sed -n 's/^test result: ok\. \([0-9]*\) passed; 0 failed; 0 ignored;.*/\1/p' "$2")
    if [ "$passed" != "$1" ]; then
        printf '[shards] FAILED: %s of %s tests passed\n' "${passed:-0}" "$1" >&2
        return 1
    fi
    if grep -F 'SKIPPED (' "$2" | grep -vF "$ALLOWED_SKIP" >&2; then
        printf '[shards] FAILED: the tests above were SKIPPED\n' >&2
        return 1
    fi
}

# run DIR BIN... — see usage. A failure does not stop the other binaries.
run() {
    [ $# -ge 2 ] || usage_error
    local dir="$1" index=0 bin tests failed=0 output
    shift
    [ -s "$dir/mine.txt" ] || die "no plan in $dir"
    output=$(mktemp)
    : >"$output.ran"
    for bin in "$@"; do
        mapfile -t tests < <(sed -n "s/^$index //p" "$dir/mine.txt")
        if [ ${#tests[@]} -gt 0 ]; then
            printf '[shards] running %s ignored tests: %s\n' "${#tests[@]}" "$bin" >&2
            if "$bin" --ignored --test-threads=1 --exact "${tests[@]}" 2>&1 | tee "$output" \
                && all_passed "${#tests[@]}" "$output"; then
                printf "$index %s\n" "${tests[@]}" >>"$output.ran"
            else
                failed=1
                printf '[shards] FAILED: %s\n' "$bin" >&2
            fi
        fi
        index=$((index + 1))
    done
    mv "$output.ran" "$dir/ran.txt"
    rm -f "$output"
    return "$failed"
}

# check N DIR... — see usage. Fails unless there are N reports, made from the
# same test list, that together hold each of its tests exactly once.
check() {
    [ $# -ge 2 ] || usage_error
    local count="$1" first="$2" dir
    shift
    [ $# -eq "$count" ] || die "expected $count shard reports, got $#"
    for dir in "$@"; do
        [ -s "$dir/all.txt" ] || die "$dir: no test list"
        [ -f "$dir/ran.txt" ] || die "$dir: the shard did not finish"
        cmp "$first/all.txt" "$dir/all.txt" >&2 || die "$dir: another test list than $first"
    done
    # `<` = a test that ran in no shard, `>` = one that ran in several.
    diff "$first/all.txt" <(LC_ALL=C sort "${@/%//ran.txt}") >&2 \
        || die "the shards did not run every test exactly once"
    printf '[shards] %s shards ran all %s tests\n' "$count" "$(wc -l <"$first/all.txt")"
}

command="${1:-}"
[ $# -eq 0 ] || shift
case "$command" in
    plan | run | check) "$command" "$@" ;;
    -h | --help) usage ;;
    *) usage_error ;;
esac
