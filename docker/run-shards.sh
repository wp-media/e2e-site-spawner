#!/usr/bin/env bash
# Host side of the e2e suite: runs `e2sp-e2e-run-tests` in N containers at the
# same time, each with its own shard of the tests, and checks that together
# they ran every test. Run it from the repo root; see usage() below.
set -euo pipefail

SHARDS_SH="$(dirname "$(readlink -f "$0")")/common/shards.sh"
readonly SHARDS_SH
# Where a container keeps its shard report (run-tests.sh writes it).
readonly REPORT="/var/log/e2sp-e2e/shard"

shards="" image="" out="" name="e2sp-e2e" retry_on=""
runner_args=()

# usage — print the usage text on stdout.
usage() {
    cat <<USAGE
Usage: docker/run-shards.sh --shards N --image IMAGE --out DIR [--name PREFIX]
                            [--retry-on REGEX] -- RUNNER_ARG...
  --shards N        containers to run at the same time; 1 = one normal,
                    unsharded run (any runner mode)
  --image IMAGE     the e2e image
  --out DIR         new directory for the console outputs (CONTAINER.out) and
                    the shard reports
  --name PREFIX     containers are PREFIX-1 ... PREFIX-N (default e2sp-e2e).
                    They are kept, stopped, for their logs: remove them yourself
  --retry-on REGEX  a failed container whose output matches is repeated once,
                    alone, in a fresh container (PREFIX-I-retry)
  RUNNER_ARG        arguments of e2sp-e2e-run-tests, without --shard
Mounts the current directory at the same path. Prints a line when a container
starts and ends, and each output after its end, as GitHub log groups. In GitHub Actions a retry sets the step
output retried=true.
Exit: 0 all tests ran and passed, 1 not, 2 usage error.
USAGE
}

# usage_error MSG — print MSG + usage on stderr, exit 2.
usage_error() {
    printf 'ERROR: %s\n' "$1" >&2
    usage >&2
    exit 2
}

# parse_args ARG... — fill the variables above.
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h | --help) usage; exit 0 ;;
            --) shift; runner_args=("$@"); break ;;
            --shards | --image | --out | --name | --retry-on)
                [ $# -ge 2 ] || usage_error "$1 needs a value"
                case "$1" in
                    --shards) shards="$2" ;;
                    --image) image="$2" ;;
                    --out) out="$2" ;;
                    --name) name="$2" ;;
                    --retry-on) retry_on="$2" ;;
                esac
                shift 2 ;;
            *) usage_error "unknown argument $1" ;;
        esac
    done
    [[ "$shards" =~ ^[1-9][0-9]?$ ]] || usage_error "--shards must be 1-99, got '$shards'"
    [ -n "$image" ] || usage_error "--image is required"
    [ -n "$out" ] || usage_error "--out is required"
    [ ${#runner_args[@]} -gt 0 ] || usage_error "no runner arguments after --"
}

# run_container SHARD CONTAINER — run one shard; its output goes to a file, and
# a line at its start and end shows which one hangs. A slow shared runner gets
# 60 s (default 30) per service to come up.
run_container() {
    local shard_args=() code=0 started=$SECONDS
    [ "$shards" -eq 1 ] || shard_args=(--shard "$1/$shards")
    echo "Shard $1/$shards: $2 started"
    docker run --name "$2" -e E2SP_E2E_TIMEOUT=60 -v "$PWD:$PWD" -w "$PWD" "$image" \
        e2sp-e2e-run-tests "${shard_args[@]}" "${runner_args[@]}" >"$out/$2.out" 2>&1 || code=$?
    echo "Shard $1/$shards: $2 ended after $((SECONDS - started)) s, exit $code"
    return "$code"
}

# final_container SHARD — name of the container whose result counts.
final_container() {
    if [ -e "$out/$name-$1-retry.out" ]; then echo "$name-$1-retry"; else echo "$name-$1"; fi
}

# run_with_retry SHARD — run_container, repeated once if --retry-on matches.
# The repetition must pass in full, so a real failure still fails.
run_with_retry() {
    run_container "$1" "$name-$1" && return 0
    if [ -z "$retry_on" ] || ! grep -Eq -e "$retry_on" "$out/$name-$1.out"; then return 1; fi
    echo "::warning::E2E shard $1/$shards failed on a network error; retrying it once in a fresh container."
    [ -z "${GITHUB_OUTPUT:-}" ] || echo "retried=true" >>"$GITHUB_OUTPUT"
    run_container "$1" "$name-$1-retry"
}

# print_outputs SHARD RESULT — every attempt's output. RESULT is passed, failed
# or stopped; unless passed, the last attempt's output is not folded. Always ends with a newline, which a killed
# container's output may lack: GitHub reads `::` only at the start of a line.
print_outputs() {
    local container
    for container in "$name-$1" "$name-$1-retry"; do
        [ -e "$out/$container.out" ] || continue
        if [ "$2" != passed ] && [ "$container" = "$(final_container "$1")" ]; then
            echo "::error::E2E shard $1/$shards $2; output of $container:"
            printf '%s\n' "$(cat "$out/$container.out")"
        else
            echo "::group::Shard $1/$shards: output of $container"
            printf '%s\n' "$(cat "$out/$container.out")"
            echo "::endgroup::"
        fi
    done
}

# check_reports — copy the reports out of the containers and compare them.
check_reports() {
    local shard container dirs=()
    mkdir "$out/reports"
    for shard in $(seq "$shards"); do
        container=$(final_container "$shard")
        docker cp "$container:$REPORT" "$out/reports/$container" >/dev/null || return 1
        dirs+=("$out/reports/$container")
    done
    "$SHARDS_SH" check "$shards" "${dirs[@]}"
}

# stop_containers — on Ctrl-C or a CI timeout: end the running containers (kept
# for their logs), print what was not printed yet, exit 1. GitHub's runner sends
# SIGINT, 7.5 s later SIGTERM, then SIGKILL: ignore further signals, and stop
# all containers, in one call, before printing.
# shellcheck disable=SC2329 # Called by the trap.
stop_containers() {
    trap '' INT TERM
    local shard containers=()
    kill "${pids[@]}" 2>/dev/null || true # Before the containers: no retry.
    for shard in $(seq "$shards"); do
        containers+=("$name-$shard" "$name-$shard-retry")
    done
    docker kill "${containers[@]}" >/dev/null 2>&1 || true # Some do not exist.
    for shard in $(seq $((printed + 1)) "$shards"); do
        print_outputs "$shard" stopped
    done
    exit 1
}

parse_args "$@"
mkdir "$out"
pids=()
printed=0 # Shards whose output was printed (in order).
trap stop_containers INT TERM
for shard in $(seq "$shards"); do
    run_with_retry "$shard" &
    pids+=("$!")
done
failed=0
for shard in $(seq "$shards"); do
    result=passed
    wait "${pids[shard - 1]}" || { result=failed; failed=1; }
    print_outputs "$shard" "$result"
    printed=$shard
done
if [ "$failed" -eq 0 ] && [ "$shards" -gt 1 ]; then
    check_reports || { echo "::error::The E2E shards did not run every test."; failed=1; }
fi
exit "$failed"
