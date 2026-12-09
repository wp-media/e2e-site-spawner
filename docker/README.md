# Docker e2e stack

Throwaway all-in-one container laid out like a QA LNMP host (Debian trixie-slim: nginx, PHP-FPM 8.1/8.3/8.5 from sury, MariaDB, WP-CLI at `/usr/local/bin/wp`, `runuser`). It runs e2sp's root-only `#[ignore]` tests safely: everything they mutate dies with the container. **Test use only** — fixed credentials, no hardening.

| Path | Role |
| --- | --- |
| `common/entrypoint.sh` | Runs under `tini` (PID 1: reaps daemons, forwards signals). Starts MariaDB (+ `db-init.sql`), every `php-fpmX.Y`, then the flavour's `start-web`; waits for sockets; `exec "$@"`. |
| `common/db-init.sql` | Creates the `wordpress` DB user e2sp grants to (it never creates it). |
| `common/run-tests.sh` | `e2sp-e2e-run-tests` (`--help`): spawns a WordPress fixture for the `qa_*` tests (aborts the run if that fails), runs each test binary with `--ignored --test-threads=1`, deletes the fixture. |
| `nginx/` | `Dockerfile` + `start-web.sh` → image `e2sp-e2e:nginx`. A future `apache/` flavour provides the same two files. |

## Run locally

From the repo root (needs Docker with BuildKit and `jq`):

```bash
# 1. Image (~130 MB compressed). Context is the repo root; .dockerignore sends only docker/.
docker build -f docker/nginx/Dockerfile -t e2sp-e2e:nginx .

# 2. Test binaries, built on the host (also builds target/debug/e2sp).
bins=$(cargo test --no-run --locked --message-format=json \
  | jq -r 'select(.reason=="compiler-artifact" and .profile.test) | .executable')

# 3. Run them as root in the container. Mount the repo at the SAME path:
#    integration tests embed the e2sp path at compile time.
docker run --rm -v "$PWD:$PWD" -w "$PWD" e2sp-e2e:nginx \
  e2sp-e2e-run-tests --e2sp "$PWD/target/debug/e2sp" $bins
```

- Filter tests: append `-- <name filter>` (passed to every binary), e.g. `-- qa_`.
- Explore interactively: `docker run --rm -it -v "$PWD:$PWD" -w "$PWD" e2sp-e2e:nginx` (then e.g. `target/debug/e2sp spawn a.test`, `curl -H 'Host: a.test' http://127.0.0.1`).
- PHP versions: `--build-arg PHP_VERSIONS="…"` (default `8.1 8.3 8.5`). Keep all three for the test suite: `test_spawn_with_php_as_root` uses 8.3, `test_update_php_as_root` switches 8.1 → 8.5, and the `qa_*` tests use the default 8.5. Without 8.1 or 8.3 the two `--php` tests still pass, but only through their "not available" branch.
- Needs internet: the fixture and every WordPress spawn download `wordpress.org/latest.tar.gz`.
- Binaries must not need a glibc newer than trixie's (2.41). If they do (`GLIBC_2.4x not found`), build them in `rust:<ver>-slim-trixie` with the same mount path.
- Service logs: MariaDB `/var/log/e2sp-e2e/mariadb.log`, nginx `/var/log/nginx/`, PHP-FPM `/var/log/phpX.Y-fpm.log`. Startup timeout per service: `-e E2SP_E2E_TIMEOUT=60` (seconds, default 30).

## CI

`.github/workflows/ci.yml` job `E2E (nginx, advisory)` runs the steps above on `ubuntu-24.04` (x64) for every push/PR on `develop`, the weekly schedule and manual dispatch. It is advisory: `continue-on-error` and not in the `CI` gate. Differences from the local commands: the image is built with buildx, cached in the GHA cache (scope `e2e-<server>`) and never pushed; the container runs without `--rm`, so on failure its `/var/log` can be copied out and uploaded as artifact `e2e-logs-<server>` (7 days). New flavours join through its `matrix.server`.
