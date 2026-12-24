# Docker e2e stack

Throwaway all-in-one container laid out like a QA LNMP host (Debian trixie-slim: nginx, PHP-FPM 8.1/8.3/8.5 from sury, MariaDB or MySQL 8.4 LTS, WP-CLI at `/usr/local/bin/wp`, `runuser`, a fake acme.sh or the real one with a local ACME server). It runs e2sp's root-only `#[ignore]` tests safely: everything they mutate dies with the container. **Test use only** — fixed credentials, no hardening.

| Path | Role |
| --- | --- |
| `common/entrypoint.sh` | Runs under `tini` (PID 1: reaps daemons, forwards signals). Starts the image's database server (+ its bootstrap SQL; logs its version), every `php-fpmX.Y`, then the flavour's `start-web` and, with `ACME=pebble`, `pebble/start-acme.sh`; waits until each is ready; `exec "$@"`. `docker stop` + `start` works. |
| `common/db-init.sql` | Creates the `wordpress` DB user e2sp grants to (it never creates it). |
| `common/mysql/` | MySQL variant only: `my.cnf` (server defaults, Debian socket path, `auth_socket` plugin) and `db-init.sql` (passwordless `root` over the socket). |
| `common/run-tests.sh` | `e2sp-e2e-run-tests` (`--help`): spawns a WordPress fixture for the `qa_*` tests (aborts the run if that fails), runs each test binary with `--ignored --test-threads=1`, deletes the fixture. With `--acme pebble`: only the tests in `pebble/tests.txt`, no fixture. With `--shard I/N`: only that part of the tests ([Sharded run](#sharded-run)). |
| `run-shards.sh`, `common/shards.sh`, `common/slow-tests.txt` | Host script that runs the suite split over containers; the split and its checks; seconds of the slow tests, for the balance only. |
| `common/fake-acme.sh` | Installed as `/usr/local/bin/acme.sh`: offline acme.sh for the SSL tests (details below). |
| `common/pebble/` | `ACME=pebble` images only ([Real acme.sh](#real-acmesh-pebble)): `start-acme.sh` (start hook), `pebble.json`, `proxy.conf` (nginx in front of Pebble), `curlrc` (root's `~/.curlrc`), `tests.txt` (what `--acme pebble` runs). |
| `common/shims/{sudo,systemctl}` | Only for the reloadcmd e2sp gives acme.sh (`sudo systemctl reload nginx && chown …`): `sudo` runs its argv as root (no options), `systemctl` supports only `reload nginx` (→ `nginx -s reload`). Anything else exits 1. Neither exists in the image otherwise. |
| `nginx/` | `Dockerfile` + `start-web.sh` → image `e2sp-e2e:nginx` (MariaDB, fake acme.sh). Build args, freely combined: `DB=mysql` ([Databases](#databases)), `ACME=pebble` ([Real acme.sh](#real-acmesh-pebble)). A future `apache/` flavour provides the same two files. |

## Run locally

From the repo root (needs Docker with BuildKit and `jq`):

```bash
# 1. Image (~130 MB compressed). Context is the repo root; .dockerignore sends only docker/.
docker build -f docker/nginx/Dockerfile -t e2sp-e2e:nginx .
#    MySQL instead of MariaDB (in step 3 use this tag and `--db mysql`):
#    docker build -f docker/nginx/Dockerfile --build-arg DB=mysql -t e2sp-e2e:nginx-mysql .
#    Real acme.sh instead of the fake (in step 3 use this tag and add `--acme pebble`):
#    docker build -f docker/nginx/Dockerfile --build-arg ACME=pebble -t e2sp-e2e:nginx-pebble .

# 2. Test binaries, built on the host (also builds <target>/debug/e2sp).
#    `target` honours CARGO_TARGET_DIR / build.target-dir.
target=$(cargo metadata --no-deps --format-version 1 | jq -r .target_directory)
bins=$(cargo test --no-run --locked --message-format=json \
  | jq -r 'select(.reason=="compiler-artifact" and .profile.test) | .executable')

# 3. Run them as root in the container. Mount the repo and the target dir at
#    the SAME paths: integration tests embed the e2sp path at compile time.
docker run --rm -v "$PWD:$PWD" -v "$target:$target" -w "$PWD" e2sp-e2e:nginx \
  e2sp-e2e-run-tests --db mariadb --e2sp "$target/debug/e2sp" $bins
```

- Filter tests: append `-- <name filter>` (passed to every binary; with `--acme pebble` it selects from `tests.txt`), e.g. `-- qa_`.
- Threads: the runner passes `--test-threads=1` (readable output). Every root test also holds a per-binary lock (`tests/support/mod.rs`; `test_every_ignored_{,golden_,json_,json_spawn_,json_delete_,json_lock_,json_toggle_,json_update_,json_migrate_,migrate_acme_,readme_}test_takes_the_root_lock` enforce it for each file in `tests/`), so running a binary with more threads is safe too.
- Explore interactively: `docker run --rm -it -v "$PWD:$PWD" -w "$PWD" e2sp-e2e:nginx` (then e.g. `target/debug/e2sp spawn a.test`, `curl -H 'Host: a.test' http://127.0.0.1`).
- PHP versions: `--build-arg PHP_VERSIONS="…"` (default `8.1 8.3 8.5`). Keep all three for the test suite: `test_spawn_with_php_as_root` uses 8.3, `test_update_php_as_root` switches 8.1 → 8.5, and the `qa_*` tests use the default 8.5. Without 8.1 or 8.3 the two `--php` tests still pass, but only through their "not available" branch.
- Needs internet: the fixture and every WordPress spawn download `wordpress.org/latest.tar.gz` (the `test_mirror_*` tests a pinned `wordpress.org/wordpress-<ver>.tar.gz`, set through `[wordpress] download_url`).
- Binaries must not need a glibc newer than trixie's (2.41). If they do (`GLIBC_2.4x not found`), build them in `rust:<ver>-slim-trixie` (`<ver>` ≥ 1.100, the MSRV) with the same mount path.
- Service logs: database `/var/log/e2sp-e2e/{mariadb,mysql}.log`, nginx `/var/log/nginx/`, PHP-FPM `/var/log/phpX.Y-fpm.log`, Pebble `/var/log/e2sp-e2e/{pebble,challtestsrv,acme-proxy}.log`. Startup timeout per service: `-e E2SP_E2E_TIMEOUT=60` (seconds, default 30).

## Sharded run

The suite mostly waits, so CI runs it in 4 containers at once on one runner. Same after steps 1 and 2 above, if the target directory is inside the repo:

```bash
docker/run-shards.sh --shards 4 --image e2sp-e2e:nginx --out target/e2e-out -- \
  --db mariadb --e2sp "$target/debug/e2sp" $bins   # --out must not exist yet
docker rm e2sp-e2e-{1..4}                          # kept for their logs
```

- **Split:** every container lists the ignored tests of all binaries and gives each to the least loaded shard, slowest first. New tests and binaries need no change; a test of 20 s or more belongs in `slow-tests.txt`, else it counts as 2.5 s and the split gets uneven (nothing else). Seconds per test: `docker logs -t` of the kept containers.
- **No test can be lost.** The run fails if: a binary cannot list its tests; a shard did not pass exactly its tests (libtest accepts unknown names silently) or skipped one that is not for the Pebble leg; a container fails; the shards saw different test lists, or together did not run each test exactly once. `tests/e2e_shards.rs` (plain `cargo test`) breaks each of these on purpose.
- `--shards 1` is one normal run, in any runner mode (CI's Pebble leg).

## Databases

Build arg `DB` selects the `db-<DB>` Dockerfile stage; all else is shared, and the full suite passes on both.

- `mariadb` (default): Debian's 11.8.
- `mysql`: 8.4 (the 8.x LTS line; Oracle premier support until April 2029), copied from the official `mysql` image pinned by digest: Debian has no MySQL, Oracle's apt repo is amd64-only. The server is at `/usr/libexec/mysqld`, not `/usr/sbin/mysqld`: Ubuntu hosts with MySQL installed have an AppArmor profile for that path, which also applies during image builds. `root` uses `auth_socket`, `wordpress` the server's default `caching_sha2_password`. CI covers 8.4 only; the `utils::db` root tests were also run once by hand against 8.0.46 (Ubuntu 24.04's version) and passed.

The runner's required `--db` names the server a run is meant for and is compared with what the server reports, so an image with the wrong one fails. The tests and the runner use the `mariadb` client, else `mysql`. Measured differences that matter to `src/utils/db.rs` (11.8.9 / 8.4.13; `lock_wait_timeout` = e2sp's session limit):

| Case | MariaDB | MySQL |
| --- | --- | --- |
| `CREATE`/`DROP DATABASE` blocked by a metadata lock | 1205 at `lock_wait_timeout` | same |
| `GRANT`/`REVOKE`, `mysql.db` locked by `LOCK TABLES … WRITE` | waits on; the client I/O limit ends it | 1205 at `lock_wait_timeout` |
| `GRANT`, open transaction holding row locks on `mysql.db` | not blocked | 1205 at `lock_wait_timeout` (metadata lock, not InnoDB's 50 s) |
| `FLUSH PRIVILEGES`, `mysql.db` locked by `LOCK TABLES … WRITE` | waits on; client I/O limit | same |
| `KILL CONNECTION` of a waiting session; of an ended one | ends at once, statement never applied (but may be, if the lock is released at the same moment: seen on MariaDB); 1094 | same |
| `DROP DATABASE`, then `REVOKE` | grant row stays until the `REVOKE`, which removes only the exact name's row; without one: 1141 | same, also with `partial_revokes=ON` |

## Offline SSL (fake `acme.sh`)

No public DNS or Let's Encrypt here, so `acme.sh` is emulated. It accepts exactly the argv shapes in `src/utils/ssl.rs` / `src/main.rs` (`--version`, `--info`, `--issue`, `--install-cert`, `--remove`; any order, each option once, `--server letsencrypt` only) and rejects anything else with exit 1 + the argv on stderr, so argv drift in e2sp fails the tests loudly.

- Argv errors print each argument single-quoted.
- Two directories per domain, like the real one ([measured](../docs/plans/acme-challenge-dir.md#two-directories)): `--issue` always uses `<d>_ecc/`; the others use it with `--ecc` or if there is no `<d>/`, else `<d>/` (the tests put an RSA certificate there by hand).
- State: acme.sh 3.x ECC layout, `/root/.acme.sh/<d>_ecc/` (`<d>.conf`, `<d>.key`, `<d>.cer`, `ca.cer`, `fullchain.cer`); `--remove` renames `<d>.conf` to `.removed` and keeps the files, like the real one.
- `--issue` first creates `<d>_ecc/` and saves `<d>.conf` (like acme.sh, which keeps them when verification fails), then does HTTP-01 locally: writes a token under `<webroot>/.well-known/acme-challenge/` (readable for nginx under any umask), fetches it from nginx (`127.0.0.1:80`, Host `<d>`, up to 5 tries 1 s apart for the async reload), then issues a self-signed ECC P-256 cert (90 days, SAN `<d>`). Like acme.sh, it makes the key before the validation; unless the conf says that `<d>.key` is an ECC one (not after `--remove`), it replaces that with `--force` and else refuses (`Domain key exists`). A domain nginx does not serve fails with `Verification error`. Stricter than real: a missing webroot is an error.
- `--install-cert` saves the install keys (`Le_Real*Path`, base64 `Le_ReloadCmd`), copies key (0600) + fullchain, then runs the reloadcmd in the cert dir (via the shims).
- `E2SP_FAKE_ACME_LOG=<file>`: append each invocation's argv to the file (tests use it to prove e2sp did not `--issue`).
- Failure injection: `E2SP_FAKE_ACME_FAIL=issue` (verify error after the conf is saved, no cert), `install` (files copied, then reload error) or `hang` (`--issue` saves the conf, then runs a foreground `sleep 600` whose pid it writes to `<d>_ecc/hang.pid`, like acme.sh's `curl`: drives `test_acme_issue_timeout_kills_and_rolls_back_as_root` and `test_sigint_during_acme_issue_kills_its_group_as_root`). Other values → exit 1 for every command except `--version`.
- `acme.sh --version` prints the marker `e2sp-fake-acme`. Every test that makes e2sp request a certificate (`--issue`: the `test_ssl_*_as_root` tests on `ssl-*.e2sp.test`, `test_ssl_requires_acme_sh_as_root`, the `test_x67_*_as_root` and `test_urls_*_as_root` tests, `test_acme_fallback_outside_path_spawn_and_delete_as_root` and `test_delete_fails_closed_without_usable_acme_as_root` (these two also install `/root/.acme.sh/acme.sh`, so they need `E2SP_E2E=1` too), and the `ssl.rs` unit tests that call `generate_ssl`) is `#[ignore]`d and runs only when it is present; otherwise each prints `SKIPPED (<test>): acme.sh is not the e2sp fake` on stderr and passes, so a QA VM with the real acme.sh never requests certificates. Root tests that only `delete` (lifecycle, guard, `root-*` tests) are not gated: `delete` asks acme.sh about (and at most `--remove`s) the test's own `*.e2sp.test` name, whose acme.sh state the test verified absent first. The image sets `E2SP_E2E=1` (only the exact value `1` counts): there a missing or broken fake makes the gated tests fail instead of skip. Rollback tests assert e2sp's artefacts are gone and the domain was unregistered (`<d>.conf.removed`); a failed `update --ssl` keeps a registration that predates it. The tests that use `fake_or_pebble_acme_or_skip` also run with the real acme.sh (next section), so the fake cannot drift from it unnoticed there.

## Real acme.sh (Pebble)

Build arg `ACME=pebble` replaces the fake by the real acme.sh, whose `--server letsencrypt` reaches [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA, inside the container: catches drift between e2sp and acme.sh. e2sp itself is unchanged. `--acme pebble` runs only the tests that depend on acme.sh (~2 min); the fake keeps the injected failures and hangs.

- **Pinned:** acme.sh 3.1.8 (`acme.sh` by commit + SHA-256), `pebble-challtestsrv` 2.10.3 (official multi-arch image, index digest), Pebble 2.10.3 (built from the commit of its tag). To upgrade, change the pins and the version check in the Dockerfile.
- **Pebble has one patch:** the official one reuses a valid authorization for 1 % of the orders even with `PEBBLE_AUTHZREUSE=0`, validates nothing then, and issues although the test broke the DNS. The Dockerfile says when to drop it.
- **acme.sh** is installed by its own `--install`, as root, at `/root/.acme.sh/acme.sh`, not on `PATH`: e2sp's fallback lookup is used throughout. No cron, no account e-mail, no automatic upgrade. The build checks version, modes and owner.
- **Routing** (port 443 belongs to the sites): root's `~/.curlrc` sends `acme-v02.api.letsencrypt.org:443` to a proxy on `127.0.0.1:14443`; URL, SNI and certificate check stay real (certificate made at every start, added to the container's trust store). The proxy maps Let's Encrypt's `/directory` to Pebble's `/dir`.
- **Never a real CA:** `/etc/hosts` maps every CA in the installed acme.sh to loopback, so without the `.curlrc` nothing answers. The container does not start unless that holds and the Let's Encrypt URL is Pebble. Every gated test checks Let's Encrypt's host and URL again, `no_real_ca_is_reachable` all hosts.
- **Validation is real:** Pebble fetches the token over HTTP from port 80. `challtestsrv` answers every name with 127.0.0.1; tests break a domain's DNS through its API. Deterministic: no random `badNonce`, sleeps or authorization reuse.
- **CA errors** Pebble cannot produce on demand are ports of the proxy, chosen per test through `CURL_HOME` (`AcmeFault` in `tests/support/mod.rs`): rate limit, one or only `badNonce`, a challenge request that is never answered.
- **Wrong mode fails:** the runner compares `--acme` (default `fake`) with the image; in this image fake-only tests panic, and a `SKIPPED` test fails an `--acme pebble` run. `test_pebble_test_list_matches_the_gates` (plain `cargo test`) keeps `tests.txt` equal to the tests using the Pebble gates; a listed test missing from the binaries aborts the run. In the fake image the `test_pebble_*` tests print `SKIPPED`.

| Test (`pebble-*.e2sp.test`) | Covers |
| --- | --- |
| `no_real_ca_is_reachable` | every CA host is loopback; no answer without the routing, also with a site on 443 |
| `issue_and_renew` | chain up to Pebble's root, conf, no token left; `--renew` skips, `--renew --force` (what e2sp tells users) installs, reloads and serves the new certificate; `update --ssl` no-op |
| `respawn_reuses_or_reissues` | `delete` → `--remove`; re-spawn restores the registration without any CA request; foreign webroot → `--issue --force` |
| `respawn_moves_old_registration` (`pebble-move.e2sp.test`) | a registration with the site directory, removed or active: reused without any CA request, then renewed through `/var/lib/e2sp/acme` |
| `registration_without_webroot_is_told` (`pebble-bare.e2sp.test`) | acme.sh cannot renew an active registration with an empty `Le_Webroot`; `spawn --ssl` reuses it with a warning |
| `refused_validation_reverts_{spawn,update}` | DNS failure: checklist shown, rollback, unregistered (or an older registration kept); re-run works |
| `recovery_unregisters_an_undone_certificate` (`json-up-pebble.e2sp.test`) | `recovery` of an `update --ssl` that was taken back: `acme.sh --list` has the domain no more; a later `--ssl` works |
| `failed_reload_reverts_spawn` | failing reload command: rollback; re-run reuses the certificate |
| `rate_limit_reverts_spawn`, `bad_nonce` | 429 reason and retry time shown, rollback; one `badNonce` retried by acme.sh, 20 in a row end it (~23 s) |
| `refused_spawn_keeps_the_earlier_webroot` (`pebble-earlier.e2sp.test`) | a registration from before a refused `spawn` has its own webroot again |
| `interrupted_issue_leaves_token` (`update`), `issue_timeout_leaves_token_and_rolls_back` | Ctrl-C and time limit during the challenge: no process left, but the HTTP-01 token stays in `/var/lib/e2sp/acme` for good (known, see the plan) |
| `failed_update_of_old_config_can_renew` (`pebble-old.e2sp.test`) | `update --ssl` of an e2sp 0.1.x site that the CA refuses, with and without an earlier registration, or whose last `nginx -t` fails: where a registration is left, a renewal works |
| `interrupted_spawn_leaves_nothing_in_the_site` (`pebble-killed.e2sp.test`) | the same with `spawn`: the token stays in `/var/lib/e2sp/acme`, and a renewal works |
| `challenge_locations_renew` (`challenge-renew.e2sp.test`) | forced renewal with the site directory and with `/var/lib/e2sp/acme` as webroot, over port 80 and through a redirect to HTTPS |

Not covered: public DNS, Let's Encrypt's own limits and wording, IPv6 validation, acme.sh's cron.

## ACME challenge tests

`test_challenge_*_as_root` (domains `challenge-*.e2sp.test`): `locations_serve_tokens` (fake acme.sh, `E2SP_E2E=1` only, as it replaces `/var/lib/e2sp`): both server blocks serve a token from `/var/lib/e2sp/acme` or else from the site (`text/plain`, as tokens have no extension); a missing one is a 404 and PHP files are sent, not run, also without that directory and behind a redirect of port 80. `dir_is_created_once` and `probe_*` (unit tests, `E2SP_E2E=1` only, `challenge-probe.e2sp.test`): the directory is created, then left as it is, and refused with a foreign owner; the probe tells current from old configs over HTTP, HTTPS and a redirect, names each failure, and is not fooled by old workers right after a reload. `legacy_site_keeps_working` (also in the Pebble leg): `update --ssl`, `--php`, `deactivate`, `activate` and `delete` on configs of e2sp 0.1.x. `respawn_moves_old_registration`: a reused registration gets `/var/lib/e2sp/acme` without `--issue`. `update_of_old_config_moves_it` (also in the Pebble leg): `update --ssl` on such a config adds the new locations, whichever directory the registration names, and renewals use the new directory.

`json_spawn`: `spawn_failure_keeps_an_earlier_webroot`, `spawn_warns_about_renewals` (another config answers for the site, on one address or all, or serves only the site directory, the domain conf is a symlink, the registration is somebody else's, or has no webroot) and `spawn_refuses_an_unsafe_challenge_directory`.

## Tests of acme.sh's two directories

`test_two_keys_*_as_root` (domains `two-keys-*.e2sp.test`, also in the Pebble leg): a certificate with an RSA key in `<d>/` next to one in `<d>_ecc/`. `issue_beside_an_rsa_leftover`: `spawn` and `update --ssl` find the new certificate, and later ones reuse it; `failure_unregisters_the_new_certificate`; `failed_update_of_old_config`: the new challenge locations go if no registration is left, and stay for an earlier RSA one; `spawn_moves_both_registrations`, `refused_spawn_keeps_both_webroots`, `delete_unregisters_both` (also with `--force`, and behind an empty `<d>/`), `delete_goes_on_after_a_failed_removal`; `prefer_the_certificate_the_site_renews`: not the one with a foreign webroot, unless it is alone, and never a new order; `printed_renewal_command_works`: the command for an expired certificate next to an empty `<d>/` (run by the real acme.sh only). `test_pebble_two_keys_renew_and_unregister_as_root`: the same with two real certificates, renewed by the real acme.sh; `test_pebble_two_keys_site_gets_the_renewable_one_as_root`: acme.sh's `--cron` renews the one the site got. `json_spawn`: `spawn_recovery_unregisters_beside_an_rsa_directory`.

## Tests of a refused re-issue

`test_refused_reissue_*_as_root` (domains `reissue-*.e2sp.test`): `is_reported_and_replaced_once` (also in the Pebble leg): acme.sh leaves an older certificate next to a new key; `spawn` and `update --ssl` report the refusal, the next run orders exactly one certificate, and that one is reused. `with_a_kept_key_is_no_success`: the same for an acme.sh that keeps the key.

## Lifecycle tests

`test_lifecycle_*_as_root` (`tests/integration_tests.rs`, block `P6.4`; domains `life-*.e2sp.test`) and the managed-marker guard tests `test_guard_*_as_root` (block `P6.6`; domains `guard-*.e2sp.test`), plus `test_list_shows_broken_symlinked_configs_as_root` (domains `list-*.e2sp.test`), cover every command; each test is refused if any state of its domains exists and is cleaned up by drop guards. HTTP checks use `curl -H 'Host: <d>' http://127.0.0.1`.

| Test | Covers |
| --- | --- |
| `spawn_list_delete` | WP spawn (302 to `/wp-admin/install.php`, DB) + `--no-wp` (200 landing page, no DB); `list` lines of both; `delete` leaves no conf, dir or DB |
| `deactivate_activate_update_delete` | `deactivate` (renamed conf, files kept, not served, listed deactivated; second run no-op; `update --wp` refused as "is deactivated") → `activate` → `update --wp` on the static site → `delete` |
| `delete_revokes_db_grant` | WP `spawn` grants `wordpress@localhost` on `wp_<site>`; `delete` drops the DB and revokes that grant (`mysql.db` row gone); deleting a `--no-wp` site (no grant) prints no revoke warning. `test_x67_setup_failure_revokes_db_grant_as_root` checks the same after a reverted spawn |
| `delete_deactivated_site` | `delete` of a deactivated site drops dir + DB and its `.conf.deactivated` |
| `unmanaged_config_untouched` | hand-written conf (no marker) + dir + SSL dir + DB with a table: listed as unmanaged; `update --wp/--php/--setup/--ssl`, `deactivate`, `activate` (on the test-renamed conf) and `delete` (± `--force`) all refused with conf bytes, recursive dir listings (size + mtime) and table list unchanged |
| `named_profile` | root 0600 `/etc/e2sp/config.toml` with a named profile, applied by `spawn --setup --profile` and `update --wp --setup --profile`. Runs only with `E2SP_E2E=1` (else `SKIPPED`), refuses an existing config file, removes its own |
| `guard_unmanaged_deactivated_config_untouched` | hand-written `.conf.deactivated` alone: `activate`, `delete` (± `--force`), `update --wp` refused, everything unchanged; `deactivate` no-op |
| `guard_managed_and_hand_written_pair` | managed deactivated site + hand-written `.conf`: `activate` refused ("has both"), `deactivate`/`delete` (± `--force`) refused (unmanaged); after removing the hand-written file `delete` leaves nothing |
| `guard_delete_removes_both_managed_configs` | two managed copies: `deactivate` (uppercase name) / `activate` refused ("has both"), site still served; `delete` removes both |
| `guard_no_config_leftovers_refused_then_forced` | hand-written site served by `<d>-custom.conf` + e2sp-named dir, SSL dir, DB: `delete` refused ("does not exist", leftovers listed), nothing changed, still served; `delete --force` refused while the custom conf's `root` is the dir; once it no longer uses it, `--force` removes the leftovers, never the custom conf; next `delete` exits 0 |
| `list_shows_broken_symlinked_configs` | dangling `.conf.deactivated` symlink and one to a directory: `list` shows both as `(deactivated) - not managed by e2sp (symlink)` |
| `guard_symlinked_config_refused` | `<b>.conf` and `<c>.conf.deactivated` symlinks to site A's managed conf: `delete` (± `--force`), `deactivate`, `activate`, `update --wp` refused; links, A's conf bytes and A's service unchanged |
| `guard_shared_database_name` | `guard-col-a` (WP: test-made `wp-config.php`) and `guard.col.a` share `wp_guard_col_a_e2sp_test`: WP `spawn` of the second refused up front; its `delete` (± `--force`) exits 0, only noting the DB as used by `guard-col-a`; `update --wp` of a static `guard.col.a` refused up front; its managed delete keeps the DB; deleting `guard-col-a` drops it |
| `guard_legacy_mixed_case_site_refused` | `Guard-Leg.e2sp.test.conf` + dir: `spawn guard-leg…` (WP / static), `delete` (± `--force`), `deactivate`, `activate`, `update` refused with a letter-case hint, both untouched |
| `guard_delete_without_acme_sh` | acme.sh hidden from `PATH`: `delete` of a static site exits 0 and leaves nothing; `delete` of a never-existing name exits 0 |

`test_p69_*_as_root` (block `P6.9`; domains `p69-*.e2sp.test`, need `openssl`): `delete` (± `--force`) refused while another config loads the site's SSL dir (managed site; a `<site>-custom.conf` for a name without e2sp config; a `sites-enabled` file, an `include`d snippet, a path relative to `/etc/nginx`, `./ssl/…`, `//` and `/./` spellings), `nginx -t` still passing; a legacy case variant gives no hint for an already deactivated site; `delete --force` removes a dangling site-root symlink; a static namesake never keeps a WP site's DB (the static site's delete keeps it); a managed `.conf.deactivated` blocks `spawn`.

`test_hanging_nginx_ends_at_the_limit_and_undoes_as_root` (a stub on `PATH` hangs one nginx call of six parallel commands; takes the real 60 s limit; to overlap although e2sp has a host lock, each run's lock file is deleted once the run has it, `let_the_next_run_overlap`) and `test_delete_reads_large_nginx_dumps_and_refuses_cut_ones_as_root` (3 MiB and 65 MiB `nginx -T`) use `nginx-*.e2sp.test` domains.

`test_unload_*_as_root` (domains `unload-*.e2sp.test`; the first two need the fake acme.sh): after a reverted `spawn`, nginx answers the name like an unknown host. Also after a first reload that reaches nginx but is killed at the real 60 s limit. If another config broke meanwhile, or nginx fails or hangs (same limit) in the rollback, everything is still removed and one line names the cause and the command to run.

`test_restored_php_switch_*_as_root` (`restored-php.e2sp.test`, fake acme.sh required): another config breaks right after acme.sh's reload during `update --php --ssl`; the config file is restored, nginx still runs the new PHP version, the output says so, and the printed reload fixes it.

## Recovery tests

`cli::recovery` (domain `recovery.e2sp.test`), as root: every command of `error.recovery` runs as pasted and together they leave nothing of a real `--ssl` site with a database (also in the Pebble leg); the rollback does the same and reports its steps; with the database server gone it reports `partial`, and its commands finish the job later.

## Update error test

`update_errors_have_code_and_state_as_root` (`cli::update`, domain `update-codes.e2sp.test`, `E2SP_E2E=1` only): code, state and text of a failed `update` that no output shows yet, with one failure, with one next to a step that worked, and with two. Offline, no certificate is requested.

## Repeated update tests

`test_repeat_of_a_killed_{php_switch,ssl_update}_*_as_root` (domains `killed-*.e2sp.test`; the second needs the fake acme.sh, the first PHP 8.3 and 8.5): nginx kills e2sp (`kill -9`) in place of the last reload. The repeat finds nothing to change on the disk, but succeeds only once nginx really runs the new PHP version or serves HTTPS.

## Download mirror tests

`test_mirror_*_as_root` (domains `mirror-*.e2sp.test`; write `/etc/e2sp/config.toml`, so `E2SP_E2E=1` only, else `SKIPPED`): `download_url_is_used_by_spawn_and_update` (a pinned `wordpress.org/wordpress-<ver>.tar.gz` is what `spawn` and `update --wp` install; output names only the host); `refused_url_changes_nothing` (an `http://` URL stops `spawn` and `update --wp` before any change, naming the rule, never the URL; `spawn --no-wp` still works).

## Site tree hardening tests

`test_tree_*_as_root` (domains `tree-*.e2sp.test`): links into a throwaway root-owned directory. `update --wp` refuses a symlinked `wp-content`/`uploads` before installing; one planted during a `spawn`'s download fails and reverts it; symlinked and hard-linked files keep their owner; a site root symlinked by the admin still works, and `delete` removes only the link; with `/var/www/html` writable by others that link is refused, naming the directory (`E2SP_E2E=1` only).

`test_open_*_as_root` (domains `open-*.e2sp.test`, `E2SP_E2E=1` only): `/var/www` and `/var/www/html` get the open modes of the QA server, restored on drop. As `www-data`, the tests replace `/var/www/html` by a link before or during a run (stubs of `nginx` and `acme.sh` choose the moment), or move private files of root or another user into a site, as `wp-config-sample.php` or as the site root: nothing behind the link changes, nothing private is handed over, copied or removed, `delete` still removes everything else, and no printed command for root goes by path. Normal life with these modes and umask `077` works, as does a link that root made.

## Early refusal tests

`test_early_*_as_root` (domains `early-*.e2sp.test`; the SSL ones need the fake acme.sh): `spawn` refuses an existing SSL path (directory, file, dangling symlink), an existing database and a 62-character name, with host listings, certificate bytes, table rows and grants unchanged and no `--issue`; it works once the leftover is removed. No `DROP` is suggested when another site's `wp-config.php` names the database. A dangling symlink at the site directory path is refused too. A static site with a 62-character name can be deleted (with a test-made `server_names_hash_bucket_size`). An SSL directory or database created by another process after the check survives the rollback (`nginx`/`curl` shims on `PATH`), and so does an earlier acme.sh registration. With the MySQL socket hidden (`E2SP_E2E=1` only) a WordPress `spawn` changes nothing and a static one works.

## Frozen database server test

`test_frozen_server_ends_create_and_drop_at_the_limit` (`src/utils/db.rs`, `E2SP_E2E=1` only): stops the server (`SIGSTOP`) and fills its accept backlog, so that `connect()` itself blocks; creating and dropping a database both end at a 1 s test limit, and after the server resumes nothing has changed.

## Setup + SSL tests

`test_x67_*_as_root` (block `P6.7`; domains `x67-*.e2sp.test`, fake acme.sh required; the two that write `/etc/e2sp/config.toml` also need `E2SP_E2E=1`): `spawn --setup --ssl`, `update --ssl --setup` and `update --wp --ssl --setup` install with an `https` site URL; the `update --setup` re-run hint drops flags whose feature exists and works as printed; `update --wp --setup` on an installed site is refused before any change; after a (simulated) restore the kept certificates block `--ssl` until removed as the message says; a failed setup (invalid locale) reverts the spawn with and without `--ssl` (acme.sh unregistered). Profile secrets never appear in the output.

## Non-admin user tests

`test_non_admin_*_as_root` (domains `nonadm-*.e2sp.test`, `E2SP_E2E=1` only: they write `/etc/e2sp/config.toml` or replace the WP-CLI phar by a logging wrapper that can fail `user create` before or after running it): both users of `spawn --setup` and `update --wp --setup` have the right role and can log in (WP-CLI and `wp-login.php`), no password in a WP-CLI argv or environment; custom profile values, `non_admin = false`, a login collision refused before any change; a failed creation reverts the spawn, while after `update` the printed commands finish it.

## WordPress https URL tests

`test_urls_*_as_root` (domains `urls-*.e2sp.test`, fake acme.sh required): `update --ssl` on an installed WordPress switches `siteurl`/`home`, is a no-op when nothing is left and finishes a partial switch without a new certificate; other host, custom port, `WP_HOME` (literal and built from the request), multisite and a site that does not load are only warned about; a not-installed WordPress is unaffected; a vetoed write exits 1, keeps SSL and prints a command that works as printed; an option overridden by a plugin does not block the other; look-alike commands and 8 MiB printed by the site are quoted and cut; a commented-out HTTPS block never switches, and `update --setup` then installs with `http` and a warning. With `E2SP_E2E=1` only: an expired certificate refuses the first-time, resumed and no-op `--ssl`; a missing `openssl` is named as such; WP-CLI moved away (SSL succeeds with a warning), a failed final reload and an occupied port 443 (URLs wait for the re-run), the no-op with custom `listen` addresses (IPv6 when available), `--php` and `--wp --setup`.

## Unwritable output tests

`test_unwritable_output_*_as_root` and `test_reader_leaving_midway_*_as_root` (domains `pipe-*.e2sp.test`; the failing spawns need the fake acme.sh, the last one also `E2SP_E2E=1`): with stdout and stderr closed or on `/dev/full`, `spawn`, `list` and `delete` complete and exit 0; a failing `spawn` whose reader is gone (stderr, both, or stdout after its first line as with `| head -1`) exits 1 and leaves nothing behind. `lost_login_is_reported`: `spawn --setup` and `update --setup` whose login cannot be written (`/dev/full`, a reader that left, a nearly full non-blocking pipe read only after the run) exit 1, keep the site and print commands that set new passwords, run here as printed; `with_profile_passwords` (`E2SP_E2E=1` only): nothing is lost, exit 0.

## JSON contract tests

`list_*_as_root` (`tests/json_contract.rs`, `E2SP_E2E=1` only, else `SKIPPED`): the whole `list --json` document for every kind of site next to configs with hostile names and contents, without `conf.d` (moved aside), with a file or a symlink loop in its place, and with an unreadable config or directory (`setpriv` drops root's permission override). They write to `conf.d` but never reload nginx. The cases without root run in plain `cargo test`.

`*_as_root` in `tests/json_spawn.rs` (domains `json-*.e2sp.test`, `E2SP_E2E=1` only, those with SSL need the fake acme.sh): how each `spawn --json` ends. Failures are made as in the golden tests below (`tests/support/spawn_env.rs`). Some documents and logs are golden files too, in `tests/golden/json/spawn/`. A script in place of the phar records what WP-CLI gets, so the tests know the passwords and look for them in the log, in every process of the container and in its files. The `--setup` tests download wordpress.org; `first_reload_killed_at_its_limit` waits 60 s.

`*_as_root` in `tests/json_delete.rs` (domains `json-*.e2sp.test`, `E2SP_E2E=1`, fake acme.sh): how each `delete --json` ends, with golden files in `tests/golden/json/delete/`. Every `recovery` runs as pasted. Directories that another config uses through a symlink, or is a symlink into, must stay. Temporary config files of a killed run are test-made, next to look-alikes that must stay. One test takes the `GRANT OPTION` from MySQL's `root` for a moment, so that the grant of a dropped database stays.

`*_as_root` in `tests/json_toggle.rs` (domains `toggle*.e2sp.test`, `E2SP_E2E=1` only): how each `activate --json` and `deactivate --json` ends, offline; golden files in `tests/golden/json/toggle/`. A rename that breaks the configuration is made with the real nginx, also in the way only `nginx -t` notices, and must be undone; `recovery` is run as given, and nginx must then serve the site or not.

`*_as_root` in `tests/json_update.rs` (domains `json-up-*.e2sp.test`, `E2SP_E2E=1`, fake acme.sh): how `update --json` ends for each kind of failure, with golden files in `tests/golden/json/update/`; offline, WP-CLI is `SimulatedWpCli`. The strict reader also checks that `error` follows from `steps`. `recovery` runs as pasted, and an update killed at its reload or during its setup is repeated. SSL directories that another config uses (also through a symlink, or as one into them) or may use, and HTTPS that is disabled or has an expired certificate, are test-made. Sites with the config of e2sp 0.1.x (`legacy_config_of`) go through every end of `--ssl`, a kill included: never an old config with a registration. A symlink of another user in a default block refuses no site, also next to common texts with `$host`; a block that serves the site does, also through an `include` or port 443 of a wildcard. A repeated `--ssl`, or `recovery`, moves the registration that a failed one left, also on a site that an interrupted `--setup` keeps closed. `update_runs_nothing_slow_before_setup` and `spawn_runs_nothing_slow_before_setup` (`json_spawn`): scripts in front of nginx, acme.sh, curl and openssl notice if one runs between the files of WordPress and its setup, when anybody could take the site over. For each document with passwords the tests check that they are in no other field and not in the log, also when WP-CLI prints them. Six tests download wordpress.org: there the returned logins must work, and the commands in `details` finish a partial setup. Three of them interrupt the real `core install`, or play that, before WordPress has its address: `recovery` makes the repeat work, and holds no command as soon as a table has a row or is not WordPress's own, there is a routine, event or trigger, the site's account may not see everything, or another site may use the database.

`*_as_root` in `tests/json_migrate.rs` (domains `json-move-*.e2sp.test`, `E2SP_E2E=1`, fake acme.sh, offline): how `migrate-acme --json` ends, with golden files in `tests/golden/json/migrate/`; `recovery` runs as given. A stub in place of nginx writes acme.sh's old record back during the run (`cron_writes_back`). `skipped` needs a run of 20 minutes and is only a unit test. That `activate` and `update --ssl` name the command is in `json_toggle` and `json_update`.

## migrate-acme tests

`*_as_root` in `tests/migrate_acme.rs` (domains `migrate-*.e2sp.test`, `E2SP_E2E=1`, fake acme.sh, offline): `migrate-acme` on sites with the config and registration of e2sp 0.1.x (`respawn_legacy_https`). After each failure, and after `kill -9` at `nginx -t`, the reload and the question to nginx, a file in the webroot that acme.sh would use is served, and a repeat finishes the site. A port in use makes nginx keep its old config while the site fakes the right answer: nothing moves, neither with `update --ssl`. With the real acme.sh (`test_pebble_migration_*`, `tests/integration_tests.rs`): root writes through a planted symlink before, not after; renewals; an HTTPS block written by hand; a deactivated site moves, is activated and renews, also behind a redirect, and one without a proof stays as it is.

Deactivated sites: `a_deactivated_site_without_a_proof_stays`: one config per reason; `a_killed_move_of_a_deactivated_site_can_renew`: a pipe in place of acme.sh's record stops e2sp between its two changes, then `kill -9`. `the_end_of_a_run_finds_what_is_still_exposed`: a stub writes the old record back during the run, as acme.sh's cron can; the record of a foreign domain is only told.

## Reload proof tests

`nginx::reload_proof`: `the_running_nginx_proves_its_reloads_as_root` (also right after other reloads; a port in use is refused); `workers_that_start_slowly_prove_the_reload_as_root` (`E2SP_E2E=1` only): 2,000,000 `worker_connections` make the start of the one worker slower than the 100 ms after which the master is idle. For seconds it needs about 1 GB of memory per worker, two of them during a reload.

## Closed site tests

`*_as_root` in `tests/closed_site.rs` (domains `closed-*.e2sp.test`, `E2SP_E2E=1` only; all download wordpress.org): what a stranger can ask for (`install.php`, `setup-config.php`, …) gets a 503 and changes nothing while e2sp is stopped at a given moment, so no race has to be won. `closed_before_there_is_a_config`: `CREATE DATABASE` waits for a global read lock, i.e. the files are there without a `wp-config.php`; then e2sp gets `kill -9`. `closed_until_core_install_has_run`: a WP-CLI that waits before `core install`; also killed there, and a failing one; opened at once although PHP had the closed file in OPcache. `half_installed_closed_site_is_completed_by_a_repeat`: `core install` dies at four points. `site_that_cannot_be_opened_is_a_failure`. `reused_name_*`: PHP-FPM 8.5 keeps the open `wp-config.php` of a deleted site in OPcache (settings in `conf.d`, taken back on drop): refused with `validate_timestamps=0` until PHP-FPM is restarted, waited for with `revalidate_freq=20`, also if the new site has another PHP version. `setup_of_a_closed_site_asks_php_first`: the same before `update --setup` of a site that is closed already. `opened_site_that_php_keeps_closed_is_told`: `restrict_api`. `interrupted_setup_*`: users of another profile or of somebody else are never "completed", and the printed ways out work. `passwords_with_quotes_work_after_every_setup`: at `wp-login.php`. `archive_with_a_config_leaves_the_site_closed`, `database_of_a_killed_setup_has_a_way_out`, `default_permalinks_are_those_of_wordpress` (writes `/etc/hosts`). `site_that_was_never_closed_needs_no_writable_config`: `update --setup` with a `wp-config.php` that is a symlink, not UTF-8 or 2 MiB large.

## README example tests

`*_as_root` in `tests/readme_examples.rs` (domains `readme-*.e2sp.test`, `E2SP_E2E=1` only, `complete_as_root` and `done_flags_as_root` need the fake acme.sh): the shell examples of the README's "Use from scripts and agents", taken from its text, run as written in every branch, with a `sudo` that takes `-n`. They are why the image has `jq`. `finish_setup_as_root` downloads wordpress.org, the others are offline.

## Host lock tests

`*_as_root` in `tests/json_lock.rs` (domains `lock-*.e2sp.test`, `E2SP_E2E=1` only, three need the fake acme.sh): the test itself or a slowed-down run has `/run/e2sp.lock`. A `spawn` waits, changes nothing and goes on after the release; two spawns of one name; `--wait 0` (also as documents) and an expired wait for every command; Ctrl-C while waiting; `kill -9` during `acme.sh --issue` (only e2sp has the file open, the lock is free while a grandchild lives on); the rollback has the lock, writing the login or the document does not; a symlink, a directory, a file open to others or of another user as lock file. `every_command_works_under_the_lock` runs `spawn`, `deactivate`, `activate`, `update` and `delete`, the first four also with a failure to undo: stubs of nginx, acme.sh and curl note for each call whether the lock is held, and a process that waits for the lock records the site's files and database at the release, which must be the final state.

## Golden output tests

`golden_*_as_root` (`tests/human_golden.rs`; domains `golden-*.e2sp.test`, `E2SP_E2E=1` only, the SSL ones need the fake acme.sh) compare e2sp's whole stdout and stderr, and its exit code, with `tests/golden/human/<case>.{stdout,stderr}`; the cases without root run in plain `cargo test`. Masked: the e2sp path, generated passwords (exactly 24 letters or digits), date and pid of nginx's messages, the WP-CLI version, the name of a challenge file. Not checked: how the two streams interleave. The files also hold nginx's and the fake acme.sh's own messages, so an update of those can change them. `golden_spawn_{refusals,unreadable_directories,steps_fail,ssl_steps_fail,wordpress_steps_fail,rollback_fails}` make each check and step of `spawn` fail once, `golden_delete_{sites,leftovers,refusals,steps_fail,nginx_fails}` those of `delete`, `golden_toggle_*` those of `activate` and `deactivate`, `golden_update_*` those of `update` and every end of its URL switch and setup, offline: scripts on `PATH` replace nginx, acme.sh and curl (which delivers a tiny archive), `setpriv` and `ulimit` take rights and file size away, and the MySQL socket is replaced by a file. A failing WP-CLI command is injected by a script in place of the phar (`FailingWpCli`; `SimulatedWpCli` also plays the installed WordPress), and the `preflight` cases also write `/etc/e2sp/config.toml` and hide or chmod programs for a moment, so apart from the wordpress.org download nothing depends on a live service.

Regenerate after an intended change of the output, then review `git diff`. These runs always end as failed, and a case that is no longer used must be deleted by hand:

```bash
E2SP_UPDATE_GOLDEN=1 cargo test --test human_golden  # as a normal user: cases without root
# Steps 1-3 above, with `-e E2SP_UPDATE_GOLDEN=1` for `docker run` and `-- golden_` (`-- spawn_` for `tests/golden/json/spawn/`, `-- delete_` for `delete/`, `-- toggle_` for `toggle/`, `-- update_` for `update/`, only the binary `json_migrate` and no filter for `migrate/`) at the end
```

## CI

The reusable `.github/workflows/e2e.yml` (jobs in parallel: `E2E (nginx)` = MariaDB and `E2E (nginx-mysql)`, both the full suite with the fake acme.sh in 4 [shards](#sharded-run); `E2E (nginx-pebble)` = the acme.sh tests with the real one) runs the steps above on `ubuntu-24.04` (x64). `ci.yml` calls it (`e2e / E2E (…)`) for every push/PR on `develop`, the weekly schedule and manual dispatch, as part of the `CI` gate (`develop` has no branch protection, so it does not block merges); `release-cli.yml` calls it before publishing a release. Differences from the local commands: the image is built with buildx, cached in the GHA cache (scope `e2e-<variant>`) and never pushed; the log shows a line when a container starts and ends, and its console output after that, one group each (on a timeout: what each wrote so far); on failure every container's `/var/log` and console output are uploaded as artifact `e2e-logs-<variant>` (7 days; also when a retry passed); if a container fails and its output holds e2sp's wordpress.org download error with a curl network exit code (`Command failed with status exit status: <6|7|18|22|28|35|52|56|92>:`, i.e. after e2sp's own curl retries), that container's run is retried once in a fresh one (`e2sp-e2e-<shard>-retry`, logged as a warning), which must pass. Any other failure fails at once. New variants join through its `matrix.include`.
