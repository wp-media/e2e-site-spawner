# Plan: ACME challenges outside the sites

**Status (2026-12-24):** P1-P4 done. P5 and P6 open. One question [waits for the user](#open-question).

## TLDR

- **The hole:** the real acme.sh runs as root and writes its HTTP-01 token by path into `<site root>/.well-known/acme-challenge`. Site roots are `0777`, so any local user or site PHP can redirect that write. Reproduced: a root-only file became world-readable for good, and root created and deleted a file in a root-only directory.
- **The fix:** acme.sh writes to the root-owned `/var/lib/e2sp/acme`. nginx looks there first and **falls back to the site directory**, so a site whose config is new but whose registration is old still renews.
- **Existing sites** need a migration of nginx config and acme.sh registration, without a new certificate: `e2sp migrate-acme`. **Until it has run they stay exposed**, deactivated ones too.
- Six small phases. P3 and P4 are released together.

## Open question

Explicit command `e2sp migrate-acme`, run once after the upgrade, or automatic migration of all sites by the first run of the new e2sp? **Recommended: the command.** Automatic cannot be forgotten, but a command for one site would then change the configs of others. Blocks P5 and P6 only.

## Facts (by experiment)

Real acme.sh 3.1.8 with Pebble in the e2e image, unless another version is named. "Source" = read, not run.

**Attack, as `www-data`**

| Attack | Webroot = site | Webroot = `/var/lib/e2sp/acme` |
|---|---|---|
| `acme-challenge` is a symlink to a `0700` root directory (no race) | root creates and deletes the token there | directory untouched, renewal works |
| token swapped for a symlink to a `0600` root file before `chmod a+r` | file is `0644` on the first try | 3 tries: nothing to swap |

**acme.sh and its webroot**
- Creates missing directories, writes the token, runs `chmod a+r`, then `rm -rf`. It removes `.well-known` or `acme-challenge` whole if they did not exist before; only its own token if they did. In a shared directory that could remove another site's token, and versions before 3.1.1 create directories with cron's umask. **So e2sp creates both levels in advance.**
- Stored as `Le_Webroot='<path>'` in `/root/.acme.sh/<site>[_ecc]/<site>.conf`: plain, single quotes. `--renew` and `--cron` read it and write it back.
- **No command changes it without issuing:** `--issue -w <new>` skips before saving; `--force` issues (rate limits). e2sp must edit that line. Tested with `--renew --force` on 3.0.0, 3.0.7, 3.1.1, 3.1.8, 3.1.9, and `--cron --force` on 3.1.8. 2.8.8: same code (source).
- **An issuance does not prove that the webroot is served:** if the CA still counts an earlier validation of the domain, acme.sh skips the challenge (`already verified, skipping`; source). So e2sp probes after every `spawn --ssl`, not only after a reuse.
- **Race:** an edit in the first moments of a running renewal of the same site is overwritten. acme.sh has no lock.
- Parallel acme.sh runs can fail (`wrong status`), also with separate webroots. Not new; `--cron` works one by one.
- <a id="two-directories"></a>**Two directories per domain:** `<home>/<site>` (RSA key) and `<home>/<site>_ecc` (ECC key), each with its own conf; `--cron` renews both. Run on 3.0.0, 3.0.2, 3.0.7, 3.1.1 and 3.1.8, `--issue` on 3.0.2, 3.0.7 and 3.1.8:

  | Directories | `--info`, `--install-cert`, `--remove` without `--ecc` | with `--ecc` | `--issue` (no `--keylength`) writes to |
  |---|---|---|---|
  | none | RSA (`--info` names it, the others fail) | ECC (same) | ECC |
  | RSA only | RSA | `--info` names ECC, the others fail | ECC, **not where `--info` looks afterwards** |
  | ECC only | ECC; **before 3.0.7 RSA, so the others fail** | ECC | ECC |
  | both, or ECC and an empty RSA directory | RSA (empty: the others fail) | ECC | ECC |

  - Before 3.0.7 (seen on 3.0.2; same code in 2.8.8 and 3.0.0, source) `--issue` always writes to RSA. The change came between 3.0.2 and 3.0.7. 3.0.0 has no `--info`.
  - "Fails" is exit 1. `--issue` without `--force` fails on a leftover key in the directory it writes to; one in the other directory does not matter.
  - So for a certificate with an ECC key **only `--ecc` always finds it**, and no command names both.
  - e2sp itself was run by hand with all five versions and with a custom `CERT_HOME`, with and without both directories left over: `spawn --ssl`, `delete`, reuse, failing `spawn`.
- **`--issue --force` replaces the domain key before the CA answers** if `Le_Keylength` in the conf is not that of the new key, so always after `--remove` (3.0.7 and 3.1.8). A refusal then leaves the older certificate next to a new key:
  - acme.sh keeps no copy of the old key: `backup/` only gets installed files that `--install-cert` overwrites.
  - Cron does not repair it: an active registration in that state is skipped (`Skipping invalid cert`). `--renew` by hand or the next `--ssl` does.
  - So e2sp reuses a certificate only if it is for its key (`utils::ssl::certificate_matches_key`), and after `--issue` accepts only a new one. 3.0.2 keeps the key (3.0.0: same code, source): there the old pair is reused by the next run.
- With the new webroot a renewal opens nothing under `/var/www` (`strace`), only `stat`s on the current directory.

**nginx** (the first five rows are root tests: `test_challenge_locations_serve_tokens_as_root`, `test_pebble_challenge_locations_renew_as_root`)

| Case | Result |
|---|---|
| token in the new directory / only in the site / in both | served / served by the fallback / the new directory wins. `text/plain`, as acme.sh's tokens have no extension; a known extension keeps its type (`a.html`: `text/html`), as before |
| in neither | 404, never the site's front controller |
| `*.php` below the path, `index.php` of the directory | the source is sent, never run |
| `/var/lib/e2sp/acme` missing | the fallback serves |
| `return 301 https://…` added to port 80 by hand | the HTTPS block answers the CA, so **both blocks need the locations** |
| config old, registration new | renewal **fails (404)**: this state must never occur |
| config new, registration old | renewal works, site still exposed |
| HTTPS block without the locations, reached through a redirect | worked with the site as webroot, **404 with the new one**. `nginx -t` cannot see it (reproduced on a deactivated site) |
| site deactivated | renewal fails, but root still writes into the site: exposed |

**Old config text:** the challenge lines (HTTP) and the insertion point (HTTPS) are the same in every template of the git history (from `53c53a1` on, so in 0.1.0-0.1.2 and early builds of 0.2.0); only the markers and the PHP socket changed. So exact text matching covers every unedited site.

## Rules

- `/var/lib/e2sp`, `acme`, `.well-known`, `acme-challenge`: `root:root` `0755`. `/var/lib` must be a real root-owned directory, not group/world-writable. A symlink or foreign owner is refused, never repaired. `delete` and rollback keep the directory (shared).
- **Never an old config with a new registration**, not even after a failure: the renewal would fail weeks later, and nothing says so (one known gap: `settle_left_over` in P4). So: config first, registration last; undo in reverse; if the registration cannot be taken back, the new locations stay.
- **Served before, so served after.** The registration changes only once e2sp has seen, or can prove from the text, that every server block of the site that may answer the CA serves the new directory (what it cannot see: [addresses](#addresses)).
- Exact text or nothing: an edited config is never changed.
- A token left by a killed acme.sh stays there for good: public and tiny, documented, no cleanup code.

## Phases

Every phase ends with the validation suite of `CLAUDE.md` green, root tests on MariaDB and MySQL, and the Pebble leg.

| Phase | Depends on | Parallel with | Effort | Difficulty |
|---|---|---|---|---|
| P1 nginx text: **done** | - | P2 | S | low |
| P2 directory and probe: **done** | - | P1 | S | medium |
| P3 new webroot of `spawn --ssl`: **done** | P1, P2 | - | M | medium |
| P4 `update --ssl` on old http-only sites: **done** | P3 | - | M | high |
| P5 `migrate-acme` | P4, user | - | M | high |
| P6 JSON, warning, docs | P4, P5 | - | S | low |

Stack: no new dependency. Rust 1.100 std and the crates in `Cargo.toml`, nginx, `curl`, acme.sh.

### P1: nginx text (done)

New sites and new HTTPS blocks have the locations. What later phases use:

- `constants::ACME_CHALLENGE_ROOT`.
- `nginx::challenge` (pure):
  - `ChallengeLocations::of(config, site_root)`: `Old`, `New` or `Unknown` for the port 80 block and, if there, the HTTPS block.
  - `.migrated()`: the state to migrate to; `None` if the port 80 block is unknown (change nothing). An unknown HTTPS block stays unknown (warn).
  - `with_locations(config, site_root, wanted)`: does it. **Undo: pass the state `of` the config before.** Exact also for mixed configs, and keeps a PHP switch made meanwhile.
  - `lines_to_add(site_root)`: for a person.
- **`https: None` means "no e2sp marker", not "no HTTPS"**: a hand-written block does not show. Ask `https_block::has_tls`.
- Any other mention of `.well-known` in a block makes it `Unknown`: a location for the directory above would lose its tokens to the new one. An `include`d file is not seen at all.
- Root tests that change a config and look at nginx right after: `reload_completely` (`tests/support/mod.rs`). Old and new workers answer side by side for a moment.
- Text that matches can sit in a wrong place (e.g. moved into another block): `nginx -t` must follow every change.
- **Mixed configs exist:** `update --ssl` on an old http-only site gives an old port 80 block with a new HTTPS block.
- **Once released, the text of the new locations is a format**, comments included: to change it, `nginx::challenge` must know the released text too.
- `tests/support/legacy/*.template`: the old templates, for a `legacy_site` helper (`legacy_config` in `tests/integration_tests.rs` fills them in). Never edit them.
- `WithoutChallengeDir` (`tests/support/mod.rs`) gives a root test its own `/var/lib/e2sp`.

### P2: directory and probe (done)

What later phases use:

- `utils::challenge_dir::ensure_challenge_dir() -> io::Result<SafeDir>`: creates what is missing (`0755` under any umask), changes nothing that exists, returns the open `acme-challenge` directory. The error names the refused level (symlink, foreign owner, writable for others, or closed to nginx: then with the `chmod` to run). Every level from `/` on is checked, so a symlinked `/var` or `/var/lib` is refused, too.
- `utils::challenge_probe::check_challenge_served(&dir, &Target { name, scheme, address }, patience)`. `dir` can also be the `acme-challenge` of a site (P5, step 4). `patience`: `CHALLENGE_LIVE_TIMEOUT` (10 s) after a reload, else zero.
  - **Time:** success normally takes 1 s (5 right answers in a row, a new file each time). Whatever the answers are, one call ends within `patience` + 11 s: no request starts later than `patience` + 5 s, and one takes at most 6 s (2 s more if something keeps a killed `curl`'s output open). A host that needs up to 1 s per answer passes.
  - **Reloads:** old workers normally answer for up to 0.22 s after one (300 HTTPS sites), but 3 s with slow DNS, and for good if it fails after `nginx -s reload` exited 0. The probe cannot see that: see [P5](#p5-e2sp-migrate-acme-site_name).
  - **False "not served":** `limit_req` with about 1 request/s and no burst answers the second request with 503. The site stays as it is.
  - **Asked from this host:** `allow`/`deny`, `geo` and `satisfy any` may treat the CA differently. A name without a block of its own is answered by a neighbour's, and all new sites share the directory: served, too.
  - `ProbeFailure { cause, url }` prints as one clean sentence (`Display`), `url` is raw. `ProbeCause`: `NoConnection`, `TimedOut`, `TooSlow` (right, but not 5 in time; no `url`), `TooManyRedirects`, `Tls`, `Status`, `WrongContent`, `Other`; `NoFile` and `NoCurl` say nothing about nginx.
  - Redirects reach only ports 80 and 443 of `address`, for every host; at most 5 (Let's Encrypt: 10, same ports). Not checked: where the DNS really sends the CA.
- **Success proves that the directory is served now, not by what.** The site's PHP runs as nginx's user and can read the file; a symlink in the site to the new directory works as well (root test). So for an `Unknown` config a local user can fake it and later take it away: the renewal then fails. They could always break it, as the site directory is theirs to replace. Where the text can prove it (`ChallengeLocations`), the text decides.
- <a id="addresses"></a>**Which addresses to probe:** every address with a `listen` for port 80 **or 443** in `nginx -T`. Reproduced: port 80 redirects, e2sp's block has `listen 443`, a hand-written one for the same name `listen <server IP>:443` with the old location: 127.0.0.1 is served, the server's address gives 404. A wildcard is asked at the first `127.0.0.N` that no `listen` names (a status page on `127.0.0.1:80` hides it there), `[::]` at `::1`. Skip an address where port 80 accepts no TCP connection: the CA cannot start there.
  - **Not every address must serve the directory** (corrected in P4): Debian's default block on `[::]:80` or a status page would then refuse every site. Where it is not served, a file in the site's own challenge directory decides: served → the site is there, refuse; not served → another site's address, ignore, but warn if a block there names this site. Nobody can tell (`.well-known` is a symlink, 429, 503) → refuse. None serves it → not served.
  - **Both refusals only if the text of the block that answers there has to do with the site** (`nginx::site_tie::SiteTie`), else a warning. Reproduced: with Debian's default block (`[::]:80`, `root /var/www/html`) and an open `/var/www/html`, any local user could link its `acme-challenge` to a site's, which refused `update --ssl` and kept a reused registration in the site. Any PHP of the site can cause "nobody can tell".
    - **Which block answers** (`nginx::listen::WebServers`): as nginx does it, for the last URL (host and port) of the redirects. Address **and port** first: an address with a `listen` only for port 80 gets port 443 from the wildcard. Then the exact name, else every pattern that fits (regular expressions are not evaluated) and the default block. `include`s are resolved from `nginx -T` (`nginx::includes`): the text belongs to the block that includes it.
    - **The site's text:** its exact name in `server_name`; or, in `root`, `alias`, `try_files`, `error_page`, or the new URI of a `rewrite` or `return 30x`, its name in the path; or `set` with its name; or a variable not known to be harmless (`$uri`, `$args`, `$status`, …), e.g. a capture or a `map`, **if the directory can lead to the site** (next item). Not counted: other URLs (`return 301 https://$host…`) and what follows a `?`. A `root` outside of the `server` blocks counts for those without one of their own. A block with `proxy_pass` counts if one that leads to the site listens on another port, a Unix socket or the loopback: nginx in front of itself.
    - **A variable and its directory:** in `root` or `alias` it counts if the text before the first variable is on the way to the site directory (`/var/www/html/$host`, `/var/www/html/a$x`, `$dir`; not `/srv/$host`); in a URI if any `root` or `alias` of the block, inherited and in its locations too, is above, equal to or inside the site directory, or it has none. What nobody has worked out counts: a relative path, `//`, `.` and `..`. Without this rule (reproduced) a neighbour with WP Super Cache (`try_files /wp-content/cache/supercache/$http_host/…`), rocket-nginx (`rewrite .* "$rocket_url"`) or an `alias /usr/share/phpmyadmin/$1` refused every site on whose address it answers, once `.well-known` of the site was a symlink, the neighbour answered 503, or somebody linked its challenge directory to the site's.
    - **Not seen, so only a warning although the CA may end up there:**
      - a `root` or a level below it that is a symlink to the site, or another path to the same directory, also with a variable (`root /srv/$host`, `/srv` → `/var/www/html`);
      - a variable whose value has `..` (`map $host $d { a.test ../a.test; }` with `try_files /$d$uri` below another site), and a `root` that nginx takes from its build because a block has only directories in its locations;
      - what is behind `proxy_pass` but not in nginx (Apache), or in nginx on another public address (that one is asked itself); PHP, Lua or `X-Accel-Redirect` that sends files of the site;
      - `return 301 $new` or `rewrite ^ $scheme$x` where the variable is a path on the same host that leads into the site.
    - **Refused although only a symlink serves the site** (the text may lead there, and nobody can tell it does not): the block with the open directory above the sites (`/var/www/html`) also has a path with an unknown variable (`try_files $my_file …`, a cache plugin's), or no `root` of its own next to one like `/var/www/html/$host` around it; a block with such a path has no `root` at all, or a relative one; on the same address there is a regular expression as `server_name` with a path that counts (`~^www\d+\.x$`, `root /var/www/html/$1`); it is a `proxy_pass` while a block of the site is behind nginx; PHP in the open directory redirects to a hand-written HTTPS block of the site with the old location. All need a config that is unusual next to an open directory; the message names the address.
    - Going on is safe for the core rule (the site's own block serves the directory). A renewal fails only if the DNS leads to such an address: it worked before by somebody's symlink. The warning says so.
  - **Refused on purpose:** `listen … proxy_protocol` on an address of the site, and so many addresses without an answer that the time ends.
- A killed run leaves a file of 43 random characters, like the token of a killed acme.sh. In the site (only asked where the other directory is not served) its directory belongs to `www-data`, which can remove it.

### P3: new webroot of `spawn --ssl` (done)

`spawn --ssl` puts nothing into the site.

What each end of a `spawn --ssl` leaves (tested, but for the last row; * with the real acme.sh, too):

| End | Config | Webroot |
|---|---|---|
| success, new certificate * | new | new |
| success, reused old registration, active or removed * | new | new, after the probe: after the final reload, before WordPress |
| the same, but only the site directory is served, record not writable, or `Le_Alt` names other domains or the line has another form (unit tests) | new | **site** (the fallback serves it); warning `challenge_dir_exposed` |
| the same, but neither directory is served | new | **site**; warning `challenge_not_served` |
| probe fails, registration is new already | new | new; warning `challenge_not_served` |
| foreign webroot: active / removed | new | unchanged, with a warning if it is a directory and no other registration renews the certificate / re-issued, new |
| active without `Le_Webroot`, or an empty one (every renewal fails, with the real acme.sh *) | new | unchanged; warning `challenge_not_served` as in the row above |
| directory for tokens refused | gone | acme.sh not asked; error `filesystem_failed` |
| refused, timed out or later failure; no earlier registration * | gone | `<site>.conf.removed`: not renewed, reused by the next `--ssl` |
| the same with an earlier one * | gone | the earlier `Le_Webroot`, put back **before** the config goes |
| the same, and it cannot be put back | gone | new; `partial`, no command, the message has the line |
| killed during `--issue` * | new (HTTP block) | new: a renewal works |
| two earlier registrations (RSA, ECC) * | as above | each as its row says; the certificate comes from the better one: valid and renewable by this site, then valid, then RSA |
| killed in the rollback of a late failure, before `acme.sh --remove` | gone | new: as before P3, renewals fail for a site that does not exist |

What later phases use:

- `utils::acme_conf`: `value`, `webroot`, `change_webroot(conf, from, to)` (one plain line, no other mention of the setting, `to` without special characters; atomic, never through a symlink), `SavedWebroot` (`read`, `put_back`; any form of the line). A kill during the rename leaves `.<site>.conf.<pid>.<random>.tmp`, closed to all but root, next to the conf.
- `utils::acme_dir`: `AcmeDir`, one of the [two directories](#two-directories) of a domain: path, confs, `args(command)` with `--ecc` for the ECC one. `EarlierRegistrations`: what was registered before a run, with its webroots; `made_since()` is what the run has registered.
- `utils::ssl`: `generate_ssl(config, webroot)`, `registrations(site)`, `registrations_before_run(site)`, `rollback_acme_registration(site, before)`. Only `generate_ssl` chooses a directory (`most_useful`: first a valid one whose webroot is the site directory or `ACME_CHALLENGE_ROOT`, as another one is not renewed; then ready, restorable, expired, incomplete, none; then RSA); everything else works on all of them.
- `cli::renewal::settle_renewals(config)`: after the final reload, probes once and moves every registration with the site directory out of the site. Never fails; one warning for each that stays.
- `rollback_order` (`utils::sites`): an earlier registration comes first.
- `CHALLENGE_ROOT` (`tests/support/mod.rs`), `leave_registration`, `assert_renews` (`tests/integration_tests.rs`).

### P4: `update --ssl` on old http-only sites (done)

Also in it: findings of the P3 audit (warnings that said more than was known, passwords made only after the probe), and of the P4 audit (a symlink of another user refused a site, a repeat did not finish the renewals, a registration that cannot renew was reused silently).

What each end of `update --ssl` leaves on a site with an old config (all tested; * with the real acme.sh, too):

| End | Port 80 block | Registration | `state` | `recovery` |
|---|---|---|---|---|
| success, new or reused certificate * | new | new | | |
| directory refused, config not writable | old | as before | unchanged | none |
| `nginx -t` fails with the locations | old | as before | rolled_back | none |
| reload fails, or not served | old | as before | rolled_back; partial if the reload back fails | none; then the reload |
| refused or failed later, new registration * | old | removed | rolled_back | none |
| the same with an earlier registration, also one for the other key (`UnregisterBesideEarlier`: only the new one goes) * | **new** | the earlier one kept | rolled_back | none |
| the same, and `acme.sh --remove` fails | **new** | stays, new webroot | partial | `--remove`, `rm -r` SSL directory |
| HTTPS block rejected | old | removed | rolled_back | none |
| last `nginx -t` fails * | **new**, no HTTPS block | stays, new webroot | partial | as above (with `--php` also the reload) |
| last restore fails | new, with HTTPS block | stays | partial | none: a person |
| edited config that does not serve the directory | unchanged | none made | unchanged | none |
| last reload fails, earlier registration | new, with HTTPS block | the earlier one, still with the site | partial | the reload, then `e2sp update <site> --ssl`, which moves it (also told without `--json`) |
| killed at the first reload / during `--issue` | new | as before / new | | a repeat works |
| killed after the HTTPS block, before the registration has moved | new, with HTTPS block | the earlier one, still with the site | | a repeat of `--ssl` moves it |

What later phases use:

- `cli::update::challenge`: `serve_challenges`, `AddedLocations`. Undo order: unregister, then take the locations back.
- `utils::challenge_check::check_served_to_ca(name, site_root, patience)`: the probe on [all addresses](#addresses), for active sites. Normally 1 s per address; no new address after `CHALLENGE_CHECK_TIMEOUT` (60 s), so at most 90 s, plus `nginx -T`. Measured: 50 addresses that serve the site take 54 s. `NotServed` says which of "only the site directory", "neither" and "cannot tell" it is; `Served::unless`: another block names the site and serves neither, or nobody can tell whose an address is.
- `cli::renewal::settle_left_over(config)`: the same as `settle_renewals` for an `--ssl` that finds HTTPS live, so that a repeat finishes a run that was killed. Only if the text of **both** blocks is `New`, as an answer can be faked by the site; asks nginx only for a registration that has the site directory. An edited or older config is left to P5, without a word (P6, point 2).
- `nginx::listen::WebServers`: `addresses()` of every `listen` for ports 80 and 443, anywhere, and the `tie(address, url)` of the block that answers. `/proc/net/tcp` cannot replace it: nginx binds one `0.0.0.0:80` for all.
- **No proof of the reload here:** if nginx kept its old config, the probe gets a 404, and the change is taken back.
  - **Known gap in `settle_left_over`, accepted until P5 has its proof of a reload:** there the text is `New` already, but `nginx -s reload` can return 0 and nginx go on with an older config (a port in use). If the site then also links its own `acme-challenge` to the new directory, the probe succeeds and the registration is moved: an old config with a new registration, against the [core rule](#rules). Renewals work as long as the link stays, or once nginx loads the file. P5 must use its proof here, too.
- **Order, because of takeovers:** nginx serves the site while it is made, and whoever finds a WordPress that nobody has installed becomes its administrator (reproduced: 10 of 10 while `settle_renewals` lay in between). So everything about nginx and acme.sh comes before the files of WordPress, in `spawn` and `update` (`--php`, `--ssl`, final reload, `settle_renewals`, `--wp`, `--setup`), and nothing that takes time between them and `core install`; root tests watch it (`e2sp_with_nothing_slow_before_setup`). After it comes nothing, either, or a kill loses the passwords.
  - **Open: the order does not close the gap** (measured, a stranger asks for `install.php` every 20 ms, 12 runs each): `update --wp --ssl --setup` was taken over 12 of 12 times, as before P4 (12 of 12); `spawn --ssl --setup` never, but it failed 12 of 12 times (before P4: 11 of 12), as the stranger's tables make `core install` refuse. About 0.1 s between `wp-config.php` and `core install` is enough. Before `wp-config.php` exists, `setup-config.php` may be a second way in (not tested). It needs a WordPress that answers no web request until `core install` is done, also after a failure or a kill. An old registration with neither directory served: `challenge_not_served`, not "work".
- `legacy_config_of`, `respawn_legacy`, `load_config` (`tests/support/spawn_env.rs`).

### P5: `e2sp migrate-acme [SITE_NAME]`

**Goal:** every managed site, active or deactivated (or the named one), is moved. Under the host lock. If `nginx -t` fails at the start: nothing is done.

At the start also a quiet reload (`cli::catch_up`): nginx may run an older config than the one on the disk. **Exit 0 does not prove that it was loaded:** if a port cannot be bound, `nginx -t` passes, `nginx -s reload` returns 0, and the old config keeps running (reproduced: a port in use; the only `listen 80` changed to `listen <IP>:80`). So:

- **Proof of a reload: new worker processes** (also for `settle_left_over`, see the known gap in [P4](#p4-update---ssl-on-old-http-only-sites-done)). The master (`/run/nginx.pid`) must have a child that was not there before the reload; without one it kept its old config (reproduced). Wait up to `CHALLENGE_LIVE_TIMEOUT`, also at the start. None there: nothing is done, "nginx did not load its configuration, see its error log". None after step 3: like a failed reload.
- **Text says what is on the disk, a probe what runs: an active site needs both.** `Old` text cannot pass wrongly after step 3 (an old config still running gives 404: refused). `New` text can, without a probe: renewals fail until nginx loads it. So never `unchanged`, and never step 5, without a successful probe.
- **Time:** the first probe after a reload has patience `CHALLENGE_LIVE_TIMEOUT`, all others zero (`check_served_to_ca` takes it as an argument). One check asks every address: normally 1 s each, at most 90 s (`CHALLENGE_CHECK_TIMEOUT` + 30), plus `nginx -T` and the look-up of names in `listen` (60 s each). After step 3 the first failure ends the site. No check starts more than 300 s after the site began: then it is handled like a failed one. Check at compile time that `HOST_LOCK_WAIT` covers 1200 s (below) + 300 s + 90 s + 7 `NGINX_TIMEOUT` (`-T` and names, `-T` of `dir_users`, twice `-t` and reload).

Per site:
1. Registrations `<site>` and `<site>_ecc` (cron renews both; `ssl::registrations`). None → `unchanged`. Webroot already new → `unchanged` if the probe of step 4 works; if not, go on with 3 (e.g. an old config from a backup), or, if the text is `New` already: `failed`, nginx does not serve what is on the disk. Never `unchanged` for a deactivated site whose text does not prove it (below): `failed`, with the lines.
2. The webroot must be the site root (trailing `/` allowed). DNS mode, a list, another path → left alone, reported.
3. `with_locations` to `migrated()`, `nginx -t`, reload.
4. Probe every name in `Le_Domain` and `Le_Alt`: over HTTP, redirects followed, on [all addresses](#addresses) (IPv6 only if the name has an AAAA record). Which of them count is decided by `check_served_to_ca`; no probe before step 3 is needed for that.
5. Rewrite `Le_Webroot`. **Always last.** Then the warning `challenge_dir_exposed` of P3 can name this command as the way out; now it names only the cause.

- **Edited config:** probe works → step 5; else nothing changes, print `lines_to_add`.
- **Warn whenever `has_tls` is true and HTTPS is not `New`** (`Unknown`, or `None`: hand-written), also if the probe works: a redirect added later, or a proxy that comes over HTTPS, reaches a block without the locations. The warning has `lines_to_add`.
- **Deactivated site:** no probe is possible, and neither `nginx -t` nor `activate` sees a missing location. Reproduced with the real acme.sh: old port 80 block + hand-made redirect + an `Unknown` or hand-written HTTPS block renewed before and got a 404 after. So change it only if the text proves everything; else leave config **and** registration, report "activate it, then run this again" (still exposed):
  - port 80 is `Old` or `New`;
  - every block with TLS is recognised: `https` is `New` after the change, or `None` with `has_tls` false. A hand-written block next to e2sp's counts: `https_block` needs a count of the `server` blocks with TLS;
  - no `include` but the two of the template (its text is not seen);
  - no other config uses the site directory (`dir_use::dir_users`): one that serves the name from there renews it today although the site is deactivated.
- **At the end:** read every registration again (race with cron) and scan `/root/.acme.sh`: a webroot under `/var/www` of something e2sp does not manage gets a warning, no change.
- One failure does not stop the others; exit 1 at the end. No new site after 1200 s (`HOST_LOCK_WAIT` is 2400 s; check at compile time); the rest is `skipped`.

| Stops at | Left behind | Renewal | e2sp does |
|---|---|---|---|
| directory refused | nothing | as before | error, names it |
| `nginx -t` | nothing | as before | restores the config |
| reload | nothing | as before | restores, says nginx may not have loaded it |
| probe | nothing | as before | restores, reloads, prints the lines |
| killed after the config change | config new, registration old | works | next run finishes |
| registration not writable | same | works | keeps the config, `failed` |
| killed during the rename | old or new file, never half | works | next run finishes |
| deactivated, not proven by its text | nothing | as before | `failed`, "activate it first" |
| cron overwrites the line | config new, registration old | works | end check: `failed`, run again |

"Works" still means exposed.

**Done when:** each row a stub can trigger is tested, and with the real acme.sh the attack before and after, without a race: symlinked `acme-challenge`, challenge hangs (`AcmeFault::StalledChallenge`), acme.sh killed. Before: the token is in the victim directory. After: it is untouched and a renewal works. The `chmod` race stays a manual experiment (a timing test would be flaky). Second run: all `unchanged`. Each of the four rules for deactivated sites, and an active site whose hand-written HTTPS block fails behind a redirect, with the real acme.sh: refused, and still renews.

### P6: JSON, warning, docs

**Goal:** the migration cannot be overlooked, and scripts can run it.

1. `--json`: `{"sites": [{"site", "status", "code", "messages"}]}`, sorted; `status` `changed`, `unchanged`, `failed`, `skipped`. New error code: `migration_incomplete` (`challenge_not_served` exists since P4, the warnings `challenge_dir_exposed` and `challenge_not_served`, `path` = the registration, since P3). Additions only.
2. `update --ssl` on a site that has HTTPS: still "nothing to change", plus that warning if its registration is exposed (done for a site whose config is `New`: `settle_left_over`). `activate`: warn if the registration is new and the config does not prove that the new directory is served (the same function as in P5).
3. `json-output.md`: the leftovers were corrected in P3 and P4.
4. README: the command, **the upgrade step**, the directory, the leftover token, "an old config from a backup, or an HTTPS block written by hand: run `migrate-acme`, or add these lines"; no way back to an older e2sp after the migration (below). Close the open point in `wp-auto-setup.md`.

**Done when:** contract tests and README examples pass on both databases.

## Risks

| Risk | Mitigation |
|---|---|
| Nobody runs the command | Upgrade step in README and release notes; warning in `update --ssl` |
| e2sp edits a file of acme.sh | One line, exact match, atomic; five versions tested; read again at the end |
| acme.sh writes the same file in the same instant | About a millisecond, no lock exists. End check; a lost renewal date only renews early |
| Hand-edited configs | Exact text or nothing; the probe decides |
| nginx does not answer on 127.0.0.1:80 | Probe fails: registration unchanged, the message says so |
| AppArmor or SELinux on the QA server (not checked) | The probe finds it before a registration changes |
| Old config restored from a backup | README; `migrate-acme` repairs it |
| **After the migration** an admin adds an HTTPS block and a redirect by hand: worked with the site as webroot, now a silent 404 | README with the lines; `migrate-acme` can be run again any time and finds it (step 1 probes) |
| An older e2sp is installed again after the migration: it writes old configs, and may reuse a registration with the new webroot | README and release notes: no downgrade; `migrate-acme` of the new version repairs it |
| `/var/lib/e2sp` is removed: acme.sh creates it again, before 3.1.1 with cron's umask, so perhaps unreadable for nginx | Every `--ssl` and `migrate-acme` creates it; README: do not remove it |

## Rejected

| Alternative | Why |
|---|---|
| Migrate only in `update --ssl` | Sites nobody touches stay exposed |
| No fallback | A kill before step 5, or the cron race, leaves a renewal that fails weeks later |
| Fallback only, registrations unchanged | Root keeps writing into the sites |
| acme.sh `--stateless` | Account fingerprint in every config: a new account breaks all renewals silently |
| Symlink from the site to the new directory | Any local user can replace it |
| Change the registration with `--issue --force` | A new certificate per site: rate limits |
