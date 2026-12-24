# Plan: ACME challenges outside the sites

**Status (2026-12-23):** P1 and P2 done. P3-P6 open. One question [waits for the user](#open-question).

## TLDR

- **The hole:** the real acme.sh runs as root and writes its HTTP-01 token by path into `<site root>/.well-known/acme-challenge`. Site roots are `0777`, so any local user or site PHP can redirect that write. Reproduced: a root-only file became world-readable for good, and root created and deleted a file in a root-only directory.
- **The fix:** acme.sh writes to the root-owned `/var/lib/e2sp/acme`. nginx looks there first and **falls back to the site directory**, so a site whose config is new but whose registration is old still renews.
- **Existing sites** need a migration of nginx config and acme.sh registration, without a new certificate: `e2sp migrate-acme`. **Until it has run they stay exposed**, deactivated ones too.
- Six small phases. **No release between P3 and P4.**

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
- **Race:** an edit in the first moments of a running renewal of the same site is overwritten. acme.sh has no lock.
- Parallel acme.sh runs can fail (`wrong status`), also with separate webroots. Not new; `--cron` works one by one.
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
- **Never an old config with a new registration**, not even after a failure: the renewal would fail weeks later, and nothing says so. So: config first, registration last; undo in reverse; if the registration cannot be taken back, the new locations stay.
- **Served before, so served after.** The registration changes only once e2sp has seen, or can prove from the text, that every server block that may answer the CA serves the new directory.
- Exact text or nothing: an edited config is never changed.
- A token left by a killed acme.sh stays there for good: public and tiny, documented, no cleanup code.

## Phases

Every phase ends with the validation suite of `CLAUDE.md` green, root tests on MariaDB and MySQL, and the Pebble leg.

| Phase | Depends on | Parallel with | Effort | Difficulty |
|---|---|---|---|---|
| P1 nginx text: **done** | - | P2 | S | low |
| P2 directory and probe: **done** | - | P1 | S | medium |
| P3 new webroot | P1, P2 | - | M | medium |
| P4 `update --ssl` on old http-only sites | P3 | P5 | M | high |
| P5 `migrate-acme` | P3, user | P4 | M | high |
| P6 JSON, warning, docs | P4, P5 | - | S | low |

Stack: no new dependency. Rust 1.100 std and the crates in `Cargo.toml`, nginx, `curl`, acme.sh.

### P1: nginx text (done)

New sites and new HTTPS blocks have the locations; acme.sh still gets the site directory. What later phases use:

- `constants::ACME_CHALLENGE_ROOT`.
- `nginx::challenge` (pure, no caller yet):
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

No caller yet. What later phases use:

- `utils::challenge_dir::ensure_challenge_dir() -> io::Result<SafeDir>`: creates what is missing (`0755` under any umask), changes nothing that exists, returns the open `acme-challenge` directory. The error names the refused level (symlink, foreign owner, writable for others, or closed to nginx: then with the `chmod` to run). Every level from `/` on is checked, so a symlinked `/var` or `/var/lib` is refused, too.
- `utils::challenge_probe::check_challenge_served(&dir, &Target { name, scheme, address }, patience)`. `dir` can also be the `acme-challenge` of a site (P5, step 4). `patience`: `CHALLENGE_LIVE_TIMEOUT` (10 s) after a reload, else zero.
  - **Time:** success normally takes 1 s (5 right answers in a row, a new file each time). Whatever the answers are, one call ends within `patience` + 11 s: no request starts later than `patience` + 5 s, and one takes at most 6 s (2 s more if something keeps a killed `curl`'s output open). A host that needs up to 1 s per answer passes.
  - **Reloads:** old workers normally answer for up to 0.22 s after one (300 HTTPS sites), but 3 s with slow DNS, and for good if it fails after `nginx -s reload` exited 0. The probe cannot see that: see [P5](#p5-e2sp-migrate-acme-site_name).
  - **False "not served":** `limit_req` with about 1 request/s and no burst answers the second request with 503. The site stays as it is.
  - **Asked from this host:** `allow`/`deny`, `geo` and `satisfy any` may treat the CA differently. A name without a block of its own is answered by a neighbour's, and all new sites share the directory: served, too.
  - `ProbeFailure { cause, url }` prints as one clean sentence (`Display`), `url` is raw. `ProbeCause`: `NoConnection`, `TimedOut`, `TooSlow` (right, but not 5 in time; no `url`), `TooManyRedirects`, `Tls`, `Status`, `WrongContent`, `Other`; `NoFile` and `NoCurl` say nothing about nginx.
  - Redirects reach only ports 80 and 443 of `address`, for every host; at most 5 (Let's Encrypt: 10, same ports). Not checked: where the DNS really sends the CA.
- **Success proves that the directory is served now, not by what.** The site's PHP runs as nginx's user and can read the file; a symlink in the site to the new directory works as well (root test). So for an `Unknown` config a local user can fake it and later take it away: the renewal then fails. They could always break it, as the site directory is theirs to replace. Where the text can prove it (`ChallengeLocations`), the text decides.
- <a id="addresses"></a>**Which addresses to probe (P3-P5):** 127.0.0.1 and every address with a `listen` for port 80 **or 443** in `nginx -T` (`[::1]` for `[::]`). Reproduced: port 80 redirects, e2sp's block has `listen 443`, a hand-written one for the same name `listen <server IP>:443` with the old location: 127.0.0.1 is served, the server's address gives 404. Skip an address where port 80 accepts no TCP connection: the CA cannot start there. If none is left: not served.
- A killed run leaves a file of 43 random characters, like the token of a killed acme.sh.

### P3: new webroot

**Goal:** `spawn --ssl` puts nothing into the site.

1. New `utils::acme_conf`: move `acme_conf_value` there; `with_webroot` (pure: only that line changes; refuses missing, repeated, unquoted, list and DNS values); atomic replace (temporary file in the same directory, same owner and mode, sync, rename).
2. `utils::ssl`: pass `ACME_CHALLENGE_ROOT` to `--issue`, after `ensure_challenge_dir`. Start acme.sh in `/`, like WP-CLI.
3. **Rate-limit trap:** `removed_registration_matches` compares the stored webroot. It must accept old **and** new, else every re-spawn of a deleted site becomes `--issue --force` (5 identical certificates a week). States `Ready` and `Restorable`: rewrite an old webroot instead of issuing. `Restorable`: rename first, rewrite then; in the other order a failed run leaves a changed `.conf.removed`.
4. **A reused certificate** (`Ready`, `Restorable`) is never validated, so nothing proves that the new directory is served. Probe first, on [all addresses](#addresses); if one fails, keep the old webroot (the fallback serves it) and warn.
5. **A registration from before the run** is kept by the rollback, but `--issue` saves the new webroot before it validates, and step 3 rewrites it. Remember its `Le_Webroot` line; when the rollback keeps the registration, put the line back **before** the config goes. If that fails: report it, state `partial`. Rewrite a reused one as late as possible.
6. The validation error names the new directory.

**Edge cases:** directory refused → error before `--issue`, normal rollback. A foreign webroot still re-issues (existing test).

**Tests that must change** (the intended location changed; say so in the commit): those that look for the leftover token in the site, those that compare `Le_Webroot` with the site root (`assert_renewable_registration`), golden files with "The webroot path … exists".

**Done when:** after a killed `--issue` the token is in the new directory and the site has no `.well-known`; delete + spawn with an old registration makes no `--issue` call; a failed spawn leaves an earlier registration byte-identical in `Le_Webroot`; a reused certificate behind a failing probe keeps the old webroot.

### P4: `update --ssl` on old http-only sites

**Goal:** the config serves the new directory before acme.sh uses it.

1. In `update_with_ssl`, before `issue` (which may also only restore a registration, without any validation): port 80 block `Old` → `with_locations`, `nginx -t`, reload, probe on [all addresses](#addresses). `Unknown` → go on only if every probe works, else refuse with `lines_to_add`; nothing changed.
2. Undo after a later failure of the step. Decide by the `AcmeRollbackAction`, not by the `bool` of `release_acme_registration`, which is `true` for "kept", too:

   | Registration | Locations | State |
   |---|---|---|
   | removed, or there is none | taken back, `nginx -t`, reload | `rolled_back` |
   | kept, from before the run (`KeepPreExisting`) | **stay** | `rolled_back`, as today (leftover 3 of the contract, new wording in P6) |
   | could not be removed (`Err`: acme.sh failed or hung) | **stay** | `partial` |

   Order: unregister, then take back. If taking back fails: `partial`; new config without registration does no harm.
3. **The final nginx check** (`finish_update`). What happens today, read from the code:
   - Every step worked, then `nginx -t` fails (e.g. another config broke meanwhile) → `apply_nginx_changes` writes `pre_update_config` back, without a reload. The HTTPS block goes, but the certificate **and the registration made in this run stay**: `undo_config_changes` marks the step `Undone` (its state is `partial`), and `recovery` has `acme.sh --remove` and `rm -r /etc/nginx/ssl/<site>`, which nobody has to run.
   - A step could not restore its config → `retry_pre_update_restore` writes the same text.
   - A failed final reload restores nothing.

   With the new webroot, the first two would leave an old config with a new registration. **So the text to restore must have the locations whenever a registration may be left** (the step `Changed`, or it failed with "stay" above, or left the config modified): `with_locations(pre_update_config, New)` (an `Unknown` port 80 block that passed the probe: unchanged). Pass the text on from the step instead of the fixed `pre_update_config`. Taken back in step 2: the old text.
   - `restored_lines` ("back to its pre-update state", "all Nginx changes … were undone") must then name the locations.
   - `RunningNginx::MaybeNewPhp` counts only the reload by acme.sh; the reload of step 1 comes earlier and loads a `--php` switch just as well.
   - A step that failed but left the locations is `ConfigIntact` for `FinalNginxAction`: right, as step 1 has loaded them. Correct the doc comment.

**Edge cases:** `--php` in the same run (undo keeps the switch); a reload that fails or hangs; Ctrl-C (no rollback: new config, works).

**Done when**, with the fake: success; failure with a new and with an older registration; **`--remove` fails: locations stay, `partial`**; final check fails: locations stay, HTTPS block gone, and `recovery` as given leaves nothing broken; the same with `--php`. With the real acme.sh: a refused validation, and a renewal after a failed final check.

### P5: `e2sp migrate-acme [SITE_NAME]`

**Goal:** every managed site, active or deactivated (or the named one), is moved. Under the host lock. If `nginx -t` fails at the start: nothing is done.

At the start also a quiet reload (`cli::catch_up`): nginx may run an older config than the one on the disk. **Exit 0 does not prove that it was loaded:** if a port cannot be bound, `nginx -t` passes, `nginx -s reload` returns 0, and the old config keeps running (reproduced: a port in use; the only `listen 80` changed to `listen <IP>:80`). So:

- **Proof of a reload: new worker processes.** The master (`/run/nginx.pid`) must have a child that was not there before the reload; without one it kept its old config (reproduced). Wait up to `CHALLENGE_LIVE_TIMEOUT`, also at the start. None there: nothing is done, "nginx did not load its configuration, see its error log". None after step 3: like a failed reload.
- **Text says what is on the disk, a probe what runs: an active site needs both.** `Old` text cannot pass wrongly after step 3 (an old config still running gives 404: refused). `New` text can, without a probe: renewals fail until nginx loads it. So never `unchanged`, and never step 5, without a successful probe.
- **Time:** the first probe after a reload has patience `CHALLENGE_LIVE_TIMEOUT`, all others zero, so one takes at most 21 s and 11 s. After step 3 the first failure ends the site. No probe starts more than 300 s after the site began: then it is handled like a failed probe. Check at compile time that `HOST_LOCK_WAIT` covers 1200 s (below) + 300 s + 23 s + 5 `NGINX_TIMEOUT` (`-T`, twice `-t` and reload).

Per site:
1. Registrations `<site>` and `<site>_ecc` (cron renews both). None → `unchanged`. Webroot already new → `unchanged` if the probe of step 4 works; if not, go on with 3 (e.g. an old config from a backup), or, if the text is `New` already: `failed`, nginx does not serve what is on the disk. Never `unchanged` for a deactivated site whose text does not prove it (below): `failed`, with the lines.
2. The webroot must be the site root (trailing `/` allowed). DNS mode, a list, another path → left alone, reported.
3. `with_locations` to `migrated()`, `nginx -t`, reload.
4. Probe every name in `Le_Domain` and `Le_Alt`: over HTTP, redirects followed, on [all addresses](#addresses) (IPv6 only if the name has an AAAA record). For the addresses other than 127.0.0.1 only what was served before must be served after: before step 3, probe with a file in the site (`safe_dir`).
5. Rewrite `Le_Webroot`. **Always last.**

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

1. `--json`: `{"sites": [{"site", "status", "code", "messages"}]}`, sorted; `status` `changed`, `unchanged`, `failed`, `skipped`. New codes: errors `challenge_not_served`, `migration_incomplete`; warning `challenge_dir_exposed` (`path` = the registration). Additions only.
2. `update --ssl` on a site that has HTTPS: still "nothing to change", plus that warning if its registration is exposed. `activate`: warn if the registration is new and the config does not prove that the new directory is served (the same function as in P5).
3. `json-output.md`: leftover 2 (token location) and 3 (locations stay with an older registration).
4. README: the command, **the upgrade step**, the directory, the leftover token, "an old config from a backup, or an HTTPS block written by hand: run `migrate-acme`, or add these lines"; no way back to an older e2sp after the migration (below). Close the open point in `wp-auto-setup.md`.

**Done when:** contract tests and README examples pass on both databases.

## Risks

| Risk | Mitigation |
|---|---|
| Nobody runs the command | Upgrade step in README and release notes; warning in `update --ssl` |
| Release between P3 and P4: `update --ssl` on an old http-only site would issue against a directory its config does not serve | Merge P3 and P4 together, or not at all |
| e2sp edits a file of acme.sh | One line, exact match, atomic; five versions tested; read again at the end |
| acme.sh writes the same file in the same instant | About a millisecond, no lock exists. End check; a lost renewal date only renews early |
| Hand-edited configs | Exact text or nothing; the probe decides |
| nginx does not answer on 127.0.0.1:80 | Probe fails: site unchanged, the message says so |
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
