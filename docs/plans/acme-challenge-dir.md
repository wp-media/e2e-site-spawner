# Plan: ACME challenges outside the sites

**Status (2026-12-23):** P1 done. P2-P6 open. One question [waits for the user](#open-question).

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
| token in the new directory / only in the site / in both | served / served by the fallback / the new directory wins; always `text/plain` |
| in neither | 404, never the site's front controller |
| `*.php` below the path, `index.php` of the directory | sent as text, never run |
| `/var/lib/e2sp/acme` missing | the fallback serves |
| `return 301 https://…` added to port 80 by hand | the HTTPS block answers the CA, so **both blocks need the locations** |
| config old, registration new | renewal **fails (404)**: this state must never occur |
| config new, registration old | renewal works, site still exposed |
| site deactivated | renewal fails, but root still writes into the site: exposed |

**Old config text:** the challenge lines (HTTP) and the insertion point (HTTPS) are the same in every template of the git history (from `53c53a1` on, so in 0.1.0-0.1.2 and early builds of 0.2.0); only the markers and the PHP socket changed. So exact text matching covers every unedited site.

## Rules

- `/var/lib/e2sp`, `acme`, `.well-known`, `acme-challenge`: `root:root` `0755`. `/var/lib` must be a real root-owned directory, not group/world-writable. A symlink or foreign owner is refused, never repaired. `delete` and rollback keep the directory (shared).
- **Never an old config with a new registration.** So: config first, registration last; undo in reverse.
- Exact text or nothing: an edited config is never changed.
- A token left by a killed acme.sh stays there for good: public and tiny, documented, no cleanup code.

## Phases

Every phase ends with the validation suite of `CLAUDE.md` green, root tests on MariaDB and MySQL, and the Pebble leg.

| Phase | Depends on | Parallel with | Effort | Difficulty |
|---|---|---|---|---|
| P1 nginx text: **done** | - | P2 | S | low |
| P2 directory and probe | - | P1 | S | medium |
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
- Text that matches can sit in a wrong place (e.g. moved into another block): `nginx -t` must follow every change.
- **Mixed configs exist:** `update --ssl` on an old http-only site gives an old port 80 block with a new HTTPS block.
- **Once released, the text of the new locations is a format**, comments included: to change it, `nginx::challenge` must know the released text too.
- `tests/support/legacy/*.template`: the old templates, for a `legacy_site` helper (`legacy_config` in `tests/integration_tests.rs` fills them in). Never edit them.
- `WithoutChallengeDir` (same file) gives a root test its own `/var/lib/e2sp`.

### P2: directory and probe

**Goal:** the directory can be created safely, and e2sp can prove that nginx serves it. No caller yet.

1. New `utils::root_dir`: move the directory-chain rules out of `utils::wp_cli` (`state_dir_chain`, `decide_dir`, `inspect`, `apply_dir_action`), with an error type of their own that `wp_cli` maps. Add `ensure_challenge_dir()`. Create with an explicit mode, not the umask.
2. New `utils::challenge_probe`: write a random file (removed by a drop guard) and fetch `http://<name>/.well-known/acme-challenge/<file>` with bounded `curl -q -k -L --max-redirs 5 --connect-to ::127.0.0.1:`, for up to 10 s (a reload is asynchronous). `-q`: no `~/.curlrc`. `--connect-to`: a redirect never leaves the host.

**Edge cases:** symlink, foreign owner or writable parent at each level; the file gone or unreadable; proxy variables in the environment; a site that answers every URL with 200 (compare the content); `listen` on another address (the probe fails: say so).

**Done when:** the existing WP-CLI tests pass **unchanged**; each refusal has a unit test; the probe works in Docker over HTTP, over a redirect to HTTPS, and fails on an old config.

### P3: new webroot

**Goal:** `spawn --ssl` puts nothing into the site.

1. New `utils::acme_conf`: move `acme_conf_value` there; `with_webroot` (pure: only that line changes; refuses missing, repeated, unquoted, list and DNS values); atomic replace (temporary file in the same directory, same owner and mode, sync, rename).
2. `utils::ssl`: pass `ACME_CHALLENGE_ROOT` to `--issue`, after `ensure_challenge_dir`. Start acme.sh in `/`, like WP-CLI.
3. **Rate-limit trap:** `removed_registration_matches` compares the stored webroot. It must accept old **and** new, else every re-spawn of a deleted site becomes `--issue --force` (5 identical certificates a week). States `Ready` and `Restorable`: rewrite an old webroot instead of issuing. Order for `Restorable`: rewrite `.conf.removed`, then rename.
4. The validation error names the new directory.

**Edge cases:** directory refused → error before `--issue`, normal rollback. A foreign webroot still re-issues (existing test).

**Tests that must change** (the intended location changed; say so in the commit): those that look for the leftover token in the site, those that compare `Le_Webroot` with the site root (`assert_renewable_registration`), golden files with "The webroot path … exists".

**Done when:** after a killed `--issue` the token is in the new directory and the site has no `.well-known`; delete + spawn with an old registration makes no `--issue` call.

### P4: `update --ssl` on old http-only sites

**Goal:** the config serves the new directory before acme.sh uses it.

1. In `update_with_ssl`, before `issue`: port 80 block `Old` → `with_locations`, `nginx -t`, reload, probe. `Unknown` → go on only if the probe works, else refuse with `lines_to_add`; nothing changed.
2. Undo after a later failure:
   - registration new in this run → remove it, **then** take the locations back; state `rolled_back`;
   - registration from before the run → it stays, **so the new locations stay too**.
3. `finish_update` restores `pre_update_config` if the last nginx check fails. When the locations stay, that text must contain them.

**Edge cases:** `--php` in the same run (undo keeps the switch); taking back fails → `partial`; a reload that fails or hangs; Ctrl-C (no rollback: new config, old registration, works).

**Done when:** success, failure with a new and with an older registration, and a failed final nginx check are tested with the fake; a refused validation with the real acme.sh.

### P5: `e2sp migrate-acme [SITE_NAME]`

**Goal:** every managed site, active or deactivated (or the named one), is moved. Under the host lock. If `nginx -t` fails at the start: nothing is done.

Per site:
1. Registrations `<site>` and `<site>_ecc` (cron renews both). None → `unchanged`. Webroot already new → `unchanged` if the config is new or the probe works, else go on with 3 (e.g. an old config from a backup).
2. The webroot must be the site root (trailing `/` allowed). DNS mode, a list, another path → left alone, reported.
3. `with_locations` to `migrated()`, `nginx -t`, reload. HTTPS block unknown → warning.
4. Probe every name in `Le_Domain` and `Le_Alt`.
5. Rewrite `Le_Webroot`. **Always last.**

- **Edited config:** probe works → step 5; else nothing changes, print `lines_to_add`.
- **Deactivated site:** steps 3 and 5 without `nginx -t` and probe; `activate` runs `nginx -t`.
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
| cron overwrites the line | config new, registration old | works | end check: `failed`, run again |

"Works" still means exposed.

**Done when:** each row a stub can trigger is tested, and with the real acme.sh the attack before and after, without a race: symlinked `acme-challenge`, challenge hangs (`AcmeFault::StalledChallenge`), acme.sh killed. Before: the token is in the victim directory. After: it is untouched and a renewal works. The `chmod` race stays a manual experiment (a timing test would be flaky). Second run: all `unchanged`.

### P6: JSON, warning, docs

**Goal:** the migration cannot be overlooked, and scripts can run it.

1. `--json`: `{"sites": [{"site", "status", "code", "messages"}]}`, sorted; `status` `changed`, `unchanged`, `failed`, `skipped`. New codes: errors `challenge_not_served`, `migration_incomplete`; warning `challenge_dir_exposed` (`path` = the registration). Additions only.
2. `update --ssl` on a site that has HTTPS: still "nothing to change", plus that warning if its registration is exposed.
3. `json-output.md`: leftover 2 (token location) and 3 (locations stay with an older registration).
4. README: the command, **the upgrade step**, the directory, the leftover token, "an old config from a backup: run `migrate-acme`". Close the open point in `wp-auto-setup.md`.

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

## Rejected

| Alternative | Why |
|---|---|
| Migrate only in `update --ssl` | Sites nobody touches stay exposed |
| No fallback | A kill before step 5, or the cron race, leaves a renewal that fails weeks later |
| Fallback only, registrations unchanged | Root keeps writing into the sites |
| acme.sh `--stateless` | Account fingerprint in every config: a new account breaks all renewals silently |
| Symlink from the site to the new directory | Any local user can replace it |
| Change the registration with `--issue --force` | A new certificate per site: rate limits |
