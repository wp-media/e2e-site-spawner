# Plan — Automatic WordPress setup (`--setup`) and plugin provisioning

## TLDR

- Today `spawn` downloads WordPress, creates the DB and `wp-config.php`, then stops: someone must finish the install wizard by hand. **That stays the default.**
- New opt-in flag `--setup` (on `spawn`, and on `update`) finishes the install with **WP-CLI**: admin user, title, URL, language, timezone, permalinks, search-engine visibility and arbitrary options. No wizard.
- Values come from a **profile**. A built-in `default` profile works with zero config. Optional root-owned `/etc/e2sp/config.toml` overrides it and adds named profiles (`--profile qa`).
- WP-CLI runs as `www-data` (never as root), with the PHP CLI matching the site's PHP-FPM version. Secrets and option values go through STDIN, never argv.
- Everything (WP-CLI, PHP `mysqli`, timezone, profile, site-name length) is checked **before** anything is created. A failed setup during `spawn` reverts the whole site (existing rollback). `update --setup` runs only after nginx changes were applied successfully, and refuses already-installed sites.
- Plugins (P6.x) are **approval-gated**: they are implemented only after you approve and send the plugin list.

---

## Context

- WP flow today: `spawn_site` (`src/cli/commands.rs:270`) → `put_wordpress_in_site_directory` → `create_wordpress_database` → `create_wp_config_file` → `create_wp_uploads_directory` → `set_web_server_ownership` → reload. `update_with_wordpress` (`commands.rs:2151`) does the same for a static site, then prints "navigate to … to complete WordPress setup".
- Setup needs a working DB + `wp-config.php` + files owned by `www-data`, so it runs **after** ownership hand-over. It does not depend on nginx: WP-CLI talks to MySQL directly.

## Decisions (made by me; listed again in the final report)

| # | Decision | Why |
|---|---|---|
| D1 | Use **WP-CLI** (`wp`, official phar at `/usr/local/bin/wp`) as a prerequisite, checked only when `--setup` is used (like `acme.sh` for `--ssl`). The tool does **not** auto-install it. | De-facto standard and handles install/options/plugins. Auto-downloading a phar as root is a supply-chain risk. |
| D2 | Opt-in flag `--setup` + `--profile <NAME>` (which requires `--setup`). We do not use `--setup[=NAME]`. | `spawn --setup x.com` would parse `x.com` as the profile. Two flags remove that ambiguity. |
| D3 | Profiles in **TOML** at `/etc/e2sp/config.toml`. A missing file → built-in defaults. New deps: `serde` (derive) + `toml`. | Standard Rust config stack, typo-safe with `deny_unknown_fields`. Hand-parsing would be more code and less safe. |
| D4 | A named profile falls back **field by field to the built-in defaults**, not to the file's `default` profile. There is no inheritance. | KISS; predictable. `extends` can come later if needed. |
| D5 | Run WP-CLI as `www-data` via `runuser -u www-data -- env … <php> <wp-phar> --path=<root> …`. | Never execute WordPress/plugin PHP as root. `runuser` (util-linux) drops supplementary groups properly. `env` makes the environment explicit whatever `runuser` keeps. |
| D6 | PHP CLI = `/usr/bin/php<X.Y>` matching the site's PHP-FPM version when it exists. Otherwise `php` from PATH, with a `⚠` warning. | `WP_CLI_PHP` "only works for non-Phar installation" (WP-CLI docs), so the phar is invoked through the chosen PHP binary. |
| D7 | Admin password: from the profile, otherwise a generated 24-char alphanumeric (`rand`) printed **once** at the end. It is passed with `--prompt=admin_password` on STDIN. | The password never appears in `ps` or shell history. Pattern from the official `wp core install` docs. |
| D8 | Option values are passed on STDIN (`wp option update <name>` with no value). | Documented: "If omitted, the value is read from STDIN". This removes argv-injection risks (e.g. a value starting with `--`). |
| D9 | Built-in defaults: title `{site}`, user `test` (user choice), email `admin@{site}`, locale `en_US`, timezone `UTC`, permalinks `/%postname%/`, `blog_public = false`. | Sensible QA baseline: pretty permalinks work with the existing `try_files … /index.php?$args`, and QA sites must not be indexed. |
| D10 | A setup failure in `spawn` → full revert (existing `revert_site_spawn`). Install writes only to the site dir + the DB, which rollback already removes. No new `SpawnSteps` variant is needed. | Same transactional guarantee as every other spawn step. |
| D11 | `update --setup` is allowed on any managed WP site that is **not yet installed** (`wp core is-installed` fails). It refuses installed sites. | Gives a recovery path (e.g. a site created before this feature). It never overwrites a configured site. |
| D12 | Config file is opened once with `O_NOFOLLOW` (symlinks refused), checked via `fstat` on that fd and read from the same fd (no TOCTOU). It must be a regular root-owned file, not group/world-writable; `/etc/e2sp` and `/etc` must be root-owned and not group/world-writable. If it sets `admin_password`, it must not be group/world-readable (`mode & 0o044 == 0`). Any violation → exit 1 before any mutation. | The file drives what a root tool executes (later: plugin URLs) and may hold a password. |
| D13 | URL scheme: `spawn` → `https` iff `--ssl` (SSL is done before WP). `update` → `https` iff the pre-update config had `NGINX_HTTPS_CONFIG_MARKER` or the `--ssl` step returned `Ok`; and `update --setup` runs **only after** `finish_update` has validated + reloaded nginx successfully (skipped, counted failed, otherwise). Pure fn `setup_scheme(had_https_before, ssl_outcome)`. | `finish_update` can restore the pre-update config (removing a fresh HTTPS block); setup must never store an `https` siteurl the live nginx does not serve. |
| D15 | Every WP-CLI step **after** `core install` runs as the new admin (`--user=<admin_user>`), with `WP_CLI_FORCE_USER_LOGIN=1`. It is never used for `core install`, `is-installed` or preflight checks, because the user does not exist yet and WP-CLI fails with "invalid user". (User decision.) | Plugin activation hooks that check `current_user_can()` run fully; per-user state (onboarding, notices, authorship, audit logs) belongs to the QA login instead of user 0. With `FORCE_USER_LOGIN`, an all-digit login is never read as a user ID. No extra risk: WP-CLI already has full DB/file access. |
| D14 | WP-CLI runs with cwd `/`, `--path=<root>`, `WP_CLI_CONFIG_PATH=/dev/null`; HOME and cache are separate subdirs of `/var/cache/e2sp/wp-cli/`. | Site root is mode 777: any local user could plant a `wp-cli.yml` (`require:`) picked up from cwd. The site root also does not exist yet at spawn preflight. |

## Stack

Rust 2024 (rustc 1.97.1), existing `clap` 4.x builder API, `rand`, `tempfile`. **New:**
- `serde` (latest 1.0.x, `features = ["derive"]`; crates.io shows 1.0.230 on 2026-12-08)
- `toml` (latest 1.x, `default-features = false, features = ["std", "serde", "parse"]`; 1.2.3, MSRV 1.85). We only parse, so `display` is not needed.

Re-check both versions with `cargo search` when implementing. External: WP-CLI ≥ 2.x phar, `runuser` (util-linux), `php<X.Y>-cli` + `php<X.Y>-mysql` on the host.

## Design

### Modules (follow existing boundaries)
| Module | Layer | Content |
|---|---|---|
| `src/utils/wp_cli.rs` (new) | helper, no panics | `WpCli` runner: argv builder (pure) + executor (I/O); `WpCliError`; availability check. |
| `src/utils/setup_profile.rs` (new) | helper, pure | `SetupProfile` (raw, all `Option`), `ResolvedSetup` (filled + rendered + validated), defaults, validation, `{site}` rendering, password generation. P5 adds `load_profile(path, name)`. |
| `src/utils/wp_setup.rs` (new) | helper | `setup_scheme`/`config_has_https`/`SiteUrl` (pure), `plan_setup(&ResolvedSetup, &SiteUrl) -> Vec<SetupStep>` (pure), `run_setup(&impl RunStep, &[SetupStep]) -> Result<(), WpSetupError>`, `is_installed(&impl RunStep) -> Result<bool, WpCliError>`. |
| `src/constants.rs` | — | `WP_CLI_PATH = "/usr/local/bin/wp"`, `PHP_CLI_DIR = "/usr/bin"`, `RUNUSER_BIN = "/usr/sbin/runuser"`, `ENV_BIN = "/usr/bin/env"`, `WP_CLI_STATE_DIR = "/var/cache/e2sp/wp-cli"`, `E2SP_CONFIG_PATH = "/etc/e2sp/config.toml"`, default-profile constants (D9), `DEFAULT_SETUP_PROFILE = "default"`. |
| `src/cli/{args,commands}.rs`, `src/main.rs` | CLI boundary | flags, preflight, integration into `spawn`/`update`, credential summary. |

### Key types
```rust
pub struct WpCliStep { pub label: String, pub args: Vec<String>, pub stdin: Option<String> } // args after `--path`
pub struct WpCli { php_bin: PathBuf, wp_path: PathBuf, site_root: PathBuf }               // built by WpCli::for_site
pub enum WpCliError { NotFound(String), Insecure(String), Io(String), Spawn(String),
                      Failed { label: String, status: i32, stderr: String }, Unexpected { label: String, output: String } }
pub trait RunStep { fn run(&self, step: &WpCliStep) -> Result<String, WpCliError>; } // impl by WpCli; mocked in tests
pub struct ResolvedSetup { title, admin_user, admin_email, admin_password: Secret, password_generated: bool,
                           locale, timezone, permalink_structure: Option<String>, blog_public: bool,
                           options: BTreeMap<String, String> }   // BTreeMap → deterministic order
pub struct Secret(String) // Debug/Display print "***"; never logged
// wp_setup
pub enum Scheme { Http, Https }   pub enum SslOutcome { NotRequested, Succeeded, Failed }
pub struct SiteUrl { .. }         // SiteUrl::new(Scheme, site) → "<scheme>://<site>"
pub enum Expectation { Success, FreshInstall, Equals(String) } // stdout check after exit 0
pub struct SetupStep { pub cli: WpCliStep, pub expect: Expectation }
pub struct WpSetupError { pub step: String, pub source: SetupFailure }
pub enum SetupFailure { Command(WpCliError), AlreadyInstalled, Mismatch { expected: String, actual: String } }
```

### Process argv (built by the pure `WpCli::command_argv(&step) -> Vec<String>`)
```text
/usr/sbin/runuser -u www-data -- /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin
  HOME=<WP_CLI_STATE_DIR>/home WP_CLI_CACHE_DIR=<WP_CLI_STATE_DIR>/cache
  WP_CLI_CONFIG_PATH=/dev/null WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1 WP_CLI_FORCE_USER_LOGIN=1
  WP_CLI_PACKAGES_DIR=/dev/null/packages
  <php_bin> <WP_CLI_PATH> --path=<site_root> --skip-packages <step.args…>   (cwd = /)
```
- `env -i` clears the inherited root environment (no `SUDO_*`, no root `HOME`).
- Absolute binaries (`RUNUSER_BIN=/usr/sbin/runuser`, `ENV_BIN=/usr/bin/env`): no PATH lookup as root. The phar must be a regular file owned by root, not group/world-writable.
- D14 (cwd `/`, no global/project config).
- No WP-CLI packages: `--skip-packages` (the only bootstrap loader, `IncludePackageAutoloader`, honours it) + `WP_CLI_PACKAGES_DIR` pointing to a path that can never exist. `HOME` is shared and `www-data`-writable, so a planted `~/.wp-cli/packages` could otherwise run during `core install` and read the password from stdin.
- State dir: new **idempotent** helper `ensure_wp_cli_state_dir()` (the existing `create_directory_if_not_exists` errors when the dir exists, and `chown`/`exists` follow symlinks, so it cannot be reused). Parent `/var/cache/e2sp` root-owned 0755; leaves `home/`, `cache/` www-data 0700. Each path checked with `symlink_metadata` (symlink → error); existing leaf must be a dir owned by www-data (mode re-applied); new leaf via `DirBuilder` mode 0700 + `lchown`. Outside spawn rollback on purpose (shared, harmless).
- Executor: stdin is **always** piped (`Stdio::null()` when `step.stdin` is `None`; an inherited TTY would make `option update` block). Stdin is written from a helper thread (no pipe deadlock), `BrokenPipe` ignored, then `wait_with_output`; non-zero exit → `WpCliError::Failed{status, stderr}` (the real cause is kept). A command killed by a signal is relayed by `runuser` as exit `128+N` (e.g. 137 + "Killed"); status `-1` only if `runuser` itself is killed by a signal. stderr is shown; **stdin content never is**.

### Setup plan (`plan_setup`, in order)
Steps 2+ (including P6 plugin steps) get `--user=<admin_user>` appended by the planner (D15). Step 1 never does.
1. `core install --url=<scheme>://<site> --title=<title> --admin_user=<u> --admin_email=<e> --skip-email --prompt=admin_password` (stdin = password + `\n`). WP-CLI exits **0** with stdout `WordPress is already installed.` when it is (verified in core-command `Core_Command::install`): `run_setup` treats that output as a failure (`AlreadyInstalled`) and stops before any option step. This is the real D11 safeguard.
2. If locale ≠ `en_US`: `language core install <locale> --activate`.
3. `option update timezone_string` (stdin = timezone). WP's `sanitize_option` rejects names not in `timezone_identifiers_list(DateTimeZone::ALL_WITH_BC)` and WP-CLI then reports "value … is unchanged" with exit 0 (silent no-op). So the preflight validates the timezone with the site's PHP CLI (P0 `php_check`), and step 3 is followed by `option get timezone_string`, which must equal the value.
4. If permalink set: `rewrite structure <structure>`. Validation guarantees it starts with `/`, so it can never be parsed as a flag.
5. `option update blog_public` (stdin = `1`/`0`).
6. For each custom option (sorted): `option update <name>` (stdin = value).
7. (P6) plugins.

### Validation (`ResolvedSetup::validate`, all errors collected, not just the first)
- profile name `^[a-z0-9][a-z0-9_-]{0,31}$`.
- admin_user: 1–60 chars of `[A-Za-z0-9 _.@-]` (the WP `sanitize_user` strict set), not starting with `-`, no leading/trailing or repeated spaces (WP trims/collapses them, so the printed login would differ).
- site name: the setup preflight also runs `validate_db_name(create_db_name(site))` (≤61-char site names), so a too-long name fails before any mutation instead of mid-spawn as today.
- admin_email: after rendering, ≤100 chars, exactly one `@`, non-empty local part and domain, domain contains `.`, no whitespace/control chars. WP re-validates; this check is there to fail before mutating.
- title: 1–200 chars, no control chars.
- password (if given): 8–128 chars, no `\n`/`\r` (a newline would break the stdin prompt), no leading/trailing PHP `trim()` chars (space, `\t`, `\n`, `\r`, `\0`, `\x0B`): `wp_install()` trims before hashing.
- locale `^[a-z]{2,3}(_[A-Z]{2})?(_[a-z0-9]+)?$` (`en_US`, `de_DE_formal`, `pt_BR`).
- timezone: 1–64 chars of `[A-Za-z0-9/_+-]` (cheap syntax check); the authoritative check is against PHP's identifier list in preflight (see step 3).
- permalink: `""` (keep WP's plain default, skip step 4) or starts with `/`, no whitespace, ≤200.
- option names `^[a-z0-9_]{1,64}$`, and not reserved (`siteurl`, `home`, `blog_public`, `timezone_string`, `permalink_structure`, `WPLANG`, `admin_email`, `blogname`). Typed fields own those. Values: TOML string/integer/bool → string (bool → `1`/`0`); float, datetime, array and table are rejected. Max 64 KiB per value.
- Use no regex crate: write small char-class helpers, like `validators.rs` does.

### Config file (P5)
```toml
# /etc/e2sp/config.toml   (root:root, 0600)
[profiles.default]            # overrides the built-in default profile
admin_user = "qa"
admin_password = "…"          # omit → generated and printed once

[profiles.rocket]
title = "Rocket QA {site}"
locale = "fr_FR"
timezone = "Europe/Paris"
blog_public = false
[profiles.rocket.options]
date_format = "Y-m-d"
posts_per_page = 20
```
`#[serde(deny_unknown_fields)]` on every struct; `#[serde(default)]` on `profiles` (an empty file is valid). Load order: built-in defaults ← file profile (if present). If `--profile X` is not found → exit 1, listing the available names. If the file is missing and the profile is `default` → built-ins. If the file is missing and the profile is not `default` → exit 1.

### Command flow
```text
spawn --setup [--profile P]:
  privilege gate → [ssl: acme check] → `require_wp_cli()` (phar present + safe)  [main.rs]
  → spawn_site(raw profile): validate_site_name → resolve+validate profile ({site} rendered only now)
  → preflight as www-data: `cli version`, PHP has `mysqli`, timezone valid  (before ANY mutation;
    only the shared state dir may be created) → existing spawn … → ownership hand-over
  → run_setup (fail → revert_site_spawn) → reload → print summary (login URL, user, password if generated)
update --setup [--wp] [--ssl] [--php] [--profile P]:
  existing checks → resolve profile + preflight (before any step) → php → wp → ssl → finish_update
  → setup ONLY if every requested step and finish_update succeeded (D13); otherwise skipped + exit 1
  setup: requires wp-config.php; `core is-installed` exit 0 → refuse; exit 1 without an `Error:` line
  → not installed; anything else (exit 1 + `Error:`, other status, spawn error) → Err (fail closed);
  core install "already installed" → refuse (D11)
```
- `--setup` conflicts with `spawn --no-wp` (clap `conflicts_with`, exit 2).
- `update --setup` failure is a regular failed step (exit 1). There is no rollback: DB rows are left in place. The message says to re-run `update --setup` after fixing the cause, which works because the install did not complete. The edge case where `core install` succeeded and a later step failed is covered in P4.

---

## Phases

Effort: xs < 1h · s ≈ half day · m ≈ 1 day. Difficulty: low / med / high. Every phase ends with the full validation suite green (CLAUDE.md), docs/help/README updated in the same commit, and no `unwrap`/`expect`/`panic!` outside tests.

### P0 — WP-CLI runner (`utils::wp_cli`)
- **Depends:** none · **Parallel with:** P1 · **Effort/difficulty:** s / med
- **Goal:** a tested, safe way to run one WP-CLI command (and PHP preflight checks) as `www-data` for a site.
- **Changes:** new `src/utils/wp_cli.rs` + `pub mod wp_cli;`; constants `WP_CLI_PATH`, `PHP_CLI_DIR`, `RUNUSER_BIN`, `ENV_BIN`, `WP_CLI_STATE_DIR`.
  - `select_php_cli(version: PhpVersion, dir: &Path) -> PhpCliChoice { Matching(PathBuf) | Fallback }`. Pure, takes the dir argument for testing (same pattern as `php.rs`).
  - `check_phar(path) -> Result<(), WpCliError>`: regular file, root-owned, not group/world-writable (pure decision fn over metadata + I/O wrapper). Used once by `require_wp_cli()` in `main.rs`; `WpCli::for_site(root, php)` does not repeat it.
  - `command_argv(&self, step) -> Vec<String>` (pure), `run(&self, step) -> Result<String, WpCliError>` (stdout on success), `check(&self)` = runs `cli version`.
  - `php_check(&self) -> Result<(), WpCliError>`: runs `<php_bin> -r` as www-data to assert `extension_loaded('mysqli')`; `timezone_is_valid(&self, tz)` via `in_array($tz, timezone_identifiers_list(DateTimeZone::ALL_WITH_BC), true)`, tz passed on stdin (never in the `-r` code).
  - `ensure_wp_cli_state_dir()` per "Process argv".
- **Edge cases:** child exits before reading stdin → ignore `BrokenPipe`, report `Failed{status, stderr}`. Non-UTF-8 output → `from_utf8_lossy`. Never include `step.stdin` in any error/Display.
- **Tests:** argv exact shape (with and without stdin, fallback php, cwd `/`, env set); `select_php_cli` with `TempDir` (present/absent/dir-instead-of-file); `check_phar` decision matrix (missing, symlink, not root-owned, 0o775, 0o755 OK); state-dir decision fn (absent → create, dir owned by www-data → ok, symlink/file/wrong owner → error); error Display never contains step stdin; `#[ignore]` real `cli version`, `php_check`, `timezone_is_valid` on the QA VM.
- **DoD:** suite green.
- **Commit:** `feat(wp-cli): add a sandboxed WP-CLI runner that executes as the web server user`

### P1 — Setup profile model, defaults and validation (`utils::setup_profile`)
- **Depends:** none · **Parallel with:** P0 · **Effort/difficulty:** s / low
- **Goal:** turn "profile + site name" into a validated `ResolvedSetup`, with no I/O.
- **Changes:** new `src/utils/setup_profile.rs`; D9 constants. `SetupProfile` is a plain struct with `Option` fields (P5 adds the serde derives). `resolve(profile: &SetupProfile, site: &str) -> Result<ResolvedSetup, Vec<SetupError>>` fills defaults, renders `{site}` (only in `title` and `admin_email`; `{site}` elsewhere is a validation error, so it never silently appears as a literal), generates the password if absent, and validates.
- **Tests:** every rule above, valid + invalid (one test per rule, plus boundaries: lengths 0/1/max/max+1); multiple errors collected; `{site}` rendering; generated password length/charset and `password_generated = true`; `Secret` Debug/Display hide the value; site-name boundary 61 chars OK / 62 → db-name error; a custom `admin_email` template that exceeds 100 after rendering → error.
- **DoD:** suite green.
- **Commit:** `feat(setup): add WordPress setup profile model with defaults and validation`

### P2 — Setup planner + executor (`utils::wp_setup`)
- **Depends:** P0, P1 · **Parallel with:** — · **Effort/difficulty:** s / med
- **Goal:** `ResolvedSetup` → an ordered list of WP-CLI steps → executed with fail-fast.
- **Changes:** new `src/utils/wp_setup.rs` (types in "Key types"): `SiteUrl::new(Scheme, site)`, `config_has_https(config)` (HTTPS marker), `setup_scheme(had_https_before, SslOutcome) -> Scheme` (D13, pure); `plan_setup(&ResolvedSetup, &SiteUrl) -> Vec<SetupStep>` (pure; each step carries its `Expectation`: `FreshInstall` for core install, `Equals(tz)` for the timezone read-back); `run_setup(&impl RunStep, &[SetupStep]) -> Result<(), WpSetupError>` (prints `✓ <label>` per step, fail-fast); `is_installed(&impl RunStep) -> Result<bool, WpCliError>`: exit 0 → `true`; `Failed` with status 1 and no stderr line starting `Error:` → `false`; everything else → `Err` (fail closed: `core is-installed` only halts 0/1, so 137/255/`Error:` lines mean the check did not complete). Plain non-empty stderr is not used as a signal (`WP_DEBUG` is on, notices are normal). Not the sole safeguard (step 1 rule).
- **Tests:** full plan for the defaults (exact args + stdin; `--user=test` on every step except `core install`); `core install` stdout "WordPress is already installed." with exit 0 → `AlreadyInstalled`, no further step run; timezone read-back mismatch → error; `is_installed` mapping matrix; locale `en_US` skips the language step, `de_DE` adds it; empty permalink skips it; options appear in sorted order with stdin values; bool → `1`/`0`; URL scheme from fixtures with and without the HTTPS marker; `run_setup` fail-fast through a test-only runner trait (`trait RunStep { fn run(&self, &WpCliStep) -> Result<String, WpCliError> }` implemented by `WpCli`, mocked in tests). `#[ignore]` real run on the QA VM.
- **Verify on the QA VM (record results in this file):** (a) `--prompt=admin_password` with piped stdin sets the password (log in with it); also verify a password with tabs/special chars survives (WP-CLI `--prompt` keeps the line intact; WordPress then stores `trim(wp_slash(pw))`, so the QA test checks `wp_check_password(wp_slash(pw), …)`; browser login matches via magic-quoted `$_POST`); (b) `option update` from stdin with an empty string. (Already-installed behavior is verified from source: exit 0 + message.) Automated by `#[ignore]` `wp_setup::tests::qa_full_setup_password_and_empty_option` (env `E2SP_TEST_SITE_ROOT`, `E2SP_TEST_SITE`: a fresh, not-installed WP site).
  - Status: **pending** (needs root + QA VM). [ ] a (password incl. tab/specials; manual login) · [ ] b (empty option)
- **DoD:** suite green; a + b are confirmed, or the design is adjusted and noted here.
- **Commit:** `feat(setup): plan and run WordPress setup steps through WP-CLI`

### P3 — `spawn --setup` (built-in default profile)
- **Depends:** P2 · **Parallel with:** — · **Effort/difficulty:** s / med
- **Goal:** `sudo e2sp spawn x.com --setup` yields a fully installed, configured site.
- **Changes:**
  - `args.rs`: `--setup` (SetTrue, `conflicts_with("no-wp")`), with help and an `after_help` example. `main.rs`: read the flag and call `require_wp_cli()` (mirrors `require_acme_sh`; prints the official phar install commands from <https://wp-cli.org/#installing> as text — it never runs them).
  - `spawn_site(…, setup: Option<SetupProfile>)` (raw profile): after `validate_site_name`, resolve + preflight (`WpCli::for_site`, `ensure_wp_cli_state_dir`, `check`, `php_check`, `timezone_is_valid`, db-name check) **before Phase 2**. After the ownership hand-over: `run_setup`; on error print the step + stderr, then `revert_site_spawn`. After reload, print the summary (`Login: <url>/wp-admin`, `User: …`, `Password: …` only if generated; otherwise "from profile 'default'"). Extract helpers so `spawn_site` does not grow (`prepare_setup`, `run_spawn_setup`, `print_setup_summary`).
  - README (command table, `spawn` flags, prerequisites: WP-CLI phar + `php<X.Y>-cli`/`-mysql`, "What gets provisioned?"), `spawn_site` docs.
- **Edge cases:** setup preflight failure → exit 1 with nothing created (except the shared WP-CLI state dir, intentionally). `--setup --ssl` → https URL. The site directory is removed on revert, so a partially-installed WP never survives.
- **Tests (integration, no root):** `spawn x.com --setup --no-wp` → exit 2 (conflict); `spawn --help` lists `--setup`; `spawn x.com --setup` without root → privilege error; `#[ignore]` root e2e: spawn with setup → `wp core is-installed` OK, `blog_public` = 0, permalink set.
- **DoD:** suite green; QA VM: the site loads without the wizard and admin login works with the printed password.
- **Commit:** `feat(spawn): add --setup to install and configure WordPress automatically`

### P4 — `update --setup`
- **Depends:** P3 · **Parallel with:** P5 · **Effort/difficulty:** s / med
- **Goal:** finish setup for an existing site (new `--wp` install, or a legacy site).
- **Changes:** `args.rs` `--setup` on `update`, which also counts toward the "no updates requested" guard. Setup is **not** an `UpdateStep` variant (that enum is `Copy` and its steps feed `finish_update`, which setup must follow, per D13). Instead `update_site` calls a new `run_update_setup(&nginx_config, &UpdateSetupContext)` after `finish_update`, only when every requested step and `finish_update` succeeded; otherwise it prints `✗ setup skipped: …` and exits 1. `UpdateSetupContext { resolved: ResolvedSetup, php_cli: PhpVersion, scheme }`. PHP CLI version = the `--php` target (setup only runs if that step succeeded) or the detected version. If detection fails, refuse in preflight (fail closed, same rule as `--ssl`; do not use the default-version fallback). `UpdateStep::requested` keeps its signature, so no existing tests change. Guards: `wp-config.php` exists, else `✗ not a WordPress site (use --wp --setup)`; `is_installed` → refuse. Profile resolution + WP-CLI preflight happen in `update_site` before any step, like the PHP preflight. With `--wp --setup`, replace the "complete the wizard" hint in `update_with_wordpress` with the setup summary.
- **Edge case:** `core install` succeeded but a later step failed → the site is installed, so a re-run is refused by D11. The message prints which steps did not run and the exact `wp` commands (without secrets) to finish them by hand. Document this in the README.
- **Tests:** integration (exit 2/privilege/help); pure fns: `setup_precondition(has_wp_config, installed) -> Result<(), String>`, `setup_allowed(step_failures, finish_ok)`, `setup_scheme` (all branches, incl. `--ssl` Ok but `finish_update` restored → setup skipped); `#[ignore]` root: `update --wp --setup` on a static site.
- **DoD:** suite green; QA VM run of `update --wp --setup` and of refusal on an installed site.
- **Commit:** `feat(update): add --setup to finish WordPress installation on existing sites`

### P5 — Config file and named profiles
- **Depends:** P3 (P5b: + P4) · **Parallel with:** P4 (P5a only) · **Effort/difficulty:** s / med
- **Split:** P5a = file loading + `spawn --profile`; P5b (xs) = `update --profile`, after P4.
- **Goal:** defaults are configurable once per server; `--profile NAME` picks one.
- **Changes:** add `serde` + `toml` (D3; justify in the commit body). `#[derive(Deserialize)] #[serde(deny_unknown_fields)]` on `SetupProfile` + `ConfigFile { profiles: BTreeMap<String, SetupProfile> }`; option values as `toml::Value`, converted in `resolve`. `load_profile(path, name) -> Result<SetupProfile, ConfigError>` with `ConfigError { Insecure, Unreadable, Parse(String), UnknownProfile { name, available } }`. The trust check (D12) is a pure fn over `(file_type, uid, mode, has_password)` plus `(uid, mode)` per parent dir, so it is unit-testable; I/O: `OpenOptions` + `custom_flags(libc::O_NOFOLLOW)`, `file.metadata()`, read from the same `File`. `--profile <NAME>` on `spawn` and `update` (`requires("setup")`, value validated with the profile-name rule via `value_parser`). README section "Setup profiles" with the example file + field table + precedence.
- **Edge cases:** an empty file → no profiles, built-ins for `default`; a symlink → refused (`ELOOP` from `O_NOFOLLOW`); a TOML parse error prints only line/column + reason, **never the source snippet** (it may contain the password); a `[profiles.X]` with an invalid name → error listing it.
- **Tests:** parsing (full, empty, unknown field, wrong types, float/datetime/array option values rejected); precedence; unknown profile lists names; trust matrix (owner ≠ 0; 0o620/0o602 refused; 0o644 OK without password, refused with password; 0o600 OK; writable parent refused); parse-error message never contains the password value; `--profile` without `--setup` → exit 2; invalid profile name → exit 2.
- **DoD:** suite green; QA VM: a named profile changes title/locale/options.
- **Commit:** `feat(setup): load setup profiles from /etc/e2sp/config.toml`

### P6 — Plugins ⛔ **approval-gated: do not start until the user approves and provides the plugin list**
- **P6.1 — Plugin model + install step** · **Depends:** P5 · **Effort/difficulty:** s / med
  - Profile field `plugins = [{ source = "<slug|https URL|/abs/path.zip>", version = "x.y" (slugs only), activate = true, optional = false }]`. Validation: slug `^[a-z0-9-]{1,100}$`; a URL must be `https://`; a path must be absolute, `.zip`, a root-owned regular file, readable by `www-data` (or copied to a temp location it can read). `version` is only allowed with a slug.
  - Step: `plugin install <source> [--version=…] [--activate]`, after the core/options steps. A failure of an `optional` plugin → `⚠` warning, and setup continues; otherwise the whole setup fails (spawn → revert).
  - The built-in default profile gets the user's list (or stays empty if they want it only in the config file).
- **P6.2 — Optional extras (only if the user wants them):** remove bundled plugins/themes (`hello`, `akismet`, old default themes); `wp config set` constants for license keys (e.g. paid plugins), with values via stdin or the root-only config; `update --plugins` to apply a profile's plugin list to an already-installed site.
- **Open questions for approval:** the plugin list and sources (wordpress.org slugs vs private zips/URLs, e.g. for paid WP Media plugins); whether plugin failures should fail the spawn by default; the built-in list vs the config-file-only list; whether you want P6.2 items.

### P7 — Wrap-up
- **Depends:** P3–P5 (and P6 if approved) · **Effort/difficulty:** xs / low
- Update CLAUDE.md (module tree, "Current baseline" test count) and trim implemented-phase details from this plan (per your rules). Suggest a `chore: bump version` (0.1.2 → 0.2.0).

---

## Risks & mitigations

| Risk | Mitigation |
|---|---|
| Regression of current spawn/update behavior | Everything is behind `--setup`. Without it, code paths are unchanged; the existing tests + integration tests guard this. Setup code lives in new modules. |
| Running WordPress/plugin PHP as root | D5: always `runuser -u www-data`, with a cleared env. Root is never passed to `wp` (`--allow-root` is never used). |
| Secrets leaking (ps, logs, errors) | D7/D8 stdin; `Secret` type with redacted Debug/Display; errors never include stdin; a generated password is printed once and never written to disk. |
| Argv injection via profile values | Values go via stdin; positional args (locale, permalink) are validated so they can't start with `-`; `Command` argv, no shell. |
| Tampered config driving root actions | D12 (O_NOFOLLOW + fstat on the read fd + parent dirs); `deny_unknown_fields`; plugin sources validated (P6). |
| Local user hijacking WP-CLI via `wp-cli.yml` in the 777 site root | D14: cwd `/`, `WP_CLI_CONFIG_PATH=/dev/null`. |
| PHP CLI ≠ PHP-FPM version or missing `php-mysql` for CLI | D6 matching binary; preflight `php_check` (`mysqli` loaded) before mutation. `core install` errors are surfaced verbatim with a hint to install `php<X.Y>-cli php<X.Y>-mysql`. |
| Network hang (language packs/plugins) | Existing behavior for `curl` has no timeout either. Noted; if it shows up on QA, wrap the call with coreutils `timeout` (a small follow-up, not in scope). |
| `spawn` revert after setup failure loses nothing of value | The site is brand new, so revert is correct. `update --setup` never reverts (D11 + P4 edge case). |
| Unverified WP-CLI behaviors | Verified from WP-CLI/WP source where possible (already-installed exit 0, timezone sanitizing, stdin option values); the rest is in P2's QA-VM checklist before P3 builds on it. |
| `https` siteurl on HTTP-only nginx after an update rollback | D13: `update` setup runs only after a successful `finish_update`. |

## Out of scope (noted)
- `update --ssl` on an **already-installed** WP site leaves `siteurl`/`home` on `http://` (this happens today too). Possible follow-up: `wp search-replace` / `option update` when SSL is added.
- Making setup the default (e.g. config `setup_by_default = true` + `--no-setup`): easy follow-up if wanted.
- CLI overrides of individual profile fields (`--admin-user`, …): YAGNI, since profiles cover it. A `--admin-password` flag is deliberately excluded because it would leak via argv.
- Replacing the curl download with `wp core download`.

## Critical files
`src/utils/{wp_cli,setup_profile,wp_setup}.rs` (new), `src/utils/mod.rs`, `src/constants.rs`, `src/cli/{args,commands}.rs`, `src/main.rs`, `Cargo.toml`/`Cargo.lock` (P5), `README.md`, `tests/integration_tests.rs`, `CLAUDE.md` (P7).
