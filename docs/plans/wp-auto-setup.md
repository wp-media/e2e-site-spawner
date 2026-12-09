# Plan — Automatic WordPress setup (`--setup`) and plugin provisioning

## TLDR

- Today `spawn` downloads WordPress, creates the DB and `wp-config.php`, then stops: someone must finish the install wizard by hand. **That stays the default.**
- New opt-in flag `--setup` (on `spawn`, and on `update`) finishes the install with **WP-CLI**: admin user, title, URL, language, timezone, permalinks, search-engine visibility and arbitrary options. No wizard.
- Values come from a **profile**. A built-in `default` profile works with zero config. Optional root-owned `/etc/e2sp/config.toml` overrides it and adds named profiles (`--profile qa`).
- WP-CLI runs as `www-data` (never as root), with the PHP CLI matching the site's PHP-FPM version. Secrets and option values go through STDIN, never argv.
- Everything (WP-CLI, PHP `mysqli`, timezone, profile, site-name length) is checked **before** anything is created. A failed setup during `spawn` reverts the whole site (existing rollback). `update --setup` runs only after nginx changes were applied successfully, and refuses already-installed sites.
- A throwaway all-in-one **Docker e2e stack** (P6: nginx + PHP-FPM 8.1/8.3/8.5 + MariaDB + WP-CLI on Debian trixie-slim) runs the root-only `#[ignore]` tests and full CLI flows for the **whole tool**, locally and in an advisory CI job. Layout leaves room for an Apache flavour.
- P6.5 fixes a pre-existing leak found by P6.3: a failed SSL step (`spawn` rollback, `update --ssl`) now also unregisters the domain from acme.sh when that run registered it, and tests that make e2sp request a certificate (`--issue`) run only against the Docker fake.
- P6.6 fixes gaps found by P6.4: `delete`, `deactivate` and `activate` refuse sites whose nginx config lacks e2sp's marker (like `update`); `delete` also removes a deactivated site's `.conf.deactivated`, and refuses leftovers of a name without any e2sp config unless `--force`; site names are lowercased.
- P6.7 fixes cross-phase issues from the integrated audit: `update --setup` re-run hints that could never succeed (repeated `--ssl`), an over-broad PHP package hint, and adds container tests for `--setup` with `--ssl` and the spawn rollback after a failed setup.
- P6.8 makes the test suite safe on real hosts: no non-ignored test mutates system state as root, no test can request a real certificate, and root tests serialize on a shared lock (dedicated `*.e2sp.test` domains, freshness checks, cleanup guards).
- P6.9 fixes the final whole-branch audit: `delete` never removes a site or SSL dir another config uses (refuses up front), removes symlinks instead of following them, never keeps a WP site's DB for a static namesake; legacy mixed-case sites get the case hint from every command; `spawn` refuses a name with a deactivated config; dead code removed.
- Plugins (P7.x) are **approval-gated**: they are implemented only after you approve and send the plugin list.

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

**P6 (Docker e2e)**, verified 2026-12-09 — re-check when implementing each sub-phase:
- Docker Engine with BuildKit (Dockerfile frontend `docker/dockerfile:1`; `ADD --checksum` needs ≥ 1.6). Lint: hadolint ≥ 2.13 (2.12.0 rejects `ADD --checksum`; 2.13.1/2.14.0/2.16.0 verified), shellcheck. Base `debian:trixie-20261123-slim` (latest dated trixie-slim tag).
- Packages (`--no-install-recommends`): nginx 1.26.3 (Debian), MariaDB 11.8.9 (Debian), PHP 8.1/8.3/8.5 from `packages.sury.org/php` (key fingerprint `15058500A0235D97F5D10063B188E2B695BD4743`, expires 2028-02-04; file pinned by sha256), WP-CLI phar 3.0.1 (sha256 from the release asset).
- CI (P6.2): `docker/setup-buildx-action@v4` (v4.4.1), `docker/build-push-action@v7` (v7.4.0), existing `Swatinem/rust-cache@v2`.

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
Steps 2+ (including P7 plugin steps) get `--user=<admin_user>` appended by the planner (D15). Step 1 never does.
1. `core install --url=<scheme>://<site> --title=<title> --admin_user=<u> --admin_email=<e> --skip-email --prompt=admin_password` (stdin = password + `\n`). WP-CLI exits **0** with stdout `WordPress is already installed.` when it is (verified in core-command `Core_Command::install`): `run_setup` treats that output as a failure (`AlreadyInstalled`) and stops before any option step. This is the real D11 safeguard.
2. If locale ≠ `en_US`: `language core install <locale> --activate`.
3. `option update timezone_string` (stdin = timezone). WP's `sanitize_option` rejects names not in `timezone_identifiers_list(DateTimeZone::ALL_WITH_BC)` and WP-CLI then reports "value … is unchanged" with exit 0 (silent no-op). So the preflight validates the timezone with the site's PHP CLI (P0 `php_check`), and step 3 is followed by `option get timezone_string`, which must equal the value.
4. If permalink set: `rewrite structure <structure>`. Validation guarantees it starts with `/`, so it can never be parsed as a flag.
5. `option update blog_public` (stdin = `1`/`0`).
6. For each custom option (sorted): `option update <name>` (stdin = value).
7. (P7) plugins.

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
  - Status: `qa_full_setup_password_and_empty_option` **passes in the P6.1 container** (2026-12-09). [x] b (empty option) · [ ] a: the programmatic `wp_check_password` check (tab/specials) passes; the manual browser login is still pending (QA VM).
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

### P6 — Docker e2e test stack
Tests the **whole tool** (every lifecycle command), not only `--setup`, in a throwaway all-in-one container laid out like a QA LNMP host. Needs nothing from P3–P5 for the general tool; the `--setup` e2e tests added by P3/P4 run through the same runner unchanged. Decisions (user): Debian `trixie-slim` + sury PHP (8.1/8.3/8.5 side by side); one container (nginx + PHP-FPM + MariaDB + WP-CLI + `runuser`), plain shell entrypoint, no systemd/supervisor; e2e tests stay Rust `#[ignore]` tests run as root in the container; CI job advisory first, x64 only.

```text
docker/
├── common/  entrypoint.sh · db-init.sql · run-tests.sh (P6.1) · fake-acme.sh · shims/{sudo,systemctl} (P6.3)
├── nginx/   Dockerfile · start-web.sh          → image e2sp-e2e:nginx
└── apache/  (future, not built) same contract  → e2sp-e2e:apache; needs e2sp Apache support first
```
- **Contract** (every flavour): entrypoint starts MariaDB, every `php-fpmX.Y`, then the flavour's `/usr/local/lib/e2sp-e2e/start-web` (returns 0 once serving), waits for sockets, `exec "$@"`. Debian `tini` is the image's PID 1 (`ENTRYPOINT [tini, -g, --, entrypoint]`): reaps the daemons and forwards signals, so no `docker run --init`. Build context = repo root; root `.dockerignore` is an allowlist (`docker/common/`, `docker/<flavour>/`), so `target/` is never sent.
- **Test binaries are built outside the image** (runner / host `cargo test --no-run`) and mounted at the **same absolute path**: `cargo_bin_cmd!` embeds `CARGO_BIN_EXE_e2sp` at compile time. They must need glibc ≤ 2.41 (trixie).

#### P6.1 — Image, entrypoint and in-container test runner
- **Depends:** — · **Parallel with:** P3–P5 · **Effort/difficulty:** s / med
- **Goal:** one command builds `e2sp-e2e:nginx`; one command runs the whole existing `--ignored` suite as root inside it, including the P0/P2 `qa_*` checks.
- **Changes:**
  - `docker/nginx/Dockerfile`: `FROM debian:trixie-<date>-slim` (dated tag); sury keyring via `ADD --checksum` (`signed-by`), WP-CLI phar via `ADD --checksum --chmod=0755` to `/usr/local/bin/wp` (root-owned); one `RUN`: `apt-get update --error-on=any`, `ca-certificates` first (sury is HTTPS-only), then `--no-install-recommends` `curl openssl nginx mariadb-server systemd-standalone-tmpfiles tini` + `php<v>-{fpm,cli,mysql}` per `ARG PHP_VERSIONS="8.1 8.3 8.5"` (all three needed: `test_spawn_with_php_as_root` uses 8.3, `test_update_php_as_root` 8.1 → 8.5; without them those tests only take their "not available" branch); clean apt lists/caches; create `/etc/nginx/ssl`. `systemd-standalone-tmpfiles` satisfies php-fpm's `systemd | systemd-tmpfiles` (avoids full systemd); perl stays (hard dep of `mariadb-server`).
  - `docker/common/entrypoint.sh` (POSIX sh): root check; `mariadbd --user=mysql &` → wait socket (fail fast if the process dies) → `db-init.sql`; each `/usr/sbin/php-fpm*` `--daemonize` → wait `/run/php/phpX.Y-fpm.sock`; `start-web`; `exec "$@"`. Timeout `E2SP_E2E_TIMEOUT` (default 30 s; must be a positive integer ≤ 3600, else `die`). Logs: MariaDB `/var/log/e2sp-e2e/mariadb.log`, nginx `/var/log/nginx/`, PHP-FPM `/var/log/phpX.Y-fpm.log` (Debian defaults).
  - `docker/common/db-init.sql`: `CREATE USER IF NOT EXISTS 'wordpress'@'localhost' IDENTIFIED BY 'pleaseadvise'` (e2sp grants to it but never creates it).
  - `docker/nginx/start-web.sh`: `nginx -t -q`, `nginx`, wait for `/run/nginx.pid` (e2sp reloads via `nginx -s reload`).
  - `docker/common/run-tests.sh` → `e2sp-e2e-run-tests --e2sp PATH TEST_BIN… [-- LIBTEST_ARG…]`: `-h/--help`; root check; refuses any fixture leftover (site dir, `.conf`, `.conf.deactivated`, DB `wp_qa_fixture_e2sp_test`; DB query error → refuse); spawns a fresh **not installed** WP fixture `qa-fixture.e2sp.test` (a spawn failure aborts the run before any test; e2sp reverts it), exports `E2SP_TEST_SITE{,_ROOT}` for the `qa_*` tests; the delete trap is armed only after a successful spawn; runs each binary with `--ignored --test-threads=1` (tests share qa9, DB names, nginx); runs all binaries even after a failure; exit 1 if any failed, 2 on usage errors.
  - `.dockerignore`, `docker/README.md` (exact build/run commands), README: link it from "Development"; host requirements `/etc/nginx/ssl` (needed even by `delete`) and the `wordpress` DB user.
- **Edge cases:** sury index fetch failure must fail the build (default apt only warns); service that dies before its socket → immediate error, not a 30 s wait; leftover fixture → refuse (a stale installed site would fail `qa_full_setup…`); non-root container user → entrypoint refuses.
- **Tests:** shellcheck + hadolint (≥ 2.13: 2.12.0 rejects `ADD --checksum`) clean; build; full `--ignored` suite in the container; failure paths (missing `--e2sp`, a failing binary → rc 1 while later binaries still run, non-root → refuse, invalid timeout, each fixture leftover kind, fixture spawn failure → nothing deleted); `docker stop` fast and orphans reaped; after a run no fixture conf/dir/`wp_*` DB remains.
- **DoD:** all ignored tests pass in the container (each failure explained with evidence, no test weakened); image size and component versions recorded here.
- **Result (2026-12-09, arm64 host):** **23/23 ignored tests pass** (21 unit incl. the 4 `qa_*`, 2 integration; ~12 s incl. the WP fixture); fixture, confs and `wp_*` DBs gone afterwards. Image **129 MB** compressed on arm64 and amd64 (616 MB unpacked); nginx 1.26.3, MariaDB 11.8.9, PHP 8.1.34/8.3.37/8.5.13, WP-CLI 3.0.1; systemd not installed (perl is, via `mariadb-server`). `tini` adds ~0.7 MB unpacked (compressed size unchanged at 129 MB); `docker stop` of a non-interactive run takes ~0.25 s (an interactive `bash` ignores SIGTERM, so it is killed after Docker's 10 s timeout), and orphaned processes are reaped (1 zombie without tini, 0 with it). Build ~45 s (base image cached).
- **Commit:** `test(docker): add all-in-one nginx e2e image and in-container test runner`

#### P6.2 — Advisory CI job
- **Depends:** P6.1 · **Parallel with:** P6.3, P6.4 · **Effort/difficulty:** xs / low
- **Goal:** every PR to / push on `develop` (+ `workflow_dispatch`) runs the container suite; it never blocks a merge.
- **Changes:** `.github/workflows/ci.yml` job `e2e` "E2E (${{ matrix.server }}, advisory)": `matrix.server: [nginx]`, `ubuntu-24.04` (x64 only), `timeout-minutes: 25`, `continue-on-error: true`, **not** in the `ci` gate's `needs`. Steps: checkout (`persist-credentials: false`), `dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2`; `cargo test --no-run --locked --message-format=json | jq -r 'select(.reason=="compiler-artifact" and .profile.test) | .executable'` → bins (this also builds `target/debug/e2sp`); `docker/setup-buildx-action@v4`; `docker/build-push-action@v7` (`context: .`, `file: docker/${{ matrix.server }}/Dockerfile`, `load: true`, `tags: e2sp-e2e:${{ matrix.server }}`, `cache-from/to: type=gha,scope=e2e-${{ matrix.server }}` (`mode=max` on `to`)); `readarray -t bins` from the list, then `docker run --name e2sp-e2e -e E2SP_E2E_TIMEOUT=60 -v "$PWD:$PWD" -w "$PWD" e2sp-e2e:<server> e2sp-e2e-run-tests --e2sp "$PWD/target/debug/e2sp" "${bins[@]}"` (no `--rm`); on failure `docker cp e2sp-e2e:/var/log` → `actions/upload-artifact@v7` (`e2e-logs-<server>`, 7 days). Build-record artifact off (`DOCKER_BUILD_RECORD_UPLOAD: false`). No `needs: [check]` (parallel, faster feedback). README CI table row.
- **Edge cases:** no image push/registry (image stays on the runner); empty bin list → fail the step; keep `permissions: contents: read` (the GHA cache uses the runtime token, verify on the first run); re-check action majors before implementing. If the job lints the Dockerfile, pin hadolint ≥ 2.13 (2.12.0 cannot parse `ADD --checksum`; latest v2.16.1).
- **Tests/DoD:** job green on a PR; cold and warm durations recorded here. Promote to the `ci` gate only after it is stable (separate change, user decision).
- **Result (2026-12-09, local replay on the arm64 dev host; GHA run pending):** actionlint 1.7.12 (+ shellcheck) clean. The job's exact run commands replayed: **25/25 ignored tests pass** (21 unit incl. the 4 `qa_*`, 4 integration incl. `test_spawn_setup_as_root` / `test_update_wp_setup_as_root`); image build 62 s uncached / 2 s cached, test binaries ~10 s cold, container run ~25 s. Failure path: `docker cp …:/var/log` from the stopped container collects the MariaDB/nginx/PHP-FPM logs (~20 KB); a missing container is tolerated. Deviations: `docker run` drops `--rm` so the stopped container's logs can be copied out on failure (the runner VM is discarded anyway); the job adds read-only `actions: read`: buildx's GHA exporter lists cache keys via `GET /repos/…/actions/caches` with `GITHUB_TOKEN` (`ghtoken`), which needs Actions read (else it logs an error and falls back to per-blob probing); cache reads/writes use `ACTIONS_RUNTIME_TOKEN` (no permission). Hadolint not run in CI. **TODO after the first GHA runs:** record cold and warm job durations here.
- **Commit:** `ci: add advisory Docker e2e job for the nginx stack`

#### P6.3 — Offline SSL: fake `acme.sh` + shims
- **Depends:** P6.1 · **Parallel with:** P6.2 · **Effort/difficulty:** m / med (emulator + shims + 4–5 root tests + rollback injection)
- **Goal:** exercise e2sp's SSL orchestration (`spawn --ssl`, `update --ssl`, `delete`, rollback) without public DNS or Let's Encrypt (`--server letsencrypt` is hard-coded, so Pebble needs a code change).
- **Changes:** `docker/common/fake-acme.sh` → `/usr/local/bin/acme.sh`. Emulates exactly the argv shapes in `src/utils/ssl.rs` (read them; do not guess): `--version` (prints a marker line `e2sp-fake-acme`), `--issue … -d <d> … [--force]` (openssl self-signed key + fullchain into `/root/.acme.sh/<d>_ecc/`), `--info -d <d>` (`DOMAIN_CONF=…`), `--install-cert` (copy to `--key-file`/`--fullchain-file`, then `sh -c` the `--reloadcmd`), `--remove`. Any other argv → exit 1 with the argv on stderr (drift shows up loudly). Failure injection: `E2SP_FAKE_ACME_FAIL=issue|install`. Shims `/usr/local/bin/sudo` (`exec "$@"`) and `/usr/local/bin/systemctl` (`reload nginx` → `nginx -s reload`, else exit 1). Dockerfile copies them.
- **Tests:** new `#[ignore]` integration tests (dedicated domain, refuse if it exists, delete guard like qa9): `spawn --ssl` static → conf has the HTTPS marker, `curl -k https://<d>` (resolve to 127.0.0.1) 200; `update --ssl` on an HTTP site; `delete` removes the cert dir; injected issue/install failure → full rollback (no conf, dir, DB). **Safety:** each test first checks that `acme.sh --version` contains `e2sp-fake-acme`; otherwise it prints a visible `SKIPPED (<test>): acme.sh is not the e2sp fake` line on stderr and returns, so a QA VM never requests real certificates and the skip is never silent (libtest has no runtime skip).
- **DoD:** suite green locally and in the container.
- **Result (2026-12-09, arm64 host):** **30/30 ignored tests pass** in the container (21 unit, 9 integration incl. the 5 new `test_ssl_*_as_root`: static spawn + delete, WP spawn → `302` to `https://…/install.php`, `update --ssl` + refusal of a second one, issue/install failure → full rollback); HTTPS is checked with `curl --cacert <installed fullchain>` (stricter than `-k`); nothing left afterwards (confs, sites, `/etc/nginx/ssl`, `/root/.acme.sh`, `wp_*` DBs). Outside the fake (host, or the image with a non-fake `acme.sh` mounted) each prints `SKIPPED (<test>): acme.sh is not the e2sp fake` (written to the raw stderr handle: libtest captures `eprintln!` of passing tests); in the image (`ENV E2SP_E2E=1`) a missing/broken fake fails them instead. Mutant check: a no-op `--remove` fails the delete test. Deviations: option order is free (each once) instead of positional; HTTP-01 is verified against the local nginx with up to 5 tries 1 s apart (the first fetch after e2sp's `nginx -s reload` gets the old workers' 404); a missing webroot is an error. **Finding (product, fixed by P6.5):** spawn rollback does not undo acme.sh state: after an issue failure (acme.sh 3.x saves `<d>.conf` before verifying, the fake too) or an install failure the domain stays tracked in `/root/.acme.sh/<d>_ecc/<d>.conf` (real acme.sh would keep trying to renew a deleted site). The rollback tests asserted that state via `ROLLBACK_REMOVES_ACME_REGISTRATION` (`true` since P6.5: the registration must be gone) and clean acme.sh's dir themselves.
- **Commit:** `test(docker): emulate acme.sh offline to exercise SSL flows`

#### P6.4 — Lifecycle e2e tests
- **Depends:** P6.1, P6.3 (sequential: both edit `tests/integration_tests.rs`) · **Parallel with:** P6.2, P6.5 · **Effort/difficulty:** s / med
- **Goal:** cover every command end to end, not only `--php`.
- **Changes:** `#[ignore]` tests in `tests/integration_tests.rs` (dedicated `*.e2sp.test` domains, refuse if present, delete guard): `spawn` WP → `curl` 302 to `/wp-admin/install.php`, `wp_<site>` DB exists; `spawn --no-wp` → 200 + default index; `list` shows both; `deactivate` → `.conf.deactivated`, site no longer served; `activate` reverses; `update --wp` on a static site; `delete` → conf, dir and DB gone; unmanaged (hand-written) conf → every mutating command refuses. Host-header requests via `curl -H 'Host: <d>' http://127.0.0.1`.
- **Tests/DoD:** all pass in the container; failure paths assert nothing is left behind.
- **Result (2026-12-09, arm64 host):** **35/35 ignored tests pass** in the container (21 unit, 14 integration incl. the 5 new `test_lifecycle_*_as_root`); run ~49 s incl. the WP fixture (lifecycle tests ~29 s), nothing left afterwards (confs, sites, SSL, `wp_*` DBs, `/etc/e2sp`). Mutants (flipped gap constants) fail; guards verified (existing site/DB/config file → refuse without deleting; no `E2SP_E2E=1` → profile test `SKIPPED`). Additions: `delete` of a deactivated site; a container-only named-profile test (P5b note) for `spawn`/`update --wp` `--setup --profile` (title, admin, profile password, timezone, permalinks, `blog_public`, options; `en_US`, no language pack). `run-tests.sh` unchanged. Deviations: "unmanaged conf → every mutating command refuses" is only true for `update`. **Findings (product, not fixed, verified in the container):** (1) `deactivate`/`activate`/`delete` never check the managed marker: `delete` of a hand-written site removes its conf, dir, SSL dir, acme.sh registration and DB (and `nginx/utils.rs` docs claim it only deletes managed configs); (2) `delete` removes only `<d>.conf`, so a deactivated site keeps `<d>.conf.deactivated` (a later `activate` serves a site without files/DB); (3) minor: `delete` of a nonexistent site exits 0, `update` of a deactivated site says "not managed". (1)/(2) are asserted as today's behaviour via `RENAME_REFUSES_UNMANAGED` + `DELETE_REFUSES_UNMANAGED` / `DELETE_REMOVES_DEACTIVATED_CONF = false` (fix approved as P6.6, which flips them).
- **Commit:** `test(e2e): cover the full site lifecycle in the Docker stack`

#### P6.5 — acme.sh rollback fix + container-only SSL tests
- **Depends:** P6.3 · **Parallel with:** P6.4 (both edit `tests/integration_tests.rs`: keep to the P6.3 block / an own `BEGIN/END P6.5` block) · **Effort/difficulty:** s / med
- **Goal:** a rolled-back SSL step leaves no acme.sh registration it created; no test can make a real `acme.sh` issue a certificate (tests that only `delete` their own fresh `*.e2sp.test` name are not gated; P6.8).
- **Changes:**
  - `utils::ssl`: `is_registered_with_acme(site)` (`--info` → `DOMAIN_CONF` exists; fallback: `<home>/<d>[_ecc]/<d>.conf`); pure `acme_rollback_action(registered_before, registered_now)` → `KeepPreExisting | Unregister | Nothing`; `rollback_acme_registration(site, registered_before)` runs it and calls `remove_site_from_acme` only for `Unregister`.
  - `spawn`: before `generate_ssl`, record `SpawnSteps::AcmeRegistration { registered_before }` (after `CreateSSLDirectory`, so LIFO reverts it before the SSL dir; in no step group). `revert_site_spawn` rolls it back best effort (failure → warning + manual `acme.sh --remove` hint; the rollback continues and still exits 1).
  - `update --ssl`: checks the registration before creating the SSL dir; every failure that removes the SSL dir (issuance/install, backup read, append/`nginx -t` with a successful restore) also rolls the registration back; the "acme.sh still tracks" note is printed only when it is kept. A failed restore keeps both certs and registration (config still references them).
  - Re-run safety: `--remove` keeps key + cert, so a later spawn/`update --ssl` (or a re-spawn after `delete`) must not reuse them via `--install-cert` alone (that writes a bare `<d>.conf` without `Le_Webroot`/`Le_API`, and every acme.sh renewal then fails). Pure `decide_cert_dir_state` over the dir facts: no `<d>.conf` but a valid cert + key and a `<d>.conf.removed` whose `Le_Domain`/`Le_Webroot` (parsed as `KEY='value'`, never sourced) match the site → `Restorable`: hard-link it back to `<d>.conf`, then `--install-cert` (no new issuance: QA re-spawns the same names, LE allows 5 duplicate certs/week); otherwise (mismatch, unreadable/malformed, expired) → `Incomplete`/`Expired` → `--issue --force`. A restore needs no extra rollback step: `registered_before` was false, so a later failure in the same run `--remove`s it back to `.removed`. The fake refuses an existing key without `--force` (`Domain key exists`), like acme.sh's `createDomainKey`.
  - `delete`: asks `is_registered_with_acme` first; "not an issued domain" / "already been removed" from `--remove` count as OK (no false failure after a rollback unregistered it). A kept pre-existing registration prints the shared tracking note (spawn and update).
  - Unsafe non-ignored tests become `#[ignore]` + fake-gated (`ssl.rs`: a minimal `fake_acme_or_skip` copy of the P6.3 helper; integration: the root branches move to `*_as_root` ignored tests, the non-root privilege assertions stay non-ignored).
- **Edge cases:** registration predating the run (manual, leftover, or an existing site on `update --ssl`) is never removed; acme.sh unusable for the pre-check → fail before any change (`generate_ssl` would fail anyway); `--remove` failure never masks the original error; issuance failing after acme.sh saved `<d>.conf` (acme.sh 3.x) is covered because the step is recorded before `--issue`; a re-run after an unregistering rollback or `delete` restores the removed registration (or re-issues when it does not match), never installs with a bare conf; a restored registration is unregistered again if that run fails.
- **Tests:** unit: `acme_rollback_action` (all 4 inputs), conf-path resolution (`--info`, fallback plain/ECC, none), unregistered cert dir → `Incomplete`, `delete`'s not-registered error matcher, tracking note. `decide_cert_dir_state` (match → restore, webroot/domain mismatch, unreadable/malformed, expired → re-issue), `acme_conf_value`, `restore_acme_registration`. Container (`#[ignore]`, fake logs its argv via `E2SP_FAKE_ACME_LOG`): install-failure rollback → re-run and delete → re-spawn both restore (no `--issue`, conf with `Le_Webroot`); a foreign `Le_Webroot` re-issues; `update --ssl` on a healthy registration does not `--issue`; `delete` after a failed `update --ssl` reports no acme failure; `ROLLBACK_REMOVES_ACME_REGISTRATION = true` (issue + install rollback), `update --ssl` install failure → registration removed, pre-existing registration + failed `update --ssl` → kept; the newly ignored tests run (not skip) in the image.
- **DoD:** gate green; full ignored suite green in the container incl. the above.
- **Result (2026-12-09, arm64 host):** **48/48 ignored tests pass** in the container on this branch after merging P6.4 (25 unit incl. the 4 newly ignored `ssl.rs` tests; 23 integration incl. 9 from P6.5: the 3 `*_as_root` root branches, 2 `update --ssl` failure tests, 2 registration-restore tests, the foreign-webroot re-issue test and the healthy-registration `update --ssl` test); nothing left afterwards. Mutants (no `--remove`; ignore `registered_before`; drop the conf check; never restore) fail the rollback / keep / restore tests. Extra unsafe tests found and gated: `ssl::test_command_execution_errors` and `ssl::test_domain_name_handling` (non-root `--issue` for `test.com`, `simple.com`, …, confirmed with a logging `acme.sh` stub on PATH), `test_ssl_requires_acme_sh` (root: real `--issue`). Audit follow-ups folded in: re-runs after an unregistering rollback or `delete` restore the removed registration (or re-issue when it does not match) instead of installing with a bare, unrenewable `<d>.conf`; `delete` no longer reports an already-removed domain as a failure.
- **Commit:** `fix(ssl): unregister the domain from acme.sh when an SSL step is rolled back`

#### P6.6 — Unmanaged-site guard for `delete` / `deactivate` / `activate`
- **Depends:** P6.4, P6.5 (both edit `tests/integration_tests.rs`; P6.4's gap constants are flipped here) · **Parallel with:** — · **Effort/difficulty:** s / med
- **Goal:** no lifecycle command mutates a site whose nginx config e2sp does not manage (CLAUDE.md: "use `is_managed_by_this_tool()` before mutating a site"); `delete` leaves no config behind and never deletes resources it cannot attribute to an e2sp site. User decisions: refuse (exit 1, clear message, nothing touched), like `update`; no config but leftovers → refuse unless `delete --force`; site names lowercased silently.
- **Changes:**
  - New `src/nginx/managed.rs` (helper layer, no panics): `ConfigFileState { Absent, Managed, Unmanaged }` + `config_file_state(path)` (I/O: `symlink_metadata` NotFound → `Absent`; any symlink, other error, non-file, unreadable/non-UTF-8, no marker → `Unmanaged`, i.e. fail closed; reuses `is_managed_by_this_tool`); `SiteConfigs` (`<d>.conf`, `<d>.conf.deactivated`) + `inspect`; pure decisions: `rename_decision(source, target)` → `Rename | NothingToDo | RefuseUnmanaged | RefuseTargetExists`, `delete_decision(&configs)` → `Proceed(Vec<ConfigRole>) | NoConfig | RefuseUnmanaged(ConfigRole)`, `update_refusal(&configs, root_exists)` → `None | Some(Missing | Deactivated | Unmanaged)`.
  - New `src/utils/leftovers.rs`: `find_leftovers` (I/O: site dir, SSL dir, DB `wp_<d>`, acme.sh registration; a failed DB/acme.sh check → `Unverified`, counted as a leftover) + pure `no_config_delete_decision(&leftovers, force)` → `NothingToDelete | Refuse | CleanLeftovers`.
  - New `src/nginx/conf_scan.rs`: `config_site_names(conf_dir)` (I/O: every `.conf`/`.conf.deactivated` name, symlinks included) + pure `site_name_of_config`, `case_variants`, `sites_sharing_db` and `db_drop_decision` → `Drop | KeepShared(Vec<String>) | KeepUnknown(String)` (`create_db_name` folds `.` and `-` to `_`, so `a-b.x` and `a.b.x` share `wp_a_b_x`). `delete` never drops a DB another configured site maps to (`✓ … is used by site …; not dropped.`; unreadable `conf.d` → kept, step failed); the leftovers list notes it as `SharedDatabase` for information only (not removable: alone it means "nothing to delete", exit 0); a WordPress `spawn` and `update --wp` refuse a name whose DB name another configured site maps to (pure `name_conflict`, before any change; the old spawn failed late on `DatabaseExists` and rolled back without dropping the other DB, and the old `update --wp` printed "check and clean up any existing database", both verified in the container).
  - `delete` without config and `spawn` refuse (exit 1, `--force` or not) when a config differs only in letter case (legacy site spawned before lowercasing; nginx would ignore a new lowercase site as a conflicting server name).
  - `delete` (step and leftovers scan) treats "acme.sh not installed" (`NotFound` when spawning it; `ssl::is_registered_with_acme_if_installed`) as not registered, so hosts without acme.sh (only needed for `--ssl`) can delete; any other acme.sh error still fails closed.
  - `delete` steps report through `report_delete_step`; any failed step → `✗ Site '<d>' was only partially deleted: …`, exit 1 after nginx validate + reload (before: exit 0).
  - `rename_noreplace` (P6.5) moves from `utils::ssl` to new `utils::fs_atomic` (shared); `deactivate`/`activate` rename with it (atomic, never overwrites).
  - `deactivate`/`activate`: decide on (source, target) before renaming; `delete`: decide before removing anything, then remove every managed config (`.conf` and/or `.conf.deactivated`); `NoConfig` → leftovers decision; new `delete --force`; `update`: `exit_unless_existing_managed_site` uses `update_refusal` (a deactivated managed site gets "is deactivated", not "not managed").
  - `args.rs`: shared `site_name_arg` with value parser `normalize_site_name` (ASCII lowercase; Unicode folding could turn e.g. the Kelvin sign into `k`) for `spawn`/`delete`/`deactivate`/`activate`/`update` (`list` takes no name).
  - Fix the false doc claim in `nginx/utils.rs` and the command doc comments; README, `docker/README.md` (lifecycle table, drop the "known product gaps" note), `--help` and `run-tests.sh`'s leftover hint updated.
- **Edge cases:** deactivated managed site → marker read from `.conf.deactivated`; both files → `deactivate`/`activate` refuse (`RefuseTargetExists`), `delete` removes both only if both are managed; unreadable / non-regular / symlinked config → `Unmanaged` → refuse; no config: `deactivate`/`activate` keep "Nothing to …" (exit 0); `delete` exits 0 only if nothing exists, else lists leftovers and exits 1 (`--force` cleans them; it never overrides an unmanaged refusal and never touches other configs); legacy mixed-case sites (spawned before) are no longer reachable by name: `delete` refuses with a hint, rename them by hand; a shared DB name is never dropped (also not by `--force` or a managed `delete`); `delete` exits 1 when any step failed (e.g. MySQL down), after cleaning what it could.
- **Tests:** unit: every decision input combination (incl. `db_drop_decision`, `case_variants`, `sites_sharing_db`, `name_conflict`, shared DB not removable), acme.sh `NotFound` mapping, `config_site_names` with `TempDir`, delete steps (`report_delete_step`, SSL/DB/config steps, failure reporting), `config_file_state` with `TempDir` (absent, both markers, no marker, empty, directory, dangling symlink, symlink to a managed file, non-UTF-8, mode 000), message builders, `SiteToggle`, rename both ways, `remove_site_configs`, leftovers display/`checked`/`path_exists`, `normalize_site_name`, every site command lowercases, `--force` parse; non-root CLI: uppercase names and `delete --force` reach the privilege gate. Container: P6.4's `RENAME_REFUSES_UNMANAGED`, `DELETE_REFUSES_UNMANAGED`, `DELETE_REMOVES_DEACTIVATED_CONF` → `true`; `test_guard_*_as_root` (`BEGIN/END P6.6`): hand-written `.conf.deactivated` only; managed + hand-written pair; managed pair (uppercase name); no config + leftovers → refuse, `--force` cleans, custom config untouched; symlinked `.conf` / `.conf.deactivated` → refuse, target untouched; shared DB name (spawn and `update --wp` refused, delete/`--force` exit 0 with a note, managed delete keeps it, owner's delete drops it); legacy mixed-case config → `spawn`/`delete` refuse; acme.sh hidden from `PATH` → `delete` of a static site and of a never-existing name exit 0. Every refusal loop also runs `delete --force`. Drop guards that run `e2sp delete` pass `--force`.
- **DoD:** gate green; full ignored suite green in the container; no non-P6.4 test changed (or justified in the commit).
- **Result (2026-12-09, arm64 host):** **56/56 ignored tests pass** in the container (25 unit, 31 integration incl. the 8 `test_guard_*_as_root` and the flipped P6.4 constants); gate green (565 + 38 non-ignored); the auditors' probes (DB-name collision, legacy mixed case, MariaDB down + `--force`, unmanaged/symlinked `.conf`/`.conf.deactivated` + `--force`, clean spawn→delete exit codes, no acme.sh) behave as specified. Mutant (anything existing counts as managed; checked on the first iteration) fails the unmanaged lifecycle test and two guard tests. P6.4's deactivated-`update` check also asserts "is deactivated"; the `e2sp delete` drop guards (`DeleteSiteGuard` for qa9, P6.3 `SslCleanup`, P6.4 `LifecycleCleanup`) pass `--force`.
- **Commit:** `fix(cli): refuse to delete, activate or deactivate sites not managed by e2sp`

#### P6.7 — Cross-phase fixes from the integrated audit
- **Depends:** P6.5 (P6.6 for the merge) · **Parallel with:** P6.6 (merge conflicts expected in `src/cli/commands.rs` and `tests/integration_tests.rs`) · **Effort/difficulty:** m / med
- **Goal:** every re-run hint `update --setup` prints can succeed as printed; setup failure hints name the real cause; the `--setup` + `--ssl` flows and the spawn rollback after a setup failure are covered in the container.
- **Changes:**
  - **I1** (`commands.rs`): `finish_update` returns `NginxApply` (`NotNeeded | Reloaded | ReloadFailed | Restored | RestoreFailed`) instead of `Result<(), ()>`. Pure `rerun_plan(steps, outcomes, apply) -> Rerun { prerequisites, flags, already_present }` replaces `rerun_flags`: a step that returned `Ok` is never repeated unless a restore undid it (`Restored`/`RestoreFailed`); `ReloadFailed` → prerequisite "reload Nginx" (its changes are on disk, valid); a restore that dropped a fresh HTTPS block (or a `ConfigLeftModified` SSL step) → prerequisite "remove the kept certificates `sudo rm -r /etc/nginx/ssl/<d>`" (`update --ssl` refuses while they exist), only when the config on disk no longer references `<dir>/` (else: remove them once nothing references them); `RestoreFailed` → "repair the config first". `update --wp --setup` on an existing `wp-config.php` also runs the installed-site check in the preflight (`target_check_needed`), so an installed site is refused before any change instead of getting a hint that fails. The hint prints them as numbered steps before the command. `update --ssl` on files without an HTTPS block names the directory to remove.
  - **M1**: `StepFailure::AlreadyPresent` for `--ssl` on a site with an HTTPS block and `--wp` with an existing `wp-config.php` (check moved out of `update_with_wordpress`); such flags are omitted from the re-run with a one-line note.
  - **M2** (`setup.rs`): the `php<X.Y>-cli php<X.Y>-mysql` hint only for a failed `core install` (`wp_setup::CORE_INSTALL_LABEL`) or stderr naming the PHP runtime (a word `php`, `php<X.Y>` or containing `mysqli`; `.php` paths do not count).
  - **N1**: drop the test-only `SiteUrl::scheme()`/`as_str()` (and the `scheme` field); tests use `Display`. **N2**: one builder `setup::update_setup_command(site, flags, profile)` for every printed `update … --setup` command (`commands.rs` skip hint, `setup/update.rs` core-install hint); `profile_flag` becomes private. `AfterSteps`/`rerun_plan` stay in `commands.rs` for now (P6.6 conflict risk; move to `cli::setup::update` later). **N4**: README: the phar must be world-readable; `update --help`: setup runs only if every other step and the nginx apply succeeded; `update` preflight refusals end with "Nothing was changed." (`SetupCommand::{Spawn, Update}`).
- **Tests:** unit: `rerun_plan` (every outcome × apply, already-present, prerequisite dedup/order), skip-hint lines, `NginxApply` exit codes, `update_setup_command`, M2 matrix, "Nothing was changed." for update. Container (`#[ignore]`, block `BEGIN/END P6.7`, domains `x67-*.e2sp.test`, fake acme + `E2SP_E2E` guard, P6.4 `ConfigFileGuard`): `spawn --setup --ssl` (https siteurl + login line), `update --ssl --setup`, `update --wp --ssl --setup` (D13), the already-present hint run as printed, `update --wp --setup` refused on an installed site, the "remove the kept certificates" remedy after a simulated restore, a setup failure (invalid locale) reverting the spawn with and without `--ssl` (incl. acme unregister); no profile password/option value in any output.
- **DoD:** gate green; full ignored suite green in the container. `test_rerun_flags_repeat_failed_and_undone_steps` encoded the flawed expectation (`--ssl` repeated after a failed apply): replaced, justified in the commit body.
- **Result (2026-12-09, arm64 host):** **62/62 ignored tests pass** in the container after merging P6.6 (25 unit, 37 integration incl. the 6 `test_x67_*_as_root`); gate green (582 + 38 non-ignored). An earlier run lost a test to a wordpress.org download error (`curl: (92)` HTTP/2), green on re-run. Mutants (re-add already-present flags; PHP hint for every failure; no installed-site check with `--wp`) fail the matching container tests.
- **Commit:** `fix(update): give re-run hints that can succeed and scope setup failure hints`

#### P6.8 — Test-suite safety on real hosts
- **Depends:** P6.5 · merges after P6.6/P6.7 (all edit `tests/integration_tests.rs`: own `BEGIN/END P6.8` block; elsewhere only one-line lock insertions, domain constants and the listed rewrites) · **Effort/difficulty:** s / med
- **Goal:** `cargo test` (any user) and `cargo test -- --ignored` (root, any thread count) are safe on a QA VM: nothing outside dedicated, freshness-checked `*.e2sp.test` names is mutated, only the fake `acme.sh` can be asked to issue, and every root test asserts real outcomes.
- **Changes:**
  - Shared `tests/support/mod.rs` (integration: `mod support`; unit: `#[path]` include as `crate::test_support`): `root_test_lock()` (static `Mutex<()>`, poison-recovering; first statement of every root test, so it is dropped after the cleanup guards), `in_e2e_image()` (`E2SP_E2E` exactly `1`; `0`/empty/other = not the image), `fake_acme_or_skip`, `e2e_image_or_skip`, `print_skip`. Replaces the P6.3 / P6.4 / `ssl.rs` copies.
  - **I1** delete `ssl::test_generate_ssl_integration` (not fake-gated: real `--issue` for `your-test-domain.com`; asserts nothing on failure, the success path is covered by the `test_ssl_*_as_root` tests).
  - **I2** root branches of `test_spawn_site_basic_requires_privileges`, `test_spawn_site_with_valid_domain`, `test_update_requires_privileges` → `root_branch_moved` + new `<test>_as_root` (`root-*.e2sp.test`, `LifecycleCleanup::fresh`): WP spawn (installer redirect, DB, `wp-config.php`), static spawn (landing page, no DB), `update --wp` of a missing site (exit 1, nothing created).
  - **I3** every `#[ignore]` integration test and every root unit test touching nginx/DB/acme.sh/WP (`db`, `nginx`, gated `ssl`, `qa_*`) holds the lock; a non-ignored meta-test fails if an `#[ignore]` integration test does not start with it (any `pub`/`async` fn; an ignore on a non-fn item, `cfg_attr(…ignore…)`, several attributes on one line and `drop(_root)` are flagged). Distinct domains: qa7/8/9 and `test.e2e…` → `root-*.e2sp.test` (qa9 was shared by two tests). Serial `--test-threads=1` stays documented and in `run-tests.sh`.
  - **M1/N1** qa tests use `LifecycleCleanup::fresh` (`assert_fresh`: confs, dirs, DB, acme dir) instead of 4 path loops + `DeleteSiteGuard`; one `retry_until` for `https_get`/`http_until`; `STATIC_INDEX_MARKER` everywhere. `SslCleanup` stays (merging guards would churn P6.6/P6.7 blocks).
  - **N2** P6.5-moved tests: `delete` of a fresh dedicated name (exit 0, still fresh, no acme fake needed: no `--issue`); lifecycle on a dedicated name with cleanup guard and asserted renames/no leftovers; `spawn --ssl` asserts success + installed renewable cert.
  - `qa_*` tests: `fixture_or_skip` prints `SKIPPED` when `E2SP_TEST_SITE`/`E2SP_TEST_SITE_ROOT` are unset (fails with `E2SP_E2E=1`) instead of panicking or falling back to `/tmp`.
  - **N3** `db.rs` ignored tests: unique names (`pid` + nanos + counter), DBs dropped by a guard, MySQL errors fail instead of "Test skipped".
  - Docs: P6.5 block comment, README "Development" (non-root `cargo test`; root tests: Docker stack, or on a disposable VM test binaries built as the user and run as root via `run-tests.sh`), docker/README (`CARGO_TARGET_DIR`-safe run commands; which tests are fake-gated: only those that `--issue`), plan TLDR/P6.5 wording.
- **Tests:** support unit tests (env predicate, version marker, poison recovery); meta-test + its parser cases. Verify: gate; a logging `acme.sh` stub on PATH: non-root `cargo test` logs no call; in the container `--ignored` with the stub logs only fake-gated calls; full ignored suite in the container serially and with default threads.
- **DoD:** gate green; both container runs green; no test weakened (each modified test justified in the commit body).
- **Result (2026-12-09, arm64 host):** gate green (527 unit + 46 integration non-ignored; 24 + 26 ignored). Container: **50/50 ignored tests pass** both via `run-tests.sh` (`--test-threads=1`) and with libtest's default threads (12 CPUs); nothing left afterwards. Logging `acme.sh` stub: non-root `cargo test` → two read-only calls, `--version` (`ssl::test_acme_sh_availability`) and one without arguments (availability probe in `ssl::test_generate_ssl_error_messages`); in the container with the stub ahead of the fake and `E2SP_E2E=0`, `--ignored` passes with the 18 gated tests `SKIPPED` and only `--version`/`--info` calls, no `--issue`. A first serial run failed once on a wordpress.org download (`curl: (56)`), green on re-run. After the audit follow-ups (meta-test hardening, `qa_*` fixture skip, DB name counter) the serial container run is again 50/50. After merging P6.6/P6.7 (their 14 new `#[ignore]` tests take the lock; the meta-test flagged them): gate 588 + 47 non-ignored; container **64/64** serial and with default threads, nothing left; with the stub, 24 gated tests `SKIPPED` and only `--version`/`--info` calls (no `--issue`/`--install-cert`/`--remove`).
- **Commit:** `test: make the root test suite safe to run on real QA hosts`

#### P6.9 — Final-audit fixes
- **Depends:** P6.8 · **Parallel with:** P8 (plan/CLAUDE.md only) · **Effort/difficulty:** s / med
- **Goal:** the confirmed findings of the final whole-branch audit are fixed: `delete` can no longer leave nginx broken or loop, legacy sites are never silently skipped, a static site never owns a database, `spawn` never shadows a deactivated site.
- **Changes:**
  - **F1** `delete` (managed and `--force`, before its `--force` warning): before any removal, everything nginx loads (`nginx -T`, parsed purely by `conf_scan::dump_sections`/`dump_files_referencing`; the own active `.conf` section skipped only when byte-identical to the file on disk) plus every other `conf.d` config (deactivated ones, which nginx does not load) is scanned for the site root and SSL dir (`config_uses_path`: the exact text, or any path-like token after lexical normalization: relative to `/etc/nginx` incl. `./`, repeated `/`, `.`/`..` segments; the path must end there, so `<dir>/x`, `<dir>;` count, `<dir>.old` does not). Referenced, `nginx -T` failing or a config unreadable → exit 1, nothing changed: `✗ Cannot delete site '<s>': another Nginx config uses its files:` + `  - <dir> is used by <file>` (or `: cannot check which configs use it: <e>`). A failed post-delete `nginx -t` prints `✗ Nginx configuration is invalid after deleting site '<s>'; Nginx was not reloaded.` (+ the partial-delete line when a step failed), exit 1. `config_references_dir` (update re-run hint) reuses the new matcher.
  - **F2** `sites::remove_directory` → `remove_directory_if_present` (`symlink_metadata`: a symlink is removed as a link, never followed; NotFound → `Ok(false)`); `delete`'s SSL step and `update`'s `remove_ssl_directory` share it (N2).
  - **F3** `deactivate`/`activate` "nothing to do" (only when neither own config exists) and `update` "does not exist" first check letter-case variants in `conf.d` → exit 1 with the existing case hint. README covers every command.
  - **F4** `db_drop_decision` takes a `may_use_db` predicate: a sharer counts only unless it is a proven static e2sp site (`conf_scan::is_static_managed_site`: managed configs, none unmanaged, root is a dir without `wp-config.php`); anything else, read errors included, keeps the DB. `DB_NAME` is not parsed (a misread must never drop a used DB). `spawn --wp`/`update --wp` refusals stay name-based (a static namesake may later get `--wp`).
  - **F5** `spawn` refuses an existing `<site>.conf.deactivated` (managed: suggests `activate`/`delete`; unmanaged: by hand), exit 1, nothing created; `spawn --help` lists its refusals.
  - **N1** remove unused `ssl::ask_for_ssl_confirmation` (+ its 2 empty ignored tests) and `main::try_acme_sh_installation`. **N2** `revert_site_spawn` merges its identical arms (`revert_directory` helper, no `unwrap` on `ssl_root`); output unchanged.
- **Tests:** unit: matchers (absolute/relative/each alternate spelling), `normalize_config_path`, `nginx -T` dump fixtures (headers, own-file skip, spoofed header, includes), `configs_referencing` (own/unrelated/dangling/loop), `is_static_managed_site` matrix, predicate in `db_drop_decision`, symlink/file/NotFound/ENOTDIR removal, refusal/message builders. Container (`BEGIN/END P6.9`, `p69-*.e2sp.test`): SSL dir used by another config (managed ± `--force`) and by a `<site>-custom.conf` (`--force`), SSL dir used from `sites-enabled`, an `include`d snippet, a relative path and `./ssl/…`, `//`, `/./` spellings; dangling root symlink, static vs WP namesake DB, deactivated config blocks spawn, no case hint for a deactivated site; legacy test extended to `deactivate`/`activate`/`update`. Modified (premise changed): `guard_no_config_leftovers` (custom conf's `root` is the site dir → `--force` now refuses; then serves without it), `guard_shared_database_name` (owner gets a `wp-config.php`).
- **DoD:** gate green; full ignored suite green in the container.
- **Result (2026-12-09):** gate green (611 unit + 47 integration non-ignored). Container (`run-tests.sh`, serial): **69/69 ignored tests pass** (22 unit, 47 integration incl. the 7 `test_p69_*_as_root`; the `sites-enabled` case ran, nothing skipped).
- **Commit:** `fix(cli): keep shared SSL dirs and unreachable legacy sites safe on delete`

### P7 — Plugins ⛔ **approval-gated: do not start until the user approves and provides the plugin list**
- **P7.1 — Plugin model + install step** · **Depends:** P5 · **Effort/difficulty:** s / med
  - Profile field `plugins = [{ source = "<slug|https URL|/abs/path.zip>", version = "x.y" (slugs only), activate = true, optional = false }]`. Validation: slug `^[a-z0-9-]{1,100}$`; a URL must be `https://`; a path must be absolute, `.zip`, a root-owned regular file, readable by `www-data` (or copied to a temp location it can read). `version` is only allowed with a slug.
  - Step: `plugin install <source> [--version=…] [--activate]`, after the core/options steps. A failure of an `optional` plugin → `⚠` warning, and setup continues; otherwise the whole setup fails (spawn → revert).
  - The built-in default profile gets the user's list (or stays empty if they want it only in the config file).
- **P7.2 — Optional extras (only if the user wants them):** remove bundled plugins/themes (`hello`, `akismet`, old default themes); `wp config set` constants for license keys (e.g. paid plugins), with values via stdin or the root-only config; `update --plugins` to apply a profile's plugin list to an already-installed site.
- **Open questions for approval:** the plugin list and sources (wordpress.org slugs vs private zips/URLs, e.g. for paid WP Media plugins); whether plugin failures should fail the spawn by default; the built-in list vs the config-file-only list; whether you want P7.2 items.

### P8 — Wrap-up
- **Depends:** P3–P6.9 (and P7 if approved) · **Effort/difficulty:** xs / low
- Update CLAUDE.md (module tree, "Current baseline" test count, the Docker e2e stack under "Testing") and trim implemented-phase details from this plan (per your rules). Suggest a `chore: bump version` (0.1.2 → 0.2.0).

---

## Risks & mitigations

| Risk | Mitigation |
|---|---|
| Regression of current spawn/update behavior | Everything is behind `--setup`. Without it, code paths are unchanged; the existing tests + integration tests guard this. Setup code lives in new modules. |
| Running WordPress/plugin PHP as root | D5: always `runuser -u www-data`, with a cleared env. Root is never passed to `wp` (`--allow-root` is never used). |
| Secrets leaking (ps, logs, errors) | D7/D8 stdin; `Secret` type with redacted Debug/Display; errors never include stdin; a generated password is printed once and never written to disk. |
| Argv injection via profile values | Values go via stdin; positional args (locale, permalink) are validated so they can't start with `-`; `Command` argv, no shell. |
| Tampered config driving root actions | D12 (O_NOFOLLOW + fstat on the read fd + parent dirs); `deny_unknown_fields`; plugin sources validated (P7). |
| Local user hijacking WP-CLI via `wp-cli.yml` in the 777 site root | D14: cwd `/`, `WP_CLI_CONFIG_PATH=/dev/null`. |
| PHP CLI ≠ PHP-FPM version or missing `php-mysql` for CLI | D6 matching binary; preflight `php_check` (`mysqli` loaded) before mutation. `core install` errors are surfaced verbatim with a hint to install `php<X.Y>-cli php<X.Y>-mysql`. |
| Network hang (language packs/plugins) | Existing behavior for `curl` has no timeout either. Noted; if it shows up on QA, wrap the call with coreutils `timeout` (a small follow-up, not in scope). |
| `spawn` revert after setup failure loses nothing of value | The site is brand new, so revert is correct. `update --setup` never reverts (D11 + P4 edge case). |
| Unverified WP-CLI behaviors | Verified from WP-CLI/WP source where possible (already-installed exit 0, timezone sanitizing, stdin option values); the rest is in P2's QA-VM checklist before P3 builds on it. |
| `https` siteurl on HTTP-only nginx after an update rollback | D13: `update` setup runs only after a successful `finish_update`. |
| P6: e2e runs depend on wordpress.org (`LATEST_WORDPRESS_URL` is a constant; the fixture and every WP spawn download it) | CI job advisory (P6.2) until stable; failures name the download step. A configurable/mirrored URL is a code change (out of scope). |
| P6: third-party sury repo (supply chain, availability) | Keyring pinned by sha256 + scoped with `signed-by`; build fails loudly on fetch errors (`--error-on=any`); GHA layer cache avoids refetching. Fallback: trixie's PHP 8.4 only (tests would need `--php 8.4`). |
| P6: image drifts from the QA servers (versions, config) | Drift is unbounded: the apt sources (Debian, sury) are live, so every uncached rebuild installs the newest packages; the dated base tag only fixes the base layer. CI stability comes from the GHA layer cache; versions are recorded in Stack and the base tag is bumped deliberately; stock Debian layout (no shims except P6.3's SSL fakes). The QA VM stays the source of truth for the QA-VM checklists. |
| P6: host-built test binaries need a newer glibc than trixie (2.41) | Measured on an Ubuntu 26.04 (glibc 2.43) host: binaries need at most `GLIBC_2.39`; the CI runner (ubuntu-24.04) has glibc 2.39 itself. If a newer symbol appears, build the tests in `rust:<ver>-slim-trixie`. |
| P6: root tests mutate system state | Throwaway container by default; on a QA VM (P6.8) every root test uses dedicated `*.e2sp.test` names, refuses existing state, cleans up via drop guards and holds the root lock; non-ignored tests never mutate as root; only the fake `acme.sh` can be asked to issue. |
| P6.3: fake `acme.sh` diverges from the real one | Emulate only the argv shapes in `ssl.rs`, reject anything else loudly; real issuance is still checked on the QA VM. |
| P6.5: changing existing rollback behavior (acme.sh `--remove` on failure) | Only registrations proven new (absent before the run) are removed; best effort, never masks the original error or stops the rollback; covered by container tests incl. a pre-existing registration that must survive. |
| P6.6: CLI behaviour change — `delete`/`deactivate`/`activate` refuse unmanaged (incl. symlinked) configs they used to act on; `delete` of a name without config refuses leftovers; names are lowercased | Matches the documented intent (CLAUDE.md, `is_managed_by_this_tool` docs) and `update`; fail closed only where ownership cannot be proven; clear `✗` messages naming the file / leftovers, saying nothing changed and how to proceed (`--force`); README/`--help` updated; container tests prove refusals leave everything byte-for-byte untouched. Legacy mixed-case sites need a manual rename (`delete` refuses them with a hint). `delete` now exits 1 when a step failed (scripts relying on exit 0 after partial failure see the error). A WP `spawn` whose DB name collides with another site's is refused earlier than before. |
| P6.8: rewritten tests lose coverage; merge conflicts with P6.6/P6.7 | Moved/rewritten tests assert more than before (each change justified in the commit); new code sits in a `BEGIN/END P6.8` block, other blocks get one-line lock insertions; the lock meta-test fails until merged-in `#[ignore]` tests take the lock. |

## Out of scope (noted)
- P6.9: `delete`'s in-use check cannot see a site/SSL dir named through nginx variables (`ssl_certificate $dir/…;`) or reached through symlinks; `..` is resolved lexically only.
- `update --ssl` on an **already-installed** WP site leaves `siteurl`/`home` on `http://` (this happens today too). Possible follow-up: `wp search-replace` / `option update` when SSL is added.
- Making setup the default (e.g. config `setup_by_default = true` + `--no-setup`): easy follow-up if wanted.
- CLI overrides of individual profile fields (`--admin-user`, …): YAGNI, since profiles cover it. A `--admin-password` flag is deliberately excluded because it would leak via argv.
- Replacing the curl download with `wp core download`.
- P6.5: an old leftover RSA dir (`<d>/`) next to a healthy `<d>_ecc/` is not handled specially (acme.sh's own dir preference applies).
- P6: the three weak `#[ignore]` tests (`ssl::test_ask_for_ssl_confirmation_{yes,no}` have empty bodies; `sites::test_put_wordpress_in_site_directory` only prints on `Err`) are not rewritten (P6.8 removed `ssl::test_generate_ssl_integration`); they run in the container but prove little. `main::try_acme_sh_installation` passes `"|", "sh"` as curl args (cannot work) and has no caller. Also out: real ACME/Pebble, arm64 CI, the Apache image, compose.

## Critical files
`src/utils/{wp_cli,setup_profile,wp_setup}.rs` (new), `src/utils/mod.rs`, `src/constants.rs`, `src/cli/{args,commands}.rs`, `src/main.rs`, `Cargo.toml`/`Cargo.lock` (P5), `README.md`, `tests/integration_tests.rs`, `CLAUDE.md` (P8); P6: `docker/**`, `.dockerignore`, `.github/workflows/ci.yml`.
