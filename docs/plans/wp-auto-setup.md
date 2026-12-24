# Plan — Automatic WordPress setup (`--setup`) and plugin provisioning

**Status (2026-12-23):** done but for P7 (plugins), which waits for approval: P0–P6.9, P8 and the [shipped follow-ups](#shipped-follow-ups), `--json` for every command included, are merged into `feat/wp-auto-setup`. Open: [Follow-ups](#follow-ups), incl. the [QA-VM checklist](#qa-vm-checklist); the merge into `develop`.

## TLDR

- Without `--setup`, `spawn` downloads WordPress, creates the DB and `wp-config.php`, then stops: someone must finish the install wizard by hand. **That stays the default.**
- Opt-in flag `--setup` (on `spawn`, and on `update`) finishes the install with **WP-CLI**: admin and non-admin user, title, URL, language, timezone, permalinks, search-engine visibility and arbitrary options. No wizard.
- Values come from a **profile**. A built-in `default` profile works with zero config. Optional root-owned `/etc/e2sp/config.toml` overrides it and adds named profiles (`--profile qa`).
- WP-CLI runs as `www-data` (never as root), with the PHP CLI matching the site's PHP-FPM version. Secrets and option values go through STDIN, never argv.
- Everything (WP-CLI, PHP `mysqli`, timezone, profile, site-name length) is checked **before** anything is created. A failed setup during `spawn` reverts the whole site (existing rollback). `update --setup` runs only after nginx changes were applied successfully, and refuses already-installed sites.
- A throwaway all-in-one **Docker e2e stack** (P6: nginx + PHP-FPM 8.1/8.3/8.5 + MariaDB + WP-CLI on Debian trixie-slim) runs the root-only `#[ignore]` tests and full CLI flows for the **whole tool**, locally and in a required CI job. Layout leaves room for an Apache flavour.
- P6.5 fixes a pre-existing leak found by P6.3: a failed SSL step (`spawn` rollback, `update --ssl`) now also unregisters the domain from acme.sh when that run registered it, and tests that make e2sp request a certificate (`--issue`) run only against the Docker fake.
- P6.6 fixes gaps found by P6.4: `delete`, `deactivate` and `activate` refuse sites whose nginx config lacks e2sp's marker (like `update`); `delete` also removes a deactivated site's `.conf.deactivated`, and refuses leftovers of a name without any e2sp config unless `--force`; site names are lowercased.
- P6.7 fixes cross-phase issues from the integrated audit: `update --setup` re-run hints that could never succeed (repeated `--ssl`), an over-broad PHP package hint, and adds container tests for `--setup` with `--ssl` and the spawn rollback after a failed setup.
- P6.8 makes the test suite safe on real hosts: no non-ignored test mutates system state as root, no test can request a real certificate, and root tests serialize on a shared lock (dedicated `*.e2sp.test` domains, freshness checks, cleanup guards).
- P6.9 fixes the final whole-branch audit: `delete` never removes a site or SSL dir another config uses (refuses up front), removes symlinks instead of following them, never keeps a WP site's DB for a static namesake; legacy mixed-case sites get the case hint from every command; `spawn` refuses a name with a deactivated config; dead code removed.
- Follow-ups after P6.9: `list` shows symlinked configs as unmanaged; acme.sh is also found at `/root/.acme.sh/acme.sh` (trust-checked), and `delete` refuses up front when a registration exists without a usable acme.sh; every WP-CLI step has a wall-clock limit (900 s network, 300 s local); optional `[wordpress] download_url` mirror for the WordPress archive.
- Plugins (P7.x) are **approval-gated**: they are implemented only after you approve and send the plugin list.

---

## Context

- WP flow of `spawn` (`cli::spawn::provision`): `put_wordpress_in_site_directory` → `create_site_database` → `create_wp_config_file` → `create_wp_uploads_directory` → `set_web_server_ownership` → (`--setup`: `set_up_wordpress`) → reload → `print_setup_summary`. `update_with_wordpress` (`src/cli/update/wordpress.rs`) does the same for a static site; without `--setup` it still prints "Navigate to … to complete WordPress setup".
- Setup needs a working DB + `wp-config.php` + files owned by `www-data`, so it runs **after** ownership hand-over. It does not depend on nginx: WP-CLI talks to MySQL directly.

## Decisions

| # | Decision | Why |
|---|---|---|
| D1 | Use **WP-CLI** (`wp`, official phar at `/usr/local/bin/wp`) as a prerequisite, checked only when `--setup` is used (like `acme.sh` for `--ssl`). The tool does **not** auto-install it. | De-facto standard and handles install/options/plugins. Auto-downloading a phar as root is a supply-chain risk. |
| D2 | Opt-in flag `--setup` + `--profile <NAME>` (which requires `--setup`). We do not use `--setup[=NAME]`. | `spawn --setup x.com` would parse `x.com` as the profile. Two flags remove that ambiguity. |
| D3 | Profiles in **TOML** at `/etc/e2sp/config.toml`. A missing file → built-in `default` only. Deps: `serde` (derive) + `toml`. | Standard Rust config stack, typo-safe with `deny_unknown_fields`. Hand-parsing would be more code and less safe. |
| D4 | A named profile falls back **field by field to the built-in defaults**, not to the file's `default` profile. There is no inheritance. | KISS; predictable. `extends` can come later if needed. |
| D5 | Run WP-CLI as `www-data` via `runuser -u www-data -- env -i … <php> <wp-phar> --path=<root> …`. | Never execute WordPress/plugin PHP as root. `runuser` (util-linux) drops supplementary groups properly. `env -i` makes the environment explicit whatever `runuser` keeps. |
| D6 | PHP CLI = `/usr/bin/php<X.Y>` matching the site's PHP-FPM version when it exists. Otherwise `php` from PATH, with a `⚠` warning. | `WP_CLI_PHP` "only works for non-Phar installation" (WP-CLI docs), so the phar is invoked through the chosen PHP binary. |
| D7 | Admin password: from the profile, otherwise a generated 24-char alphanumeric (`rand::rng()`, CSPRNG) printed **once** at the end. It is passed with `--prompt=admin_password` on STDIN. | The password never appears in `ps` or shell history. Pattern from the official `wp core install` docs. |
| D8 | Option values are passed on STDIN (`wp option update <name>` with no value). | Documented: "If omitted, the value is read from STDIN". This removes argv-injection risks (e.g. a value starting with `--`). |
| D9 | Built-in defaults: title `{site}`, user `test` (user choice), email `admin@{site}`, locale `en_US`, timezone `UTC`, permalinks `/%postname%/`, `blog_public = false`. | Sensible QA baseline: pretty permalinks work with the existing `try_files … /index.php?$args`, and QA sites must not be indexed. |
| D10 | A setup failure in `spawn` → full revert (existing `revert_site_spawn`). Install writes only to the site dir + the DB, which rollback already removes. No `SpawnSteps` variant for setup. | Same transactional guarantee as every other spawn step. |
| D11 | `update --setup` is allowed on any managed WP site that is **not yet installed** (`wp core is-installed` fails). It refuses installed sites. | Gives a recovery path (e.g. a site created before this feature). It never overwrites a configured site. After an interrupted `core install` WordPress refuses its own installer: then e2sp refuses too and names the way out ([J5.3](json-output.md#j53-update---setup---json)). |
| D12 | Config file is opened once with `O_NOFOLLOW \| O_NONBLOCK` (symlinks refused, a FIFO cannot block), checked via `fstat` on that fd and read from the same fd (≤ 1 MiB, no TOCTOU). It must be a regular root-owned file, not group/world-writable; `/etc/e2sp` and `/etc` must be root-owned and not group/world-writable. If any profile sets `admin_password`, `non_admin_password` or a non-empty `options` table (user decision: values may be license keys; an empty table does not count), or `[wordpress] download_url` is set (any value: treated as sensitive, it may reveal internal hosts/paths), it must not be group/world-readable (`mode & 0o044 == 0`). Any violation → exit 1 before any mutation. Loaded once per run (`load_config` → `LoadedConfig`: profile + download URL from one parse), only by runs that install WordPress or use `--setup`. | The file drives what a root tool executes (mirror URL; later: plugin URLs) and may hold secrets. |
| D13 | URL scheme: `spawn` → `https` iff `--ssl` (SSL is done before WP). `update` → `https` iff e2sp's HTTPS block was active in the pre-update config (`nginx::https_block`: marker present **and** the parsed block serves the site with e2sp's certificate; no probe) or the `--ssl` step returned `Ok`; marker present but block not recognised (commented out, edited, other certificate) → `http` plus a `⚠` with the reason; and `update --setup` runs **only after** `finish_update` has validated + reloaded nginx successfully (skipped, counted failed, otherwise). Pure fn `setup_scheme(had_https_before, ssl_outcome)`. | `finish_update` can restore the pre-update config (removing a fresh HTTPS block); setup must never store an `https` siteurl the live nginx does not serve. The marker text alone did: it survives in a commented-out block. |
| D14 | WP-CLI runs with cwd `/`, `--path=<root>`, `WP_CLI_CONFIG_PATH=/dev/null`; HOME and cache are separate subdirs of `/var/cache/e2sp/wp-cli/`. | Site root is mode 777: any local user could plant a `wp-cli.yml` (`require:`) picked up from cwd. The site root also does not exist yet at spawn preflight. |
| D15 | Every WP-CLI step **after** `core install` runs as the new admin (`--user=<admin_user>`), with `WP_CLI_FORCE_USER_LOGIN=1`. It is never used for `core install`, `is-installed` or preflight checks, because the user does not exist yet and WP-CLI fails with "invalid user". (User decision.) | Plugin activation hooks that check `current_user_can()` run fully; per-user state (onboarding, notices, authorship, audit logs) belongs to the QA login instead of user 0. With `FORCE_USER_LOGIN`, an all-digit login is never read as a user ID. No extra risk: WP-CLI already has full DB/file access. |
| D16 | `--setup` also creates a second user (user decision): login `non-admin`, `non-admin@{site}`, role `contributor`, own password. Profile keys `non_admin` (bool, off switch) and `non_admin_{user,email,password,role}`; roles limited to WordPress' built-in ones without `administrator` (`NonAdminRole` cannot represent it). | QA needs a login without admin rights. Plugin roles do not exist yet when the user is created. |

## Stack

Rust 2024 (built and tested with rustc 1.100.1), `clap` 4.x builder API, `rand`, `tempfile`. Added by P5: `serde` 1.0.230 (`derive`), `toml` 1.2.3 (`default-features = false`, `std`/`serde`/`parse`: parse only). External: WP-CLI ≥ 2.x phar, `runuser` (util-linux), `php<X.Y>-cli` + `php<X.Y>-mysql` on the host.

**P6 (Docker e2e)**, verified 2026-12-09 — re-check when bumping:
- Docker Engine with BuildKit (Dockerfile frontend `docker/dockerfile:1`; `ADD --checksum` needs ≥ 1.6). Lint: hadolint ≥ 2.13 (2.12.0 rejects `ADD --checksum`), shellcheck. Base `debian:trixie-20261123-slim`.
- Packages (`--no-install-recommends`): nginx 1.26.3, MariaDB 11.8.9 (Debian), PHP 8.1/8.3/8.5 from `packages.sury.org/php` (key fingerprint `15058500A0235D97F5D10063B188E2B695BD4743`, expires 2028-02-04; file pinned by sha256), WP-CLI phar 3.0.1 (sha256 pinned).
- CI: `docker/setup-buildx-action@v4`, `docker/build-push-action@v7`, `Swatinem/rust-cache@v2`, `actions/upload-artifact@v7`.

## Design

### Modules
| Module | Layer | Content |
|---|---|---|
| `src/utils/wp_cli.rs` | helper, no panics | `WpCli` runner: argv builder (pure) + executor (I/O); `WpCliError`; `select_php_cli`, `check_phar`, `ensure_wp_cli_state_dir`; `RunStep` seam. |
| `src/utils/setup_profile.rs` | helper, pure | `SetupProfile` (raw, `Deserialize`), `NamedProfile`, `ResolvedSetup` (filled + rendered + validated), `resolve(profile, site)`, `validate_profile_name`, `Secret`, password generation. |
| `src/utils/setup_config.rs` | helper | `ConfigFile` (`[profiles.*]`, `[wordpress]`), `ConfigError`, D12 trust checks (via `utils::trust`), `load_config(path)` → `LoadedConfig` (profile + download URL). |
| `src/utils/trust.rs` | helper, pure | Root-trust rules over `FileFacts` (`check_regular_file`, `check_dir_trust`, `trusted_parents`): root-owned, not group/world-writable, real dirs. Shared by D12, `acme_bin` and `check_phar` (`first_untrusted_parent`). |
| `src/utils/acme_bin.rs` | helper | `acme_binary()`/`acme_command()`: acme.sh resolved once per process (PATH, else trusted `ACME_SH_FALLBACK_PATH`); every call uses the absolute path. |
| `src/utils/download_url.rs` | helper, pure | `DownloadUrl` (wordpress.org default or `[wordpress] download_url`), strict https validation; errors never quote the URL. |
| `src/utils/toml_safe.rs` | helper, pure | Type-only serde visitors (`TomlKind`, `refuse_non_tables!`): config values are never quoted in errors. |
| `src/utils/wp_setup.rs` | helper | `setup_scheme`/`config_has_https`/`SiteUrl` (pure), `plan_setup` (pure), `run_setup`, `is_installed`. |
| `src/cli/setup.rs`, `src/cli/setup/{update,end}.rs` | CLI boundary | Preflight (`prepare_setup`), spawn run/summary/failure output; `update --setup` context, guards, re-run plan (`AfterSteps`/`rerun_plan`), manual-finish commands, how it ended (`SetupEnd`). |
| `src/cli/update_steps.rs` | CLI, pure | `UpdateStep`/`StepOutcome`/`StepFailure`/`Records`/`NginxApply`, shared by `cli::update`, `https_urls` and `setup::update` (one-way dependency; the steps run in `cli::update`). |
| `src/constants.rs` | — | `WP_CLI_PATH`, `PHP_CLI_DIR`, `RUNUSER_BIN`, `ENV_BIN`, `WP_CLI_STATE_DIR`, `E2SP_CONFIG_PATH`, `DEFAULT_SETUP_PROFILE`, `DEFAULT_SETUP_*` (D9). |
| `src/cli/{args,commands}.rs`, `src/main.rs` | CLI boundary | Flags; `require_wp_cli`/`require_setup_profile` after the privilege gate; integration into `spawn`/`update`. |

### Key types
```rust
// utils::wp_cli
pub struct WpCliStep { pub label: String, pub args: Vec<String>, pub stdin: Option<String> } // args after `--path`; Debug redacts stdin
pub enum PhpCliChoice { Matching(PathBuf), Fallback }                                      // Fallback = `php` from PATH
pub struct WpCli { php: PhpCliChoice, wp_path: PathBuf, site_root: PathBuf }             // built by WpCli::for_site
pub enum WpCliError { NotFound(String), Insecure(String), Io(String), Spawn(String),
                      Failed { label: String, status: i32, stderr: String }, Unexpected { label: String, output: String } }
pub trait RunStep { fn run(&self, step: &WpCliStep) -> Result<String, WpCliError>; }   // impl by WpCli; mocked in tests
// utils::setup_profile
pub struct SetupProfile { /* Option<String> fields, admin_password: Option<Secret>, blog_public: Option<bool>,
                             options: BTreeMap<String, OptionValue> */ }                    // deny_unknown_fields
pub enum OptionValue { Str(String), Int(i64), Bool(bool) }                                 // Debug redacts values
pub struct NamedProfile { pub name: String, pub profile: SetupProfile }
pub struct ResolvedSetup { title, admin_user, admin_email, admin_password: Secret, password_generated: bool,
                           non_admin: Option<NonAdminUser>, locale, timezone, permalink_structure: Option<String>, blog_public: bool,
                           options: BTreeMap<String, String> }   // private fields + accessors; only resolve() builds it
pub struct NonAdminUser { login, email, role: NonAdminRole, password: Secret, password_generated: bool }
pub enum NonAdminRole { Editor, Author, Contributor, Subscriber }
pub struct Secret(String)                                       // Debug/Display print "***"; value via expose()
pub struct SetupError { field: SetupField, reason: String }     // never the offending value
// utils::wp_setup
pub enum Scheme { Http, Https }   pub enum SslOutcome { NotRequested, Succeeded, Failed }
pub struct SiteUrl { .. }         // SiteUrl::new(Scheme, site); Display "<scheme>://<site>"
pub enum Expectation { Success, FreshInstall, Equals(String) } // stdout check after exit 0
pub struct SetupStep { pub cli: WpCliStep, pub expect: Expectation, pub kind: StepKind, pub stdin_secret: bool } // stdin_secret: never print stdin or stdout
pub enum StepKind { Configure, CreateNonAdmin { password_generated: bool } }
pub enum NonAdminState { Created, Unknown, NotCreated }        // non_admin_state(plan, failed), None if disabled
pub struct WpSetupError { pub step: String, pub source: SetupFailure }
pub enum SetupFailure { Command(WpCliError), AlreadyInstalled, Mismatch { expected: String, actual: String } }
// utils::setup_config
pub struct ConfigFile { pub profiles: BTreeMap<String, SetupProfile> }
pub enum ConfigError { Insecure(String), Unreadable(String), Parse(String), InvalidProfileNames(Vec<String>),
                       UnknownProfile { name: String, available: Vec<String> }, NoConfigFile { name: String } }
// cli::setup / cli::setup::update
pub struct PreparedSetup { resolved: ResolvedSetup, cli: WpCli, profile_name: String, php: PhpVersion }
pub struct UpdateSetupContext { pub setup: PreparedSetup, pub scheme: Scheme }
```

### Process argv (built by the pure `WpCli::command_argv(&step) -> Vec<String>`)
```text
/usr/sbin/runuser -u www-data -- /usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin
  HOME=<WP_CLI_STATE_DIR>/home WP_CLI_CACHE_DIR=<WP_CLI_STATE_DIR>/cache
  WP_CLI_CONFIG_PATH=/dev/null WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1 WP_CLI_FORCE_USER_LOGIN=1
  WP_CLI_PACKAGES_DIR=/dev/null/packages
  <php_bin> <WP_CLI_PATH> --path=<site_root> --skip-packages <step.args…>   (cwd = /)
```
- `env -i` clears the inherited root environment (no `SUDO_*`, no root `HOME`). Absolute binaries: no PATH lookup as root. The phar (`check_phar`, once in `require_wp_cli`) must be a regular file owned by root, not group/world-writable, world-readable, and its parents (`/usr/local/bin`, `/usr/local`, via `utils::trust`) root-owned real dirs, not group/world-writable (root:root `0755` on Debian trixie/bookworm and Ubuntu 24.04; a legacy Debian `root:staff 2775` is refused, fix: `chmod g-w`).
- No WP-CLI packages: `--skip-packages` (the only bootstrap loader, `IncludePackageAutoloader`, honours it) + a packages dir that can never exist. `HOME` is shared and `www-data`-writable, so a planted `~/.wp-cli/packages` could otherwise run during `core install` and read the password from stdin.
- State dir `ensure_wp_cli_state_dir()` (idempotent, every path `lstat`-checked, symlink → error): `/var/cache/e2sp` and `wp-cli/` root-owned 0755; `home/`, `cache/` www-data 0700. Owner/mode applied via an `O_NOFOLLOW | O_DIRECTORY` fd (`fchown` + `fchmod`); a root-owned leaf (interrupted run) is fixed, other owners refused. Outside spawn rollback on purpose (shared, harmless).
- Executor: stdin always piped or `/dev/null` (an inherited TTY would make `option update` block), written from a helper thread (`BrokenPipe` ignored), then `wait_with_output`; non-zero exit → `Failed{status, stderr}`. A signal-killed command is relayed by `runuser` as `128+N`; `-1` only if `runuser` itself dies by a signal. stderr is shown; **stdin content never is**.

### Setup plan (`plan_setup`, in order)
Steps 2+ (including P7 plugin steps) get `--user=<admin_user>` (D15). Step 1 never does.
1. `core install --url=<scheme>://<site> --title=<title> --admin_user=<u> --admin_email=<e> --skip-email --prompt=admin_password` (stdin = password + `\n`). WP-CLI exits **0** with stdout `WordPress is already installed.` when it is: `run_setup` treats that as `AlreadyInstalled` and stops before any option step (the real D11 safeguard).
2. If locale ≠ `en_US`: `language core install <locale> --activate`.
3. `option update timezone_string` (stdin = timezone), then `option get timezone_string` must equal it: WP silently keeps the old value for identifiers outside `timezone_identifiers_list(DateTimeZone::ALL_WITH_BC)` (exit 0), so the preflight also checks the timezone with the site's PHP CLI.
4. If permalink set: `rewrite structure <structure>` (starts with `/`, never parsed as a flag).
5. `option update blog_public` (stdin = `1`/`0`).
6. Unless `non_admin = false`: `user create <login> <email> --role=<role> --prompt=user_pass` (stdin = password + `\n`). Before the options, which are the likeliest to fail. No read-back: WP-CLI exits non-zero for a taken login/email or unknown role.
7. For each custom option (sorted): `option update <name>` (stdin = value).
8. (P7) plugins.

### Validation (`resolve`, all errors collected)
- profile name `^[a-z0-9][a-z0-9_-]{0,31}$`.
- admin_user: 1–60 chars of `[A-Za-z0-9 _.@-]` (WP `sanitize_user` strict set), not starting with `-`, no leading/trailing or repeated spaces, and a non-empty slug (`has_nicename`: letters/digits/`_` within the first 50 chars, not a lone `0`; matches `wp_insert_user()` of WordPress 7.2 on 615 odd logins).
- site name: `validate_db_name(create_db_name(site))` (≤ 61-char names) before any mutation.
- admin_email (after rendering): ≤ 100 chars and WordPress' `is_email()` structure (≥ 6 bytes, local-part charset, ≥ 2 non-empty `[A-Za-z0-9-]` domain labels without edge hyphens). No `&`: the only accepted email character WordPress changes (stored as `&amp;`), and the reported address must be the stored one.
- non_admin_user / non_admin_email / non_admin_password: same rules as the admin's; the email must not start with `-` (positional argument: WP-CLI would read a flag). Login and email must each differ from the admin's login **and** email, ignoring case (WordPress compares both that way and logs in by either). Skipped entirely with `non_admin = false`.
- non_admin_role: `editor`, `author`, `contributor`, `subscriber`.
- title: 1–200 chars, no control chars.
- passwords (if given): 8–128 chars, no `\n`/`\r`, no NUL (PHP cuts the password there), no leading/trailing PHP `trim()` chars (`wp_install()` trims before hashing).
- locale `^[a-z]{2,3}(_[A-Z]{2})?(_[a-z0-9]+)?$`.
- timezone: 1–64 chars of `[A-Za-z0-9/_+-]`; authoritative check against PHP's list in preflight.
- permalink: `""` (keep WP's plain default, skip step 4) or starts with `/`, no whitespace/control chars, ≤ 200.
- option names `^[a-z0-9_]{1,64}$`, not reserved (case-insensitive: `siteurl`, `home`, `blog_public`, `timezone_string`, `permalink_structure`, `WPLANG`, `admin_email`, `blogname`). Values: string/integer/bool (bool → `1`/`0`), ≤ 64 KiB; anything else rejected at parse time (`TomlKind`).
- No regex crate: small char-class helpers, like `validators.rs`.

### Config file
Example, field table and rules: README "Setup profiles". `deny_unknown_fields` everywhere; empty file valid. Resolution: file `[profiles.NAME]`, else built-in `default` for `default`; unknown name → `UnknownProfile` (lists available); no file + non-`default` → `NoConfigFile`; invalid `[profiles.X]` names → `InvalidProfileNames`. Errors carry only line/column, key names and TOML type names, never values (`toml_safe`).

### Command flow
```text
spawn --setup [--profile P]:
  privilege gate → [ssl: acme check] → require_wp_cli() → require_setup_profile(P)   [main.rs]
  → spawn_site(.., Some(NamedProfile)): pre-checks → prepare_setup: resolve ({site} rendered) + preflight
    as www-data (state dir, `cli version`, PHP `mysqli`, timezone) before ANY mutation
  → existing spawn … → ownership hand-over → run_setup (fail → revert_site_spawn) → reload → summary
update --setup [--wp] [--ssl] [--php] [--profile P]:
  privilege gate → [ssl: acme check] → require_wp_cli() → require_setup_profile(P) → existing checks
  → prepare_update_setup (PHP CLI = --php target or detected version, undetectable → exit 1)
    + installed-site check (without --wp, or --wp on an existing wp-config.php) before any step
  → php → wp → ssl → finish_update → setup ONLY if every step and finish_update succeeded (D13);
    otherwise `✗ setup skipped` + a re-run command that can succeed as printed (rerun_plan), exit 1
  is_installed: exit 0 → installed; exit 1 without an `Error:` line → not installed; else Err (fail closed;
    an interrupted install is recognised by its tables: `wordpress_incomplete`)
```
- `--setup` conflicts with `spawn --no-wp` (exit 2); `--profile` requires `--setup` (exit 2).
- **Closed until installed** (`utils::wp_guard`): with `--setup` the new WordPress answers every web request with 503 until its first step has succeeded.
  - Why: nginx serves the site meanwhile. Reproduced before: a stranger who asks every 20 ms became administrator through `install.php` in 12 of 12 `update --wp --ssl --setup` and made 11 of 12 `spawn --ssl --setup` fail; through `setup-config.php`, before `wp-config.php` was there, he made 7 of 12 updated and 10 of 12 new sites use his database, once with exit 0 of e2sp. With the guard: 0 stolen, 0 failed, 12 runs each.
  - How: a `wp-config.php` with only the guard comes before the archive is unpacked (every page loads it first; `setup-config.php` refuses to work if there is one), the real one with the guard on top replaces it, and `RunStep::open_site` takes the guard out right after `core install`. Both by rename through `safe_dir`. `PHP_SAPI` lets WP-CLI through. The later steps do not matter: nobody can install it any more, and the password is known to nobody else.
  - OPcache: the guard invalidates itself, so the opened site is not answered with the old 503 for `revalidate_freq` (or for good with `validate_timestamps=0`). The other way round is not safe: that is why a site that was open is never closed (`update --setup` of a site made without it).
  - **A name that is used again:** OPcache can still have the open `wp-config.php` of the deleted site, with the same database name, for `revalidate_freq`, for good with `validate_timestamps=0`, or if it was a symlink to a file that is still there. Reproduced: taken over in 4 of 4 runs, after which `update --setup` "completed" the stranger's WordPress. So `utils::guard_probe` asks before the archive is unpacked, and before each setup of a closed site, until 10 answers in a row are the guard's (65 s at most), else `php_unavailable`.
    - It asks PHP-FPM directly (`utils::fpm`, FastCGI), not through nginx: no `listen` address, redirect, access rule or nginx error page can get in the way, and **every** running version can be asked. Another one than the site's matters, too (proven 2026-12-24): a stranger began a POST to `install.php` on the old site (PHP 8.3) and sent the rest after the name was used again with 8.5. nginx' old worker, still `shutting down`, passed it to 8.3, which had the open file: `Success!`, if only 8.5 had been asked. Which version a deleted site had, nobody can tell. A later `--php` leads there, too.
    - All versions share the 65 s, so their number does not count in `HOST_LOCK_WAIT`, and `revalidate_freq` runs for all at once. With 7 versions (7.3 to 8.5, like the QA host) `spawn --setup` took no longer than before. The guard works with PHP 7.3 and 7.4 (tried on both; WordPress itself needs 7.4).
    - A pool that cannot open the file (`chroot`, `open_basedir`; PHP-FPM says `File not found.`, `No input file specified.` or `Access denied.`) is refused, too, with that cause: the same answer can come from a `.user.ini` of the deleted site, which PHP forgets after 300 s, and then it may go on with the old file.
    - **Known limit, accepted (2026-12-24):** all of this must come together: the deleted site's `wp-config.php` was a symlink (e2sp never makes one, so a person did), the file it led to is still there, a new site gets the same name at once, and somebody is attacking it. Ten right answers do not prove then that PHP stays with the new file: a stranger's installation can run at the same time as e2sp's. Seen in 2 of at least 68 runs under attack, a third one failed for a reason that was not recorded; all three were rolled back, a takeover is possible. The cause is not proven; each PHP process remembers for itself where a symlink led to (`realpath_cache_ttl`, 120 s). Waiting that long, or refusing at the first old answer, would slow down or refuse every normal reuse of a name. Way out: restart PHP-FPM before the name is used again. Not tested: an old site whose *root* was a symlink to a directory that is still there.
  - If `opcache.restrict_api` forbids the guard to invalidate itself, PHP is asked after the opening, and a printed line says to restart it.
  - The archive of a mirror may contain a `wp-config.php`: `tar --exclude`, only with `--setup`, and at any depth. Only the top one is not safe: GNU tar's `--anchored --no-wildcards-match-slash --exclude='*/wp-config.php'` lets `wordpress/./wp-config.php` and `/wordpress/wp-config.php` through.
  - An installed WordPress on a closed site is an interrupted setup: `plan_completion` replaces `core install` by a `wp eval` that calls `wp_install` again (it adds what is missing) and sets the administrator's password, e-mail and role. Only if there is nobody but this administrator, without a trace of use (`incomplete::check_users`): a session, an application password or a key for a new password show that somebody was in, and an application password would survive the new password. No trace is no proof: WordPress removes the session of who logs out. The users are read with `wp db query`, which runs `wp-config.php` as `www-data`, but no plugin or theme.
  - `permalink_structure = ""`: WordPress asks its own site during the installation whether nice links work, and gets the 503. So its function for that runs again as a step after the opening (`plan_closed_setup`).
  - Accepted: a `wp-config-sample.php` that begins with `declare(strict_types=1)` (WordPress has none) makes the setup fail, as the guard comes first.
  - Rejected: a rule in the nginx config (one more reload, hand-edited configs, a kill leaves nginx changed) and preparing the site elsewhere (it has to be merged into the files of a static site, which is not atomic).
- `update --setup` never reverts: a failed `core install` → re-run hint, and, on a site that is not closed, unless it never ran the administrator's login (it may exist) and the commands that complete it; a later failed step → the site is installed, so the tool prints the logins that exist and the exact sandboxed `wp` commands (no secrets) for the remaining steps.

---

## Phases

Effort: xs < 1h · s ≈ half day · m ≈ 1 day. Difficulty: low / med / high. Every phase ends with the full validation suite green, docs/help/README in the same commit, no `unwrap`/`expect`/`panic!` outside tests. Completed phases keep only what shipped, deviations, result and pending items.

### P0 — WP-CLI runner ✅ `9d98c8e`
- **Shipped:** `utils::wp_cli` (`WpCli::for_site`, `command_argv`, `run`, `check`, `php_check`, `timezone_is_valid`, `select_php_cli`, `check_phar`, `ensure_wp_cli_state_dir`, `RunStep`); constants `WP_CLI_PATH`, `PHP_CLI_DIR`, `RUNUSER_BIN`, `ENV_BIN`, `WP_CLI_STATE_DIR`.
- **Deviations:** `--skip-packages` + `WP_CLI_PACKAGES_DIR` (package autoload hijack); `WpCliError` gained `Insecure`/`Io`/`Unexpected`; state dir via fd `fchown`/`fchmod` (no `lchmod` on Linux); phar must also be world-readable; `RunStep` added here instead of P2.
- **Result:** gate green; `#[ignore]` `cli version`/`php_check`/`timezone_is_valid` pass in the container.

### P1 — Setup profile model ✅ `7d3aff7`
- **Shipped:** `utils::setup_profile` (`SetupProfile`, `OptionValue`, `ResolvedSetup`, `Secret`, `SetupError`, `resolve`, `validate_profile_name`); `DEFAULT_SETUP_*` constants.
- **Deviations:** admin_email mirrors WP `is_email()`; permalink also rejects control chars; reserved option names compared case-insensitively; option values redacted in `Debug`.

### P2 — Setup planner + executor ✅ `23df8c8`
- **Shipped:** `utils::wp_setup` (`SiteUrl`, `setup_scheme`, `config_has_https`, `plan_setup`, `run_setup`, `is_installed`).
- **Deviations:** plan returns `SetupStep { cli, expect }` (output checks are data); password with leading/trailing `trim()` chars rejected.
- **Result:** `qa_full_setup_password_and_empty_option` passes in the container: (b) empty option from stdin ✓; (a) tab/special-char password ✓ via `wp_check_password(wp_slash(pw), …)`.
- **Pending:** (a) manual browser login with such a password ([QA-VM checklist](#qa-vm-checklist) 1).

### P3 — `spawn --setup` ✅ `b83a774`
- **Shipped:** `--setup` (conflicts with `--no-wp`); `main::require_wp_cli` (prints the phar install commands, never runs them); `cli::setup` (`prepare_setup` + `PreflightChecks` seam, `run_spawn_setup`, `setup_failure_text` with the `php<X.Y>-cli/-mysql` hint, `print_setup_summary`); README.
- **Result:** container `test_spawn_setup_as_root` (installed, `blog_public` 0, permalink, password printed once).
- **Pending:** QA-VM checklist 2.

### P4 — `update --setup` ✅ `e2dddce`
- **Shipped:** `--setup` on `update` (counts as an update request); `cli::setup::update` (`UpdateSetupContext { setup: PreparedSetup, scheme }`, `prepare_update_setup`, `setup_precondition`, `setup_allowed`, `run_update_setup`, `manual_finish_lines`); setup runs after `finish_update` (not an `UpdateStep`).
- **Deviations:** `SetupStep.stdin_secret` (public values like timezone printed literally in manual-finish commands, secrets/options never: `$VALUE`); `--wp --setup` replaces the wizard hint (`WpNextSteps`).
- **Result:** container `test_update_wp_setup_as_root` incl. refusal on an installed site.
- **Pending:** QA-VM checklist 3.

### P5 — Config file and named profiles ✅ P5a `d78373a`, P5b `ae219b1`
- **Shipped:** `serde` + `toml` (D3); `utils::setup_config` (`ConfigFile`, `ConfigError` incl. `InvalidProfileNames`/`NoConfigFile`, D12 trust over `FileFacts`, `load_profile`); `utils::toml_safe` (option values and every field read through `TomlKind`: serde's default type errors would quote the value, e.g. a misplaced password); `--profile` on `spawn` and `update` (shared `profile_arg`, `requires("setup")`; spawn also `conflicts_with("no-wp")`, else clap skips `requires`); `main::require_setup_profile`; README "Setup profiles"; re-run hints keep `--profile NAME`.
- **Deviations:** options are `OptionValue` (from `TomlKind`), not `toml::Value`; `O_NONBLOCK` + 1 MiB cap added to D12.
- **Result:** container `test_lifecycle_named_profile_as_root` (title, admin, profile password, timezone, permalinks, `blog_public`, options).
- **Pending:** QA-VM checklist 4 (non-`en_US` locale: the language-pack download is not covered in the container).

### P6 — Docker e2e test stack ✅
Tests the **whole tool** in a throwaway all-in-one container laid out like a QA LNMP host: `docker/{common,nginx}/` (layout, run commands, test inventory: [`docker/README.md`](../../docker/README.md)); `apache/` is a future flavour with the same contract (entrypoint starts MariaDB, every `php-fpmX.Y`, then `start-web`; `tini` PID 1). Test binaries are built outside the image and mounted at the same absolute path (`CARGO_BIN_EXE_e2sp` is compile-time); they must need glibc ≤ 2.41.
- **User decisions:** one all-in-one container, plain shell entrypoint, no systemd/supervisor; Debian trixie-slim + sury PHP; e2e tests stay Rust `#[ignore]` tests run as root; CI job advisory (later promoted to required, see P6.2), x64 only.

#### P6.1 — Image, entrypoint, in-container runner ✅ `98692c4`
- **Shipped:** `docker/nginx/{Dockerfile,start-web.sh}`, `docker/common/{entrypoint.sh,db-init.sql,run-tests.sh}`, root `.dockerignore` (allowlist), `docker/README.md`. `e2sp-e2e-run-tests` refuses fixture leftovers, spawns the not-installed WP fixture `qa-fixture.e2sp.test` for the `qa_*` tests, runs every binary `--ignored --test-threads=1`, deletes the fixture.
- **Result:** 23/23 ignored tests; image 129 MB compressed (arm64 and amd64), 616 MB unpacked; nginx 1.26.3, MariaDB 11.8.9, PHP 8.1.34/8.3.37/8.5.13, WP-CLI 3.0.1; build ~45 s (base cached); `docker stop` ~0.25 s, orphans reaped by `tini`.

#### P6.2 — Advisory CI job ✅ `9ca62e2`
- **Shipped:** `.github/workflows/ci.yml` job `E2E (nginx, advisory)` (`ubuntu-24.04` x64, `continue-on-error`, not in the `CI` gate, GHA layer cache scope `e2e-<server>`, logs artifact on failure); README CI table row.
- **Deviations:** `docker run` without `--rm` (stopped container's `/var/log` is copied out on failure; the runner VM is discarded); `permissions: actions: read` for buildx's GHA cache key listing; hadolint not run in CI.
- **Result (GHA, 2026-12-09):** cold (first run `48373576139`) 2 min 38 s: image build 81 s, test binaries 32 s, tests 23 s. Warm (`48384638069`) 1 min 09 s: image 17 s, binaries 8 s, tests 28 s. With the P6.7 suite (`48417466159`) 2 min 33 s: image 17 s, tests 100 s. Every run green.
- **Promoted (user decision):** now `E2E (nginx)`, required: in the `CI` gate's `needs`/failure condition, no `continue-on-error`, after 9/9 green runs. One CI-only retry in a fresh container when the first attempt failed on a wordpress.org download network error (curl exit code in e2sp's error); the retry must pass. Job moved to the reusable `e2e.yml`, also called by `release-cli.yml` before publishing. `develop` has no branch protection (user decision: not necessary), so a red `CI` gate does not block merges; it is informational there.

#### P6.3 — Offline SSL: fake `acme.sh` + shims ✅ `1243ecc`
- **Shipped:** `docker/common/fake-acme.sh` (exact `ssl.rs` argv shapes, anything else exit 1; `E2SP_FAKE_ACME_FAIL=issue|install`, `E2SP_FAKE_ACME_LOG`), `shims/{sudo,systemctl}`; `test_ssl_*_as_root` (`curl --cacert` on the installed chain). Gate: `--version` marker `e2sp-fake-acme`, else `SKIPPED` (fails with `E2SP_E2E=1`).
- **Deviations:** option order free; HTTP-01 against local nginx with 5 tries; missing webroot is an error.
- **Result:** 30/30. Found the acme.sh rollback leak → P6.5.

#### P6.4 — Lifecycle e2e tests ✅ `efa103a`
- **Shipped:** `test_lifecycle_*_as_root` (spawn/list/deactivate/activate/update/delete, unmanaged conf, named profile).
- **Result:** 35/35. Found unmanaged-site and deactivated-conf gaps → P6.6.

#### P6.5 — acme.sh rollback fix ✅ `25251fe`
- **Shipped:** `ssl::is_registered_with_acme`, pure `acme_rollback_action` + `rollback_acme_registration`; `SpawnSteps::AcmeRegistration { registered_before }`; `update --ssl` failure paths unregister only registrations this run created; pure `decide_cert_dir_state` restores a matching `<d>.conf.removed` (no re-issue) or re-issues with `--force`; `delete` treats "not an issued domain"/"already removed" as OK; unsafe non-ignored SSL tests gated.
- **User decision:** fix approved as a separate phase (found by P6.3).
- **Result:** 48/48; mutants fail the rollback/keep/restore tests.

#### P6.6 — Unmanaged-site guard ✅ `287b64b`
- **Shipped:** `nginx::managed` (`ConfigFileState`, `SiteConfigs`, `rename_decision`, `delete_decision`, `update_refusal`; fail closed), `utils::leftovers` (`find_leftovers`, `no_config_delete_decision`), `nginx::conf_scan` (`config_site_names`, `db_drop_decision`, `name_conflict`, `case_variants`), `utils::fs_atomic::rename_noreplace` (moved from `ssl`); `delete --force`; lowercased site names (`normalize_site_name`); `delete` exits 1 on any failed step; acme.sh not installed → not registered (`is_registered_with_acme_if_installed`); shared DB names never dropped, colliding WP spawns refused.
- **User decisions:** refuse unmanaged configs (exit 1, nothing touched), like `update`; leftovers of a name without config only with `--force`; site names lowercased silently.
- **Result:** 56/56 (25 unit, 31 integration incl. 8 `test_guard_*_as_root`); gate 565 + 38.

#### P6.7 — Cross-phase audit fixes ✅ `88c16cb`
- **Shipped:** `finish_update` → `NginxApply`; pure `rerun_plan` (`Rerun { prerequisites, flags, already_present }`, `StepFailure::AlreadyPresent`); PHP package hint scoped to `core install`/PHP-runtime stderr; one `setup::update_setup_command`; "Nothing was changed." for update preflight refusals; `test_x67_*_as_root`.
- **Deviations:** `AfterSteps`/`rerun_plan` stayed in `commands.rs` (since moved to `cli/setup/update.rs`); `test_rerun_flags_repeat_failed_and_undone_steps` replaced (encoded the flawed expectation, justified in the commit).
- **Result:** 62/62; gate 582 + 38.

#### P6.8 — Test-suite safety on real hosts ✅ `ee023da`
- **Shipped:** `tests/support/mod.rs` (`root_test_lock`, `in_e2e_image`, `fake_acme_or_skip`, `e2e_image_or_skip`, `print_skip`; unit tests include it as `crate::test_support`); meta-test `test_every_ignored_test_takes_the_root_lock`; root branches moved to `*_as_root` tests on `root-*.e2sp.test`; `LifecycleCleanup::fresh`; `qa_*` skip without fixture env; unique `db` test names; `ssl::test_generate_ssl_integration` deleted (real `--issue`, asserted nothing).
- **Result:** gate 588 + 47 non-ignored; container 64/64 serial and with default threads; with a logging `acme.sh` stub, non-root `cargo test` makes only read-only calls and gated tests never `--issue`/`--install-cert`/`--remove`.

#### P6.9 — Final-audit fixes ✅ `3ed6f68`
- **Shipped:** `delete` (managed and `--force`) decides before removing anything: the site root and SSL dir are checked against everything nginx loads (`nginx -T` dump, parsed purely by `conf_scan::dump_sections`/`dump_files_referencing`; own `.conf` section skipped only if byte-identical to the file) plus every other `conf.d` config incl. deactivated ones (`config_uses_path`, lexically normalized paths); referenced, `nginx -T` failure or unreadable config → exit 1, nothing changed. Failed post-delete `nginx -t` → no reload, exit 1. `sites::remove_directory_if_present` removes symlinks as links (shared by `delete` and `update`'s SSL removal). Letter-case hint also for `activate`/`deactivate`/`update` when the site has no config of its own. A DB sharer counts as owner unless proven static (`is_static_managed_site`, predicate in `db_drop_decision`). `spawn` refuses an existing `<site>.conf.deactivated`. Removed dead `ssl::ask_for_ssl_confirmation` (+ 2 empty tests) and `main::try_acme_sh_installation`; `revert_site_spawn` arms merged (`revert_directory`).
- **Deviations:** `DB_NAME` in `wp-config.php` deliberately not parsed (a misread must never drop a used DB); `spawn`/`update --wp` refusals stay name-based. Two guard container tests changed premise (justified in the commit).
- **Result:** gate 611 unit + 47 integration non-ignored; container 69/69 ignored (22 unit, 47 integration incl. 7 `test_p69_*_as_root`).
- **Pending:** first GHA E2E run on the merged branch.

### P7 — Plugins ⛔ **approval-gated: do not start until the user approves and provides the plugin list**
- **P7.1 — Plugin model + install step** · **Depends:** P5 · **Effort/difficulty:** s / med
  - Profile field `plugins = [{ source = "<slug|https URL|/abs/path.zip>", version = "x.y" (slugs only), activate = true, optional = false }]`. Validation: slug `^[a-z0-9-]{1,100}$`; a URL must be `https://`; a path must be absolute, `.zip`, a root-owned regular file, readable by `www-data` (or copied to a temp location it can read). `version` is only allowed with a slug.
  - Step: `plugin install <source> [--version=…] [--activate]`, after the core/options steps. A failure of an `optional` plugin → `⚠` warning, and setup continues; otherwise the whole setup fails (spawn → revert).
  - The built-in default profile gets the user's list (or stays empty if they want it only in the config file).
- **P7.2 — Optional extras (only if the user wants them):** remove bundled plugins/themes (`hello`, `akismet`, old default themes); `wp config set` constants for license keys (e.g. paid plugins), with values via stdin or the root-only config; `update --plugins` to apply a profile's plugin list to an already-installed site.
- **Open questions for approval:** the plugin list and sources (wordpress.org slugs vs private zips/URLs, e.g. for paid WP Media plugins); whether plugin failures should fail the spawn by default; the built-in list vs the config-file-only list; whether you want P7.2 items.

### P8 — Wrap-up ✅
- **Depends:** P3–P6.9.
- CLAUDE.md: module tree, deps, CI-aligned validation snippet, measured baseline, Docker e2e/root-test notes. This plan trimmed to decisions + per-phase summaries. Version bumped 0.1.2 → 0.2.0; release tag must be `v0.2.0`.

---

## Risks & mitigations

| Risk | Mitigation |
|---|---|
| Regression of current spawn/update behavior | Everything is behind `--setup`; without it code paths are unchanged; unit + container tests guard this. |
| Running WordPress/plugin PHP as root | D5: always `runuser -u www-data`, cleared env; `--allow-root` is never used. |
| Secrets leaking (ps, logs, errors) | D7/D8 stdin; `Secret`/`OptionValue` redacted Debug; errors never include stdin or config values (`toml_safe`); a generated password is printed once, never written to disk. |
| Argv injection via profile values | Values via stdin; positional args (locale, permalink) validated so they can't start with `-`; `Command` argv, no shell. |
| Tampered config driving root actions | D12; `deny_unknown_fields`; plugin sources validated (P7). |
| Local user hijacking WP-CLI (`wp-cli.yml` in the 777 site root, planted packages) | D14 + `--skip-packages` / unreachable packages dir. |
| PHP CLI ≠ PHP-FPM version or missing `php-mysql` for CLI | D6; preflight `php_check` before mutation; scoped `php<X.Y>-cli php<X.Y>-mysql` hint. |
| Hung WP-CLI step (network: language packs/plugins; DB lock waits) | WordPress bounds the language-pack download to 600 s, but without PHP's curl extension (Requests `fsockopen`) only per read, so a trickle never ends. Every step has a wall-clock limit (`WpCliStep::timeout`: 900 s for downloads, `WP_CLI_NETWORK_TIMEOUT`, which P7 plugin installs must use; 300 s otherwise); the child leads its own process group, killed (`SIGKILL`) and reaped on expiry, and gets `SIGTERM` via parent-death signal if e2sp dies (Ctrl-C no longer reaches it directly; `runuser` forwards it). `TimedOut` takes the normal failure path (spawn rollback / update hints). |
| acme.sh fallback: root runs a script from `/root/.acme.sh` (not on `PATH`) | Used only when `PATH` has none, and only if `utils::trust` accepts it (regular root-owned file, owner-executable, not group/world-writable; `/root/.acme.sh` and `/root` real root-owned dirs, not group/world-writable); otherwise refused, never run. Resolved once; that absolute path is what runs. Container-tested (`test_acme_fallback_*`, `test_delete_fails_closed_*`). |
| WP-CLI / real acme.sh behaviour differs from source reading and the container | Verified from upstream source where possible; [QA-VM checklist](#qa-vm-checklist) before release. |
| `https` siteurl on HTTP-only nginx after an update rollback | D13. |
| e2e runs depend on wordpress.org (`LATEST_WORDPRESS_URL`; fixture + every WP spawn download it) | E2E is part of the `CI` gate, so a flake turns `CI` red (informational on merges: no branch protection, P6.2): the job retries the whole run once only on that download's curl network error (never in CI so far; locally `curl: (92)`/`(56)` twice, green on re-run); a second failure fails the job. e2sp's download itself has timeouts + 3 retries (`--retry-all-errors`). QA hosts can point `[wordpress] download_url` at a mirror ([shipped follow-up](#shipped-follow-ups)). |
| Third-party sury repo (supply chain, availability) | Keyring pinned by sha256 + `signed-by`; build fails on fetch errors (`--error-on=any`); GHA layer cache. Fallback: trixie's PHP 8.4 only (tests would need `--php 8.4`). |
| Image drifts from the QA servers | apt sources are live, so uncached rebuilds take the newest packages; base tag bumped deliberately; stock Debian layout (only P6.3's SSL fakes). The QA VM stays the source of truth. |
| Host-built test binaries need a newer glibc than trixie (2.41) | Measured: at most `GLIBC_2.39` (CI runner ubuntu-24.04 = 2.39). Else build in `rust:<ver>-slim-trixie`. |
| Root tests mutate system state | Throwaway container locally (`--rm`); CI keeps the stopped container for log collection on a discarded runner VM. On a QA VM (P6.8) every root test uses dedicated `*.e2sp.test` names, refuses existing state, cleans up via drop guards and holds the root lock; non-ignored tests never mutate as root; only the fake `acme.sh` can be asked to issue. |
| Fake `acme.sh` diverges from the real one | Emulates only `ssl.rs`'s argv shapes, rejects anything else loudly; the acme.sh tests also run with the real one against Pebble (item D); public DNS and Let's Encrypt itself are checked on the QA VM. |
| P6.5 rollback runs `acme.sh --remove` | Only registrations proven new in this run; best effort, never masks the original error; a pre-existing registration is kept (container-tested). |
| P6.6/P6.9 behaviour change: unmanaged (incl. symlinked) configs refused by `delete`/`deactivate`/`activate`; leftovers need `--force`; names lowercased; `delete` exits 1 on partial failure and refuses while another config uses the site/SSL dir (or `nginx -T` fails); colliding WP spawns and spawns over a `.conf.deactivated` refused early | Matches documented intent and `update`; clear `✗` messages saying nothing changed and how to proceed; README/`--help` updated; container tests prove refusals leave everything untouched. Legacy mixed-case sites need a manual rename. Call out in the release notes. |

## Out of scope (noted)
- `update --ssl`: rewriting `http://` links stored in content (`wp search-replace`); only `siteurl`/`home` are switched ([shipped follow-up](#shipped-follow-ups)). Multisite networks are only warned about.
- Making setup the default (e.g. `setup_by_default = true` + `--no-setup`).
- CLI overrides of profile fields (`--admin-user`, …): YAGNI. `--admin-password` deliberately excluded (argv leak).
- Replacing the curl download with `wp core download`.
- P6.9: `delete`'s in-use check (`nginx::dir_use`, shared with `--ssl`) cannot see a site/SSL dir named through nginx variables (`ssl_certificate $dir/…;`), or in a file that only a deactivated config `include`s (nothing breaks before that is activated). Symlinks are followed (`nginx::path_entry`).
- docker compose for the e2e stack.
- Tightening the site root's `0777` mode (`spawn_site`; any local user can plant or swap entries in it), or that of `/var/www` (root `0777`, no sticky bit) and `/var/www/html` (`www-data` `0777`) on the QA server: kept by user decision, so never advise it. Mitigations:
  - WordPress is extracted as `www-data` (a mid-extraction symlink swap cannot make root write outside the root); WP-CLI hardening (D14).
  - Root's own work in the tree goes through directory handles (`utils::safe_dir`): `O_NOFOLLOW` per component, `fchmod`/`fchownat` on the open handle, regular single-link files only. The walk starts at `/`. A symlink above a site or at the site root is followed only while every directory passed so far is root-owned and not group/world-writable (`safe_dir::lookup`); looking only at the directory that holds the link would trust a root directory which somebody renamed to `html`. `delete`/rollback remove through handles too (`safe_dir::remove`): `fs::remove_dir_all` looks up its argument by path.
  - Private files (closed to others, and not `www-data`'s: root's or any other user's) moved into a site: not handed over (`files_not_handed_over`), not read as `wp-config-sample.php`. A private directory renamed to a site root: refused by `update --wp` before it installs, and again at the hand-over; not removed by `delete` and rollback. A site root is only refused where others can write to the directory it is in. An admin's own `0600` uploads stay theirs too, with the warning. e2sp's own files are given to `www-data` when they are created, so a umask of `077` does not matter.
  - Residual: a directory that others may *read*, renamed to a site root within `/var/www/html`, is taken for the site. The hand-over leaves out private files in it, but `delete` removes it with everything, these included. It cannot be told from a site an admin made.
  - Residual: checks that only ask whether a site's directory or `wp-config.php` is there go by path. Whoever could mislead them can create or remove these files anyway.
  - Printed commands go by path when a person runs them, so none for root acts on what others can replace: no `chown -R` after a refused hand-over, no `rm -r` for such a site directory in `recovery` (`safe_dir::is_out_of_reach`). `e2sp delete --force` is no substitute: it removes more than the run created.
  - Residual: the hard-link check can be raced. With `fs.protected_hardlinks=1` (systemd default) users can only link files they own or may already read and write, so nothing is gained; with `0`, any file on the same filesystem.
  - Known limit: about 1000 nested directories exhaust the open-file limit (1024); the ownership hand-over, `delete` and rollback then fail (exit 1) and leave the directory. Capping the open handles would bring the path races back.
  - **Fixed, high impact** (real `acme.sh`, not e2sp code): as root it wrote the HTTP-01 token by path into the site root, on every issuance and renewal. A local user (or site PHP) could thereby make a **root-only file world-readable**, or make root create and delete a file in a directory of their choice. New sites never had it; older ones need `sudo e2sp migrate-acme` once per server (README, "Upgrading"). Still the user's to decide: that command, or automatic: [`acme-challenge-dir.md`](acme-challenge-dir.md).

## Follow-ups
- Run the QA-VM checklist below.
- arm64 E2E leg; Apache flavour (needs e2sp Apache support first): **deferred** (user decision: arm64 not needed soon).
- **What `delete` may remove: open, high impact, waits for the user.** Reproduced in Docker, older than the J0.4 work: `delete` of a managed site removes what merely carries its name.
  - After `spawn <site> --no-wp`, plain `delete` drops an earlier, foreign `wp_<site>` and unregisters an earlier acme.sh registration; after a spawn without `--ssl` it removes an earlier `/etc/nginx/ssl/<site>` (unless another config uses it).
  - Recommended rule (auditor; not implemented or tested): remove only on evidence gathered before anything is removed.

    | Resource | Remove when | Otherwise |
    |---|---|---|
    | Database | `wp-config.php` exists in the site root (`symlink_metadata`; not parsed) | keep an existing `wp_<site>` |
    | SSL directory, acme.sh registration | the site's own active or deactivated config references `/etc/nginx/ssl/<site>` | keep both |

    A missing site root or a failed check also keeps. Kept → step skipped with a notice naming `e2sp delete <site> --force`, exit 0.
  - Do not negate `is_static_managed_site`: it is `false` on any doubt, which would mean "drop".
  - `delete --json` is shipped with today's behaviour and does not wait for this: a kept resource becomes a step with `status: "kept"` and a new reason in `code` ([J4.2](json-output.md#j42-delete---json)). The README announces that later versions may keep more, and that a repeat is then refused with `leftovers_found`; `recovery` must not name `--force` for something kept.
  - Cost: an interrupted spawn, or certificates kept by a restored update, need the extra `--force` run.

### Not chosen
- SHA-1 check of the WordPress download.
- Exact-name grants: `_` in a grant's DB name is a wildcard, so the shared `wordpress` user's grant on `wp_a_b` also matches `wpXaXb`. This was already the case before this work.

### Shipped follow-ups
- **JSON output (`--json`) for automations and agents** (was item F): every command; contract, decisions and reasons in [`json-output.md`](json-output.md). User requirement: the WordPress passwords **must** be in the document.
- **Real acme.sh in the Docker e2e** (item D): image variant `ACME=pebble` (acme.sh 3.1.8 + Pebble 2.10.3, pinned) and CI job `E2E (nginx-pebble)`, 13 tests; design in [docker/README.md](../../docker/README.md#real-acmesh-pebble). Findings:
  - **Fixed:** since acme.sh 3.0.8 a refused validation is reported as `Verification error`, not `Verify error`, so e2sp no longer showed its DNS/port 80 checklist (`ssl::is_validation_failure` knows both; the fake had the old wording and hid it).
  - A killed `--issue` (time limit or Ctrl-C) leaves its HTTP-01 token in `<webroot>/.well-known/acme-challenge/`: only acme.sh itself removes it, and later issuances remove only their own. It stays in `/var/lib/e2sp/acme` for good, after `spawn --ssl` and `update --ssl`. Not a secret (public by design), harmless; `error.state` ignores it ([contract](json-output.md#envelope)).
  - Ctrl-C during `update --ssl` leaves the empty `/etc/nginx/ssl/<site>`: the next `--ssl` is refused, naming the directory to remove (unchanged: no rollback on Ctrl-C).
  - Refused validation, 429 and repeated `badNonce` end with acme.sh's reason quoted, and the new registration is removed; a single `badNonce` is retried by acme.sh.
- **Non-admin user** (was item E; D16, setup step 6). Verified on WP-CLI 3.0.1 / WordPress 7.2:
  - `--prompt` echoes the whole command, password included, on stdout; e2sp drops the stdout of every setup step.
  - `user create` sends no email without `--send-email`.
  - It slashes the password like `core install`, so `wp user check-password` needs `--escape-chars` for `'`, `"` and `\`; the login form just works.
  - It stores login and password before the role. So when that step fails or is killed during `update`, the user counts as unconfirmed (`NonAdminState::Unknown`): the output adds its password and a `user set-role` command to the `user create` one.
  - The manual-finish text asks for "a new password" when it was generated and the profile's `non_admin_password` otherwise.
  - Compatibility: a profile with `admin_user = "non-admin"` or `admin_email = "non-admin@{site}"` is now refused until it sets `non_admin = false` or another second user.
- **Site tree hardening** (`utils::safe_dir`): a symlink planted at `wp-content/uploads` made `update --wp`/`spawn` set an outside directory to `0777`; the recursive `chown` and the `wp-config-sample.php` read could be redirected the same way. See [Out of scope](#out-of-scope-noted), `0777`. Behaviour change: `update --wp` refuses a symlinked `wp-content` or `uploads`.
- **`list` symlinks** (`f36219b`): a symlinked config (also dangling or to a directory) is listed as `not managed by e2sp (symlink)`, never followed or hidden.
- **acme.sh outside `PATH`** (`a7d18ba`): `utils::acme_bin` (see [Risks](#risks--mitigations)); `delete` refuses up front (exit 1, nothing removed, `--force` never bypasses it) when the site has an acme.sh registration (`/root/.acme.sh/<site>[_ecc]/<site>.conf`) but no usable acme.sh; without one, an untrusted fallback only warns.
- **WP-CLI timeouts** (`1f8f502`, `ce27635`, `0e68ff1`): see Risks "Hung WP-CLI step".
- **MySQL limits** (`39e7d94`, `c5848c4`, `31fb758`, `utils::db`): every connection sets `lock_wait_timeout` = 60 s (MDL waits of `CREATE`/`DROP DATABASE`; defaults: MariaDB 1 day, MySQL 1 year) and 120 s client read/write timeouts (Unix socket included; TCP connect 10 s). Errors: `DbError::LockWaitTimeout` (1205, statement not applied; InnoDB's `innodb_lock_wait_timeout` gives the same code, so the message names e2sp's limit without claiming it expired) / `IoTimeout` (hint per statement: `CREATE` → `delete --force`, `DROP` → manual `REVOKE` if the DB is gone, else none; the session is then `KILL`ed, else the abandoned statement would still run once unblocked: verified on MariaDB 11.8 and MySQL 8.4 for `DROP`; the waits `lock_wait_timeout` does not bound are MariaDB's `GRANT`/`REVOKE` and both servers' `FLUSH PRIVILEGES`). A failed `GRANT`/`FLUSH` drops the database just created (was leaked: spawn records it only on success). A timed-out `CREATE` is not undone (e2sp can't prove it created the DB): it may remain after spawn's rollback; `e2sp delete <site> --force` lists and drops it (verified). Every e2sp `DROP DATABASE` then revokes `wordpress@localhost`'s grant (`DROP` keeps `mysql.db` rows, verified: a new DB of the same name inherited it; 1141 = no grant = success; after the drop so a failed drop leaves a working DB; a failed revoke only warns with the `REVOKE` to run). `delete` drops the DB last: files/configs/SSL already gone, nginx still reloads, exit 1 with the partial-delete hint. Cleanup needs new connections (KILL, undo drop), each bounded as a whole (next entry); worst case ≈ 3 × 120 s for a hung server (statement, KILL connection, undo-drop connection), ≈ 2 × 120 s for a `GRANT` blocked on the grant tables (the undo's `REVOKE` waits too, then only warns).
- **MySQL connect limit** (was item B; `utils::db::connect_within`): connecting as a whole ends after `DB_IO_TIMEOUT` (120 s) with `DbError::ConnectionError` "no answer from the MySQL server"; before, only each read was limited.
  - Cause: `connect()` on a Unix socket blocks while the accept backlog is full, i.e. a frozen server plus 81 (MariaDB 11.8.9) or 152 (MySQL 8.4.13) pending connections at default settings. A closed client keeps its slot until the server accepts it, so every timed-out attempt adds one.
  - Solution: `Conn::new` runs on a helper thread, abandoned on expiry. It only logs in and sets session variables; statements never run there (an abandoned `CREATE`/`DROP` could apply later unnoticed). Tested with the thread still blocked: signals, `process::exit`, and children (`fork` works, the socket is `CLOEXEC`).
  - Rejected: a probe before connecting (it can take the last slot itself, then the real connect blocks: reproduced; `poll` reports the refused socket as ready); `SO_SNDTIMEO` (Linux honours it for `connect()`, but mysql 26 sets it only afterwards and accepts no socket); a timer signal (relies on std not retrying `connect` on `EINTR`, plus a second signal protocol).
- **MySQL 8 leg in the Docker e2e** (item C): image variant `DB=mysql` (8.4 LTS from the official image, pinned by digest; MariaDB stays the default) and CI job `E2E (nginx-mysql)`, full suite, in the `CI` gate. All root tests passed on MySQL without an e2sp change; the lock, `KILL` and `REVOKE` behaviour is now measured on both servers: [docker/README.md](../../docker/README.md#databases). The digest is bumped by hand.
- **Refactor** (`e2d0ef9`, `de18ab9`): `cli/update_steps.rs`; rerun planning moved to `cli/setup/update.rs`. No behaviour change.
- **acme.sh / tar timeouts**: WP-CLI's runner extracted to `utils::bounded_process` (behaviour unchanged) and used for every acme.sh run (`ACME_ISSUE_TIMEOUT` 900 s: acme.sh 3.1.8's CA requests use curl without `--max-time`, so a stalled connection never ends; `ACME_LOCAL_TIMEOUT` 300 s for `--version`/`--info`/`--install-cert`/`--remove`, which also bounds rollbacks), the WordPress extraction (`WORDPRESS_EXTRACT_TIMEOUT` 300 s) and curl (backstop = retry window + one delay + one attempt + 60 s = 665 s, per curl's retry logic; its message does not match the CI retry pattern). A timeout takes the normal failure path (spawn rollback, `update --ssl` revert); a killed `--issue` leaves the conf it saved, which the registration rollback `--remove`s (root test with fake `E2SP_FAKE_ACME_FAIL=hang`). `delete`: a hung `--info` counts like an unstartable acme.sh; its timeout message never carries output (domain conf, may hold hook credentials). SIGINT/SIGTERM/SIGHUP to e2sp during a run `SIGKILL` the child's group, then e2sp dies of the signal (handler in `bounded_process::signals`, only for signals at default disposition; no rollback, as before): without it, acme.sh died of the parent-death SIGTERM and left its foreground `curl`/`sleep` running (fake `hang` mode now uses a foreground child; host helper-process tests + root `test_sigint_during_acme_issue_kills_its_group_as_root`). Only after a `SIGKILL` of e2sp can such a child still outlive it. Spawn window: the spawning thread blocks those signals from spawn to tracking (the child gets its prior mask back in `pre_exec`: std never resets it); a handler on another thread never waits (it may hold a malloc lock `fork` needs: deadlock): it hands the signal over to the closing window, which kills the group and dies of it (lock-free protocol in the module docs). e2sp resets an inherited ignored `SIGCHLD` at start (else every `wait` fails with `ECHILD`).
- **`update --ssl` switches WordPress to `https`** (was item A; `utils::wp_urls` pure decisions + `wp eval` read, `cli::https_urls` glue): deliberate behaviour change, on installed sites only, after HTTPS is live.
  - Verified on WP-CLI 3.0.1 / WordPress 7.2: with `WP_HOME` defined, `option update home` writes the row and exits 0 while WordPress keeps serving the constant (and `option update` is a no-op when the constant already equals the new value). So the *effective* values and `defined()` are read in one load, a constant is never "fixed" through the DB, and written values are read back.
  - Each value on its own (attempted, read back and reported independently): only `http://<site>[:80][/path]` changes. A needed switch that does not happen exits 1; what e2sp cannot read or leaves on purpose is a `⚠` that does not fail a new `--ssl` (still no WP-CLI needed). The read-back also compares the stored row: WP-CLI fails a write when the row already holds the value, so "overridden by a plugin" is told apart from "not stored", and only the latter gets a command to paste.
  - **HTTPS must be live** before any write, new certificate or not: `nginx::https_block` (parsed, comments ignored: top-level `server` with `listen …:443 ssl`, this `server_name`, e2sp's certificate path) + `utils::tls_probe` (`openssl s_client` with SNI to those addresses, served certificate = installed file, first success ends the wait, up to 10 s: a reload is asynchronous, also for the no-op) + `openssl x509 -checkend 0` (an expired certificate is not live). The message names the actual cause (expired, certificate unreadable, openssl did not run, no answer). Verified: with port 443 taken, `nginx -t` and `nginx -s reload` succeed while nginx keeps its old config. No config-only check sees that; loopback alone would refuse custom addresses, hence the parsed `listen`s. Not probed, so refused: `proxy_protocol`, host-name or `include`d `listen`s.
  - Re-run on a site with an active e2sp block: pending URL → reload + switch, exit 0; nothing pending and live → **no-op, exit 0** (decided on the user's behalf, 2026-12-22; consistent with every other flag, `--setup` included); URLs unreadable, block disabled or not live → refused with only that cause, exit 1. Renewal hint: `acme.sh --renew -d <site> --force` (acme.sh 3.1.9 source: finds the ECC certificate by itself; without `--force` it skips a certificate it does not consider due, e.g. one it renewed but failed to install).
- **Untrusted output** (`utils::untrusted`, `utils::bounded_process::OUTPUT_LIMIT`): site and child output (WP-CLI, acme.sh, curl/tar, nginx) is cleaned, shortened and quoted with `    | ` wherever it is printed, wrapped to 80 columns so that no terminal row lacks the prefix (one line that fits a row stays inline); 1 MiB per stream is captured, the rest drained and dropped. Truncated output is never parsed (acme.sh `--info` → "did not answer"; `core is-installed` → error, not "not installed").
- **WordPress download mirror** (`399addb`, `941034c`): `[wordpress] download_url` (`utils::download_url`): `https://` only, host[:port] (numeric hosts dotted-quad IPv4, IPv6 literals parsed by std, no trailing dot), path, printable ASCII, ≤2048 bytes; credentials, query strings and fragments refused. Never put tokens or credentials anywhere in the URL (path included): it is visible in `ps` during the download. Treated as sensitive (internal hosts/paths): the file must be 0600 (D12), errors name the rule, never the URL. Validated while parsing, before any mutation; a broken file blocks every WordPress install (user decision). curl adds `--globoff --location --max-redirs 5 --proto =https --proto-redir =https` (verified on curl 7.81, 8.5, 8.14, 8.18). Covers only the core archive: language packs still come from wordpress.org.

### QA-VM checklist
On a disposable QA VM with real WP-CLI, PHP, MariaDB, acme.sh and public DNS:
1. P2(a): `spawn --setup` with a profile password containing tabs/special chars → browser login works.
2. P3: `spawn x --setup` and `spawn x --setup --ssl` → no wizard, login with the printed password, `https` siteurl with `--ssl`.
3. P4: `update --wp --setup` on a static site; `update --setup` refused on an installed site.
4. P5: named profile with a non-`en_US` locale (language pack), timezone and options.
5. Real acme.sh/Let's Encrypt: `spawn --ssl`, `update --ssl`, `delete` (unregisters), failed SSL step rollback (registration removed), re-spawn after `delete` restores the `.removed` registration without re-issuing.
6. Root test suite via `docker/common/run-tests.sh` (README "Development"): green, nothing left behind, no real `--issue`.
7. acme.sh installed only by its official installer as root (no `PATH` symlink; `sudo sh -c 'command -v acme.sh'` finds nothing): `spawn --ssl`, `update --ssl` and `delete` use `/root/.acme.sh/acme.sh`; state and certificates land in `/root/.acme.sh` (acme.sh derives it from `HOME`: `sudo env | grep ^HOME=` must show `/root`).
8. `[wordpress] download_url` at a real https mirror that redirects (https → https), file `0600`: `spawn` and `update --wp` install from it, output names only the host; `0644` is refused.
9. Ctrl-C in a real terminal during `spawn --setup` (e.g. the language-pack step) and during `spawn --ssl` (`acme.sh --issue`): e2sp exits as interrupted and no WP-CLI/PHP or acme.sh/`curl` process remains (e2sp `SIGKILL`s the step's process group before dying of the signal). No rollback on SIGINT (as before): site dir, DB, nginx conf (with `--ssl`: certificate and acme.sh registration) remain; `e2sp delete <site>` removes them.

## Critical files
`src/utils/{safe_dir,bounded_process,wp_cli,setup_profile,wp_setup,setup_config,toml_safe,trust,acme_bin,download_url,leftovers,fs_atomic,ssl,sites,db,mod}.rs`, `src/utils/bounded_process/signals.rs`, `src/nginx/{managed,conf_scan,utils,mod}.rs`, `src/cli/{args,commands,setup,update_steps,mod}.rs`, `src/cli/setup/update.rs`, `src/constants.rs`, `src/main.rs`, `Cargo.toml`/`Cargo.lock`, `README.md`, `CLAUDE.md`, `tests/integration_tests.rs`, `tests/support/mod.rs`, `docker/**`, `.dockerignore`, `.github/workflows/{ci,e2e,release-cli}.yml`.
