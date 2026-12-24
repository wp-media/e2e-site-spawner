# E2E Site Spawner — Claude Instructions

## Context

You are an expert Rust developer specializing in CLI tools and Linux system
automation. Your task is to provide SOLID, well-tested, and maintainable code
for a tool that provisions and manages Nginx sites on the WP Media QA LNMP
server fleet.

## Project Overview

**E2E Site Spawner** (binary `e2sp`, package `e2e-site-spawner`) is a Rust CLI
that provisions and manages WordPress or static sites on the QA LNMP stack. It
orchestrates Nginx configuration, the filesystem layout under `/var/www/html`,
Let's Encrypt certificates (via `acme.sh`), and MySQL/MariaDB databases so every
site follows the same hardened baseline.

- Single binary crate: entry point is `src/main.rs`, binary name `e2sp` (see
  `Cargo.toml`). There is **no library crate and no workspace** — modules are
  declared in `main.rs` and referenced via `crate::`.
- Edition 2024, MSRV 1.100 (`rust-version`). Runtime deps: `clap` (builder
  API), `mysql`, `colored`, `libc`, `nix`, `rand`, `walkdir`, `serde` + `toml`
  (setup profiles), `serde_json` (`--json`). Dev deps: `assert_cmd`, `predicates`, `tempfile`.
- Every lifecycle command requires **root/sudo** and is enforced at runtime via
  `libc::geteuid() == 0`.
- Paths, users, DB credentials, and service assumptions are hard-coded for the
  QA LNMP environment in `src/constants.rs`; adapting to another host means
  editing those constants.

> This tool operates on real system state (Nginx, systemd, MySQL, the
> filesystem, DNS-backed SSL). Several operations are **destructive and
> irreversible** (`delete` drops databases and removes files). Treat it
> accordingly — see [Local Development & Testing](#local-development--testing).

## Core Architecture

Commands are parsed with `clap`, dispatched from `main.rs`, and implemented in a
thin command layer that calls small, focused, mostly-pure helpers.

```text
src/
├── main.rs                  # Entry point: clap dispatch, privilege gate, acme.sh / WP-CLI prechecks, config file load (profiles + download URL)
├── constants.rs             # All paths, DB settings, templates, markers
├── assets/                  # Templates embedded at compile time (include_str!)
│   ├── http.conf.template   #   placeholders: !{{site_name}}!, !{{site_path}}!, !{{acme_root}}!, !{{php_fpm_socket}}!
│   ├── https.conf.template  #   + !{{ssl_path}}!
│   └── default-index.html   #   static-site landing page (--no-wp)
├── cli/
│   ├── args.rs              # CLI definition (subcommands, flags, help, styling)
│   ├── locking.rs           # with_host_lock: runs a command when it is its turn on the host, else `busy` / `lock_failed`
│   ├── json_output.rs       # --json I/O: StdoutGuard (stdout only for the document, all else to stderr; also completes on a non-blocking pipe), argv scan
│   ├── outcome.rs           # what commands return (CommandOutput / CommandError, stable codes) and the --json document (pure)
│   ├── panic_guard.rs       # panic hook (hides run-time text) and guarded(): a panic becomes `internal_error`, exit 1
│   ├── commands.rs          # list, SpawnSteps, checks shared by the other commands
│   ├── delete.rs            # delete: check_delete (changes nothing) → remove_everything → final nginx -t + reload; error and recovery
│   ├── spawn.rs             # spawn: check_spawn (changes nothing), provision (never rolls back), transact (the one rollback)
│   ├── toggle.rs            # deactivate / activate: rename, `nginx -t` (else undo), reload, as one transaction
│   ├── update.rs            # update: check_update (changes nothing) → run_parts: PHP, SSL, final nginx result, WordPress, URL switch, setup; a record per part
│   ├── update/              # php.rs, ssl.rs, wordpress.rs: the steps and their undo; challenge.rs: old config gets the challenge locations before acme.sh runs, and keeps them while a registration may need them; nginx.rs: final nginx result; failure.rs: error and `recovery` (pure); report.rs: `result` of --json, read from the disk
│   ├── catch_up.rs          # nothing to change on the disk: check and reload nginx before saying so (delete, toggles, update)
│   ├── renewal.rs           # after spawn/update --ssl, before WordPress is there: moves reused registrations out of the site once Nginx has loaded the config (proven) and serves the outside directory, else a warning; a repeated --ssl does what a killed one did not
│   ├── migrate.rs           # migrate-acme: sites from an older e2sp, one or all: which ones, time, summary
│   ├── migrate/             # steps.rs: what comes next and what a failure leads to (pure; a model test covers every path and kill); site.rs: runs the steps for a site; registered.rs: what its acme.sh registrations ask for; last_look.rs: at the end, registrations that acme.sh has written back, and those of other domains below /var/www; hint.rs: `update --ssl` and `activate` name the command, from files alone (never a failure, no acme.sh)
│   ├── recovery.rs          # what a failed spawn leaves: `state`, `recovery` commands (`update` shares them), rollback report (pure)
│   ├── https_urls.rs        # update --ssl beyond the certificate: already-on-https no-op, WordPress URLs to https, resume, messages
│   ├── spawn_checks.rs      # spawn preflight: existing SSL dir / database, DB name length (nothing changed)
│   ├── setup.rs             # --setup preflight, spawn setup run, summary, failure hints
│   ├── setup/end.rs         # how update --setup ended → code, state, `installed`, reported logins (pure); the credentials rule
│   ├── setup/update.rs      # update --setup: context, guards, re-run plan, manual-finish commands
│   ├── setup/incomplete.rs  # an interrupted install blocks --setup: `wordpress_incomplete`, reset in `recovery` only if there is nothing but its empty tables; unexpected users
│   └── update_steps.rs      # update sub-steps and Records: outcome, code, state, lines of every part (pure data shared by update, https_urls and setup/update)
├── nginx/
│   ├── command.rs           # run_nginx: every nginx command, bounded in time and output
│   ├── reload_proof.rs      # reload_nginx_proven: exit 0 of a reload proves nothing; new workers, and no old one that serves, do
│   ├── config.rs            # NginxConfig, NginxProtocol, config generation & `nginx -t`
│   ├── challenge.rs         # where a config looks for ACME tokens: old / new / unknown text, replace and exact undo (pure)
│   ├── challenge_proof.rs   # does the text of a config alone prove that renewals work? For a site that nginx does not serve: every `server` block must (pure)
│   ├── harmless.rs          # for that: the list of directives that cannot keep a token from the CA; all others refuse (pure)
│   ├── conf_scan.rs         # cross-site checks: shared DB names, letter-case variants, `nginx -T` dump / path references
│   ├── dir_use.rs           # which configs use a directory (nginx -T, conf.d): before one is removed, or a person is told to
│   ├── includes.rs          # `nginx -T` as nginx reads it: each file where it is `include`d (pure)
│   ├── listen.rs            # addresses of ports 80/443 in `nginx -T`, and which `server` block answers a URL there (pure)
│   ├── https_block.rs       # is e2sp's HTTPS block active, or commented out, in a site config? any `server` block or TLS at all? (tokenizer, pure)
│   ├── temp_files.rs        # names of the temporary files through which a config is replaced; those a killed run left
│   ├── managed.rs           # managed-marker state + rename/delete/update decisions (fail closed)
│   ├── path_entry.rs        # does a path need a directory, also through symlinks? (reads the disk)
│   ├── site_tie.rs          # does the text of a block lead into the directory of a site? `SiteTie` (pure)
│   ├── php_fpm.rs           # detect/rewrite a config's PHP-FPM version
│   └── utils.rs             # create/append config files, reload, managed-marker checks
└── utils/
    ├── acme_bin.rs          # locate acme.sh: PATH, else trusted /root/.acme.sh/acme.sh
    ├── acme_conf.rs         # acme.sh's <domain>.conf: read it (at most 1 MiB, never waiting) or a value, change only the webroot line, remember it and put it back
    ├── acme_dir.rs          # acme.sh's two directories of a domain (RSA, ECC): paths, `--ecc`, registrations before and since a run
    ├── bounded_process.rs   # run a command under a wall-clock limit (own process group, SIGKILL on expiry, parent-death SIGTERM): WP-CLI, acme.sh, curl/tar, nginx
    ├── bounded_process/signals.rs # SIGINT/TERM/HUP to e2sp: SIGKILL the run's group, then die of the signal
    ├── challenge_dir.rs     # /var/lib/e2sp/acme for ACME tokens: created, or refused if others could change it
    ├── challenge_probe.rs   # does the running Nginx serve a challenge directory for a site? (curl that never leaves the host)
    ├── challenge_check.rs   # the same on every address where Nginx serves the site: the answer that --ssl acts on (only a block that answers and has a `SiteTie` can refuse: anybody can fake what is served)
    ├── db.rs                # MySQL create/drop/exists (DbError), bounded sessions (lock-wait + I/O limits), db-name derivation
    ├── diag.rs              # per thread: warnings for the --json document (drained once by main), error lines of the current update step (never a password) and what it took back
    ├── download_url.rs      # DownloadUrl: wordpress.org or [wordpress] mirror, strict https validation
    ├── fs_atomic.rs         # rename_noreplace (atomic, never overwrites), replace_contents (all or nothing, keeps owner and mode)
    ├── fs_new.rs            # create/fill files and dirs, append: a failed step is undone (else FileCreationError::Leftover)
    ├── host_lock.rs         # one flock per host (/run/e2sp.lock) with a bounded wait; never deletes the file or trusts its text
    ├── leftovers.rs         # leftovers of a name without e2sp config (delete --force)
    ├── php.rs               # PhpVersion, PHP-FPM socket helpers
    ├── redact.rs            # hide_secrets: cleans what a child printed, then hides the run's passwords and option values in it (pure)
    ├── safe_dir.rs          # root's work below /var/www (all of it may be open to others) through directory handles from / on: never follows a planted symlink (create, read, chmod, chown tree); keeps the private files of root and other users out of the hand-over
    ├── safe_dir/            # lookup.rs: path → handle, which symlinks are followed; remove.rs: remove a tree
    ├── setup_config.rs      # /etc/e2sp/config.toml (loaded once): trust checks, parsing, profiles, download_url
    ├── setup_profile.rs     # setup profile model, defaults, validation (pure)
    ├── sites.rs             # filesystem ops, WordPress install, wp-config, rollback
    ├── ssl.rs               # acme.sh issuance/install/removal (bounded), registration rollback/restore
    ├── term.rs              # out! / out_part! / err!: print macros that ignore a failed write (closed pipe, full disk); write_stdout: checked, for the generated login only
    ├── tls_probe.rs         # does the running Nginx serve the site's certificate? (openssl s_client)
    ├── toml_safe.rs         # type-only serde visitors: config values never echoed in errors
    ├── trust.rs             # root-trust rules (owner, no g/w-write, real dirs): config + acme.sh
    ├── untrusted.rs         # site/child output made safe to print (clean_line, quoted `    | ` blocks)
    ├── validators.rs        # RFC-1035 domain (site-name) validation
    ├── wp_tables.rs         # does a database hold a WordPress without address, and is it proven empty? which users does it have? (bounded `wp db query`)
    ├── fpm.rs               # has a PHP-FPM run one script (FastCGI on its socket, no nginx), within a time limit
    ├── guard_probe.rs       # does every running PHP-FPM run the guard of wp_guard, not an older wp-config.php in OPcache?
    ├── wp_guard.rs          # with --setup: wp-config.php answers visitors with 503 until WordPress is installed; close, write the config, open; has_wp_config
    ├── wp_config_scan.rs    # wp-config.php files that may use a database (before a DROP is suggested)
    ├── wp_cli.rs            # sandboxed WP-CLI runner (as www-data, env -i, cwd /, per-step timeout)
    ├── wp_urls.rs           # siteurl/home http → https: read (wp eval), decide (pure), WP-CLI writes
    └── wp_setup.rs          # setup plan incl. non-admin user (pure) + fail-fast executor, is_installed
tests/
├── integration_tests.rs     # CLI tests + #[ignore] root e2e tests
├── e2e_shards.rs            # guards of docker/common/shards.sh + docker/run-shards.sh, on stubs
├── human_golden.rs          # full human output vs golden/human/<case>.{stdout,stderr} (+ #[ignore] root cases)
├── json_contract.rs         # --json contract, read by strict structs (+ #[ignore] root cases)
├── json_spawn.rs            # spawn --json: every ending, logins, passwords nowhere else (+ #[ignore] root cases)
├── json_delete.rs           # delete --json: every ending, recovery run as given (+ #[ignore] root cases)
├── closed_site.rs           # #[ignore] root: with --setup nobody but e2sp can install the new WordPress, also after a kill or a failure
├── json_lock.rs             # host lock and --wait (+ #[ignore] root cases)
├── json_migrate.rs          # migrate-acme --json: every ending, recovery run as given (+ #[ignore] root cases)
├── json_toggle.rs           # activate / deactivate --json: every ending (+ #[ignore] root cases)
├── migrate_acme.rs          # migrate-acme: every ending a stub can cause, SIGKILL between the steps, not loaded configs (#[ignore] root)
├── json_update.rs           # update --json: every kind of ending, logins of --setup, recovery run as given (+ #[ignore] root cases)
├── readme_examples.rs       # README guide for --json: its JSON and shell examples (+ #[ignore] root: every branch), all codes and commands named
├── golden/json/codes.txt    # every published --json code, append only
├── golden/json/{spawn,delete,toggle,update,migrate}/ # whole documents and their logs; regenerate like golden/human
├── golden/human/            # golden files; regenerate, never edit by hand (docker/README.md)
└── support/
    ├── harmless/            # every directive that nginx::harmless accepts: the real nginx is tried with them, so a new one goes in here, too
    ├── legacy/              # nginx templates of e2sp 0.1.x / early 0.2.0, as they were; never edit
    ├── json.rs              # strict reader of the --json document
    ├── mod.rs               # root-test safety gates, shared with unit tests (crate::test_support)
    ├── spawn_env.rs         # root tests with failures: runs, cleanup guards, stubs that make each step fail offline
    └── golden.rs            # golden-file compare, masks, diff, E2SP_UPDATE_GOLDEN
docker/                      # Docker e2e stack (see docker/README.md)
```

Design and decisions of `--setup`: `docs/plans/wp-auto-setup.md`. ACME challenges
outside the sites: `docs/plans/acme-challenge-dir.md`.

### Key patterns to preserve

- **Host lock.** Every command but `list` holds it from before the first look at
  the site until its rollback is done: it runs inside `cli::locking::with_host_lock`
  (called in `main.rs`). Only checks of the host may come before it: an answer about the
  site can be stale after the wait. `HOST_LOCK_WAIT` must outlast a hanging run;
  `constants.rs` checks that at compile time.
- **Transactional rollback.** `cli::spawn::provision` records each completed
  action in a `Vec<SpawnSteps>` and returns its first error with `?`; it never
  rolls back. Only `transact` calls `utils::sites::revert_site_spawn`, at most
  once, after an error or a panic. That undoes steps in reverse (LIFO), groups
  related steps to avoid redundant cleanup, reloads Nginx if it may have loaded the
  site (`NginxReloaded`) and reports each step. A step that can leave something
  it did not record must say so (`ProvisionError::leaving`): the error's `state`
  is `rolled_back` only if that is proven (`cli::recovery`).
  New multi-step, state-mutating operations should follow the same
  track-then-revert approach.
- **Validate Nginx around every change.** Call `validate_nginx_configuration()`
  (`nginx -t`) *before* and *after* writing config, and only then
  `reload_nginx()`. On post-change failure, revert.
- **Managed-marker convention.** Generated configs embed
  `NGINX_HTTP_CONFIG_MARKER` / `NGINX_HTTPS_CONFIG_MARKER`. Commands decide
  whether they may mutate a site through `nginx::managed`
  (`SiteConfigs::inspect` / `config_file_state`, then `rename_decision` /
  `delete_decision` / `update_refusal`), never by calling
  `is_managed_by_this_tool()` directly: classification fails closed (symlink,
  non-regular, unreadable or marker-less → `Unmanaged`), so hand-written or
  third-party configs are never touched.
- **A reload is a request, not a fact.** `nginx -s reload` exits 0 also if Nginx keeps its
  old configuration. Before anything relies on the new one for good (a registration of
  acme.sh moves out of the site), call `nginx::reload_proof::reload_nginx_proven()`.
- **No success without a reload.** A command that finds nothing to change
  reloads Nginx quietly (`cli::catch_up`) before it reports success: an earlier
  run may have been killed before its reload.
- **Activate/deactivate by rename.** `.conf` ⇄ `.conf.deactivated`; no file
  contents change; `list` derives the state from the extension.
- **A new WordPress is closed until `--setup` has installed it** (`utils::wp_guard`):
  nothing of WordPress may be on the disk before `close_new_site` **and**
  `guard_probe::wait_until_closed` (PHP can still run the open file of a deleted site of
  that name), and only `RunStep::open_site`, right after the first step of the plan, opens
  it. Never close a site that was open. An installed WordPress on a closed site is
  completed only if it has no user but the expected administrator, without a trace of use.
- **Template substitution.** `NginxConfig::generate_config` fills the
  `!{{…}}!` placeholders. Add new placeholders in both the template asset and
  the generator together.
- **Root DB access via Unix socket.** `utils::db` connects as `root` over the
  MySQL socket (no password) — this is why the tool must run under sudo.
- **Print only through `out!`, `out_part!` and `err!`** (`utils::term`), never
  `println!`/`eprintln!` (denied outside tests): those panic when the reader is
  gone, which skips the rollback.

## Core Principles

### Code Quality Standards

- **Production Bar**: Every change ships production-ready — clear, clean,
  stable, safe, secure, and robust, following best practices, properly tested
  and documented. Keep logic separate from I/O and side effects so most code is
  unit-testable (as the helpers in `utils`/`nginx` already are).
- **SOLID**: Write clean, single-responsibility code that's easy to test and
  maintain.
- **DRY**: Extract reusable logic into dedicated functions; reuse existing
  helpers in `utils`/`nginx` rather than re-implementing filesystem, DB, or
  Nginx operations.
- **KISS**: Prefer simple, clear solutions over complex abstractions.
- **Early Returns**: Use guard clauses and bail out early instead of nested
  conditionals.
- **Type Safety**: Use strict types throughout; model states with enums
  (`NginxProtocol`, `SpawnSteps`) and options rather than booleans/strings where
  it clarifies intent.
- **Documentation**: Every public function, method, struct, enum, and constant
  MUST be documented with `///` doc comments covering purpose, arguments,
  returns, errors, and — where relevant — panics and examples. This matches the
  existing house style.
- **Error Handling** (see the layered rules below): avoid `panic!`, `unwrap`,
  and `expect` in helper/library code; model and propagate errors with `Result`
  / `Option`.
- **Testing**: Write comprehensive unit and integration tests for all new
  features and bug fixes.
- **Dependency Management**: This is a single crate — all dependencies live in
  the one root `Cargo.toml`. Keep the set minimal and current, prefer `std`
  where reasonable, and remove unused dependencies. Justify any new dependency.
- **Validation**: After finishing changes, run the full suite in a single
  execution (see [Validation](#validation-suite)).

### Error Handling (layered)

The codebase uses a deliberate two-layer strategy — follow it:

- **Helper / "library" layer** (`nginx::*`, `utils::*`):
  return `Result`/`Option` and **must not panic**. Model domain failures with
  error enums that implement `Display` + `std::error::Error` (`DbError`,
  `FileCreationError`) or `Result<_, String>` for thin system-command wrappers
  (nginx/ssl), and propagate with `?` / `map_err`. Do **not** introduce
  `unwrap`/`expect`/`panic!` here.
- **CLI / command layer** (`main.rs`, `cli::*`): this is the process's
  error boundary. Report a clear, user-facing message using the existing
  `✓`/`✗` + `colored` style and return it (`CommandError::report`; steps of
  `update`: `diag::error_line` and a `StepError` in the step's record); only `main` ends the process
  (`clippy::exit` is denied). Panics must never reach the user.
- **Existing `unwrap`/`panic!` are intentional invariants** — preserve their
  intent, don't cargo-cult more: clap guarantees a required positional arg is
  present; `generate_config(Https)` panics only on the programmer error of a
  missing `ssl_root` (covered by a `#[should_panic]` test). Encode new
  invariants as `Result` unless a violation is genuinely an unrecoverable bug.

### Code Organization Best Practices

- Keep functions short (aim < 20 lines) and single-purpose.
- Extract complex logic into private helpers with descriptive names; public
  command functions should read like a table of contents (as `spawn_site` does).
- Follow the existing module boundaries: filesystem → `utils::sites`, DB →
  `utils::db`, SSL → `utils::ssl` (acme.sh lookup → `utils::acme_bin`, its two directories of a domain → `utils::acme_dir` (never assume one), its domain conf → `utils::acme_conf`),
  root-trust rules → `utils::trust`, child processes with a time limit →
  `utils::bounded_process`, Nginx files → `nginx::utils`, running
  the nginx program → `nginx::command` (never `Command::new("nginx")` elsewhere), Nginx config
  model → `nginx::config`, managed/cross-site decisions → `nginx::{managed,conf_scan,dir_use}`,
  anything root does below `/var/www` → `utils::safe_dir` (never `chown`/`chmod`/
  open/create/remove by path there, `fs::remove_dir_all` included: any local user can
  swap an entry for a symlink, on the QA server even `/var/www/html` itself; these open
  modes are intended, never advise changing them; print no command for root on such a
  path either, see `safe_dir::is_out_of_reach`),
  input validation → `utils::validators` (download URL → `utils::download_url`), WP-CLI → `utils::wp_cli`, setup
  profiles/plan → `utils::{setup_profile,setup_config,wp_setup}` (CLI glue in
  `cli::setup`), siteurl/home → https → `utils::wp_urls` (CLI glue in
  `cli::https_urls`; HTTPS live → `nginx::https_block` + `utils::tls_probe`), any printed site/child
  output → `utils::untrusted` (secrets in it → `utils::redact`), `wp-config.php` → `utils::wp_guard`, asking PHP-FPM → `utils::fpm`, host lock → `utils::host_lock` (CLI glue in `cli::locking`), `update` step types → `cli::update_steps` (no imports from
  `cli::update`), shared config → `constants`.

### Documentation Standards

- Explain **why**, not **what**; avoid comments that restate the code.
- Keep doc comments in sync with behavior — this repo has known doc/code drift
  (e.g., a doc comment claiming a command is "not implemented" when it is). When
  you touch a function, correct any stale doc comment you find.
- Remove commented-out code before committing (there are a few dead
  commented blocks; clean them up when you're in the file).

### Project-Specific Practices

**Before creating new code:**

1. Search for an existing helper in `utils`/`nginx` that already does it.
2. Check whether a similar command flow (e.g., the SSL or WordPress sub-flows in
   `update`) can be reused or factored out.
3. Prefer refactoring/extracting over duplicating.
4. Follow the directory structure and naming of the nearest similar feature.

**Refactoring legacy code:**

- Improve incrementally when you touch old code; add tests before refactoring.
- Maintain backward-compatible CLI behavior unless a change is explicitly
  intended.

**Keep the CLI surface and docs in sync (same change as the code):** when a
subcommand, flag, default, output format, path/credential constant, or the SSL/
WordPress workflow changes, update in the same commit:

- `src/cli/args.rs` (help text, `after_help` examples),
- `README.md` (the command table, "What gets provisioned?", for `--json` the guide
  "Use from scripts and agents": a shell example there needs a name and a test in
  `tests/readme_examples.rs`),
- the relevant `///` doc comments and any affected tests.

The **source of truth is the binary itself** — reconcile against
`e2sp <command> --help` and the code, not memory.

All new code MUST be tested and MUST NOT break existing passing tests.

## Testing

- **Unit tests** live inline in `#[cfg(test)] mod tests` next to the code they
  cover. **Integration/CLI tests** live in `tests/integration_tests.rs` and
  drive the built `e2sp` binary via `assert_cmd` + `predicates`.
- **Golden tests** (`tests/human_golden.rs`) compare the human output byte for
  byte, so a changed message fails them. Only if the change is intended,
  regenerate ([`docker/README.md`](docker/README.md#golden-output-tests)) and
  name the changed files in the commit message.
- **`--json`** (`cli::outcome`, contract in
  [`docs/plans/json-output.md`](docs/plans/json-output.md#output-contract)) is a
  public API: read every document in tests with `support/json.rs`, never remove
  or rename a field or code, and append new codes to
  `tests/golden/json/codes.txt` (a removed line there passes the tests: refuse it
  in review). Free text goes in only as `SafeText`. A password goes only into
  `UserReport::password`, never into a log, message or warning (`Secret` has no
  `Serialize`). Something the run goes on without is a warning: `diag::warn`.
- Tests that require **root**, a live **Nginx**/**MySQL**, **network** (the
  WordPress download), **WP-CLI** or **acme.sh** are marked `#[ignore]`. Preserve
  this convention: pure logic must be unit-testable without root or system
  services; non-ignored tests never mutate system state, even as root.
- Prefer `tempfile::TempDir` for filesystem tests; never write test artifacts
  into real system paths.
- **Docker e2e stack** ([`docker/README.md`](docker/README.md)): throwaway
  nginx + PHP-FPM 8.1/8.3/8.5 + MariaDB (or MySQL 8.4) + WP-CLI container that
  runs every `#[ignore]` test as root (`e2sp-e2e-run-tests`, `--test-threads=1`); required
  CI jobs `e2e / E2E (nginx)` (MariaDB), `e2e / E2E (nginx-mysql)` and
  `e2e / E2E (nginx-pebble)` (`.github/workflows/e2e.yml`: in the `CI` gate, and
  run before every release). The last one runs the acme.sh tests with the real
  acme.sh against Pebble (image `ACME=pebble`, runner `--acme pebble`): run it
  when you touch `utils::ssl` or `utils::acme_bin`. The database jobs split the
  tests over 4 containers (`docker/run-shards.sh`, also usable locally); it fails
  if any test ran in none, and new tests or binaries need no change there.
  Use it for root tests by default; they must pass on both databases (run both
  when you touch `utils::db`).
- **Root-test rules** (`tests/support/mod.rs`): every root test starts with
  `let _root = root_test_lock();` (a meta-test enforces it for
  every file in `tests/`), uses dedicated names (`*.e2sp.test` sites
  checked absent first, unique `wp_test_*` DBs) and cleans up via drop
  guards. Tests that make e2sp `--issue` must call
  `fake_acme_or_skip` (real acme.sh → `SKIPPED`), `fake_or_pebble_acme_or_skip`
  (must pass with both) or `pebble_acme_or_skip` (only the real one can prove
  it; list the last two kinds in `docker/common/pebble/tests.txt`); tests that write host-global
  files (e.g. `/etc/e2sp/config.toml`) must call `e2e_image_or_skip`.
  Any file a test writes and then executes directly (stubs, shims) is created with
  `write_executable` (shims on `PATH`: `urls_path_shim`), never `fs::write`: a
  concurrent fork makes running it fail with "Text file busy".
  A test that changes a config and expects nginx *not* to load it calls
  `wait_for_pending_reloads` first (`interrupt_when` does): nginx may still have
  to carry out the last reload of the command before, and loads what is on the
  disk by then. That the site is served does not prove that this is over.
  `E2SP_E2E=1` (set in the image) turns those skips into failures. Running root tests on a disposable
  QA VM: README "Development".

## Validation Suite

After finishing all changes, run the full validation suite in a single
execution:

```bash
echo -e "\n=== CARGO FMT ==="; cargo fmt --check; \
echo -e "\n=== CARGO CLIPPY ==="; cargo clippy --all-targets --all-features --locked -- -D warnings; \
echo -e "\n=== CARGO TEST ==="; cargo test --locked; \
echo -e "\n=== CARGO DOC ==="; RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
```

Same flags as CI (`--locked`, rustdoc warnings are errors). After adding a
dependency, run once without `--locked` to update `Cargo.lock`.

### Current baseline (verified green)

As of this commit (rustc 1.100.1, edition 2024) the suite above is clean with
**zero warnings**. `cargo test --locked`: 1656 unit + 76 integration + 38 golden + 244 JSON + 27 README + 18 closed-site + 18 migrate-acme + 33 e2e-shard
pass; 422 are `#[ignore]`d (58 unit + 164 integration + 33 golden + 122 JSON + 7 README + 16 closed-site + 22 migrate-acme: root / Nginx / MySQL / WP-CLI /
network / acme.sh), all green in the Docker e2e stack on both databases (the 24
`test_pebble_*` ones in its Pebble leg, skipped elsewhere).
**Keep it green — do not introduce new fmt/clippy violations, test failures, or
rustdoc warnings.**

Notes for keeping docs warning-free:

- Link items by full path — `` [`crate::utils::db::create_wordpress_database`] ``.
  Plain `` [`some_fn`] `` only resolves inside the defining module, and before Rust
  1.101 not even there in the `//!` docs of a file whose `mod` line has `///` docs.
  Never write `` [`some_fn`](crate::…::some_fn) `` instead: Rust 1.101 refuses it in
  such `//!` docs as redundant, without a file or line.
- rustdoc **cannot** link a private item from another module (e.g.
  `cli::update::ssl::update_with_ssl`). Link the public entry point and mention the
  helper in a plain code span instead.
- Wrap bare URLs in angle brackets: `<https://example.com>`.

## Local Development & Testing

- Build locally with `cargo build`; the release binary is installed to
  `/usr/local/bin/e2sp` (see `README.md`).
- Running `e2sp` for real requires **root** plus a configured Nginx + MySQL
  stack, (for SSL) `acme.sh` installed as root (on root's `PATH`, or the
  installer's trusted `/root/.acme.sh/acme.sh`), and (for `--setup`) the
  WP-CLI phar + `php<X.Y>-cli`/`-mysql`. Do this only on a disposable/QA VM, or in the Docker e2e image
  (`docker run --rm -it …`, see `docker/README.md`).
- **Never run destructive commands (`delete`, and `spawn`/`update` that mutate
  real state) against a production or shared server.** There are no test doubles
  for Nginx/MySQL — non-ignored tests are the pure-logic + privilege-error
  checks; system-touching tests are `#[ignore]`d and run in the Docker e2e
  stack (see [Testing](#testing)).
- When not root, commands exit early with an "ELEVATED PRIVILEGES REQUIRED"
  message — the integration tests assert this path, so it must keep working.

## Reference Documentation

- [Rust Book](https://doc.rust-lang.org/book/)
- [Clap](https://docs.rs/clap/latest/clap/)
- [acme.sh](https://github.com/acmesh-official/acme.sh)
- Internal QA LNMP runbook (Notion): "LNMP WordPress site on Nginx"
