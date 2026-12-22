# Plan: machine-readable output (`--json`)

**Status (2026-12-22):** proposal, nothing implemented. Line numbers refer to commit `453328e`.

## TLDR

- `e2sp <command> --json` prints **exactly one JSON document on stdout**. The usual human text goes to stderr as a live log. Without the flag, output stays byte-identical.
- The document says whether the run worked (`ok`), what was created (`result`: URL, docroot, PHP, SSL, database, WordPress login), why it failed (`error.code`, stable) and what is left on the server (`error.state`: `unchanged`, `rolled_back` or `partial`).
- Exit codes stay as they are: 0 success, 1 failure, 2 usage error.
- `--json` first swaps file descriptors, so every existing `println!` and every child process writes to stderr. No print call has to be rewritten to keep stdout clean. The real work is replacing 37 `process::exit` calls with returned errors, one command at a time.
- A generated admin password is included in the JSON, because it exists nowhere else. Passwords from the config file are not.
- Automations will run spawns in parallel, and e2sp has no lock today. A separate phase adds one lock per host.
- Order: golden tests, core + `list`, `spawn`, lock, `activate`/`deactivate`/`delete`, `update`, wrap-up.

## Open decisions

| # | Question | Recommended default |
|---|---|---|
| Q1 | Put the **generated** admin password in the JSON by default? | **Yes.** It is shown once and never stored, so leaving it out loses it. Human mode prints it too. README explains how to keep it out of CI logs. |
| Q2 | Put a password that came from `/etc/e2sp/config.toml` in the JSON? | **No** (`null` + `"password_source": "profile"`), the same rule as human output. Whoever wrote the profile knows it. |
| Q3 | When another e2sp run is active, wait or fail? | **Wait up to 30 min, then fail with `busy`.** Applies with and without `--json`; the only visible change is one stderr line while waiting. |
| Q4 | Fix two existing problems found while planning (see [Found while planning](#found-while-planning))? | **Yes, as separate small changes** before or after this plan. They change human-mode behaviour, so they do not belong here. |

## Decisions

| # | Decision | Why |
|---|---|---|
| D1 | Flag `--json`, added to each subcommand by one shared `json_arg()`. Not `--format json`, not an env var. | [clig.dev](https://clig.dev): "Display output as formatted JSON if `--json` is passed"; `npm` does the same. `docker ps --format json` and `systemctl --output=json` use a value because they offer several formats; e2sp has two. An env var would silently change output for scripts that parse text. |
| D2 | Accepted **after** the subcommand only (`e2sp list --json`), not clap-global. | A command that does not support it yet answers with a usage error (exit 2) instead of silently printing text. |
| D3 | One document, written at the end, compact, one line, trailing newline. No progress events (NDJSON). | YAGNI: stderr already gives a live log. `terraform -json` streams because its consumers draw progress. A separate flag can add it later. |
| D4 | Human text stays on stderr in JSON mode, colours forced off. | It is the debugging log. The admin password is never written there in JSON mode. |
| D5 | Exit codes unchanged; the cause is in `error.code`. | Existing scripts rely on 0/1/2. |
| D6 | The DB password is not in the JSON; name and user are. | It is a constant already in `wp-config.php`. |
| D7 | `serde_json`, not hand-written JSON. | Escaping nginx/WP-CLI output by hand is error-prone. It is already in `Cargo.lock` (1.0.157, via `mysql` → `mysql_common`), so nothing new is downloaded. |

## Current state

**Prints and exits** (non-test code, counted by line):

| File | stdout | stderr | `process::exit` |
|---|---|---|---|
| `src/main.rs` | 28 (privilege error, `print_privilege_error` :557) | 5 | 5 (:163, 193, 254, 382, 430) |
| `src/cli/commands.rs` | 71 | 109 | 30 |
| `src/cli/setup.rs` | 4 | 3 | 1 (`exit_with_lines` :324) |
| `src/cli/setup/update.rs` | 0 | 4 | 0 (exits through `exit_with_lines` :93) |
| `src/utils/sites.rs` | 5 | 4 | 1 (`revert_site_spawn` :213) |
| `src/utils/ssl.rs` | 24 | 4 | 0 |
| `src/utils/db.rs` | 2 | 3 | 0 |
| `src/nginx/utils.rs` | 2 | 0 | 0 |
| `src/utils/wp_setup.rs` | 1 (:430) | 0 | 0 |
| **Total** | **137** | **132** | **37** |

Facts that shape the design:

- The not-root error goes to **stdout**, exit 1 (run as non-root: 1334 bytes on stdout, 0 on stderr). It stays there in human mode.
- `reload_nginx` (`src/nginx/utils.rs:577`) uses `.status()`, so nginx inherits e2sp's stdout. Replacing `println!` alone would not keep stdout clean.
- `revert_site_spawn` never returns, and its 16 call sites rely on that: the code after them assumes success. Making it return without a `return` at every call site would **continue a spawn after its rollback**.
- Failures inside `update` steps are printed where they happen and returned as `Err(())` or `StepFailure`; the text is lost to the caller.
- **No prompts:** nothing reads stdin. Bounded children get `/dev/null` or a pipe (`bounded_process.rs:251`), `Command::output()` does not inherit stdin, and `nginx -s reload` does not read it. Only `sudo` can ask for a password; automations use `sudo -n`.
- **No lock** between two e2sp runs (see [J3](#j3-host-lock)).
- SIGINT/SIGTERM/SIGHUP end the process without output or rollback.

## Output contract

### Envelope

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | `1` |
| `e2sp_version` | string | `CARGO_PKG_VERSION` |
| `command` | string or null | Subcommand; `null` when the command line did not parse |
| `ok` | bool | `true` exactly when the exit code is 0 |
| `result` | object or null | Per command. May be set when `ok` is false (`delete`, `update`) |
| `error` | object or null | Set exactly when `ok` is false |
| `warnings` | array | `{code, message}`; the run went on |

`error` fields: `code` (stable), `message` (one line, human, may change), `details` (string array: the remaining printed lines), `state`, and `rollback` (`null`, or `[{step, ok, message}]` in execution order).

`error.state` tells an automation what to do next:

| Value | Meaning | Next step |
|---|---|---|
| `unchanged` | Refused before any change | Fix the cause, run again |
| `rolled_back` | Changes were made and all undone | Fix the cause, run again |
| `partial` | Something is left, or e2sp cannot prove otherwise | Read `details` and `rollback`; `e2sp delete <site> --force --json` cleans up a failed spawn |

### Situations

| Situation | stdout | Exit |
|---|---|---|
| Success, or nothing to do | document, `ok: true` | 0 |
| Refusal, failure, not root, internal limit reached | document, `ok: false` | 1 |
| Usage error with `--json` on the command line | document, `error.code: "usage"`, `state: "unchanged"` | 2 |
| `--help` / `--version`, with or without `--json` | human text | 0 |
| Signal (Ctrl-C, consumer timeout) | **empty**, no rollback | killed by the signal (`128+N` in a shell) |
| `sudo` refuses, or an e2sp without `--json` | empty | 1 or 2 |
| The document cannot be written (closed pipe, full disk) | empty or cut; reason on stderr, without the password | 1 |

Consumers treat empty or unparsable stdout as "outcome unknown": run `list --json`, then `delete --force --json` if needed.

### Results

**`spawn`:**

```json
{
  "schema_version": 1,
  "e2sp_version": "0.3.0",
  "command": "spawn",
  "ok": true,
  "result": {
    "site": "shop.example.com",
    "url": "https://shop.example.com",
    "docroot": "/var/www/html/shop.example.com",
    "nginx_config": "/etc/nginx/conf.d/shop.example.com.conf",
    "php_version": "8.5",
    "ssl": true,
    "wordpress": {
      "installed": true,
      "database": {"name": "wp_shop_example_com", "user": "wordpress", "host": "localhost"},
      "admin": {
        "login_url": "https://shop.example.com/wp-admin",
        "user": "test",
        "email": "admin@shop.example.com",
        "password": "EXAMPLEexample0123456789",
        "password_source": "generated"
      },
      "profile": "default"
    }
  },
  "error": null,
  "warnings": []
}
```

- `--no-wp`: `wordpress` is `null`.
- WordPress without `--setup`: `installed: false`, `admin: null`, `profile: null`.
- Password from a profile: `password: null`, `password_source: "profile"`.

**Failure with rollback** (`spawn --ssl`, certificate refused):

```json
{
  "schema_version": 1,
  "e2sp_version": "0.3.0",
  "command": "spawn",
  "ok": false,
  "result": null,
  "error": {
    "code": "ssl_failed",
    "message": "SSL generation failed: Domain verification failed for 'shop.example.com'.",
    "details": ["Please ensure:", "• The domain is pointing to this server's IP", "…"],
    "state": "rolled_back",
    "rollback": [
      {"step": "acme_registration", "ok": true, "message": null},
      {"step": "ssl_directory", "ok": true, "message": null},
      {"step": "site_directory", "ok": true, "message": null},
      {"step": "nginx_config", "ok": true, "message": null}
    ]
  },
  "warnings": []
}
```

**Partial setup failure.** `spawn --setup` rolls everything back, so it looks like the example above with `wordpress_setup_failed`. `update --setup` does not roll back; if a step after `core install` fails, WordPress is installed and **the password is in a document with `ok: false`**:

```json
{
  "schema_version": 1,
  "e2sp_version": "0.3.0",
  "command": "update",
  "ok": false,
  "result": {
    "site": "shop.example.com",
    "url": "http://shop.example.com",
    "php_version": "8.5",
    "ssl": false,
    "steps": [
      {"step": "wordpress", "status": "changed", "messages": []},
      {"step": "setup", "status": "failed", "messages": ["WordPress setup step 'set permalink structure' failed: timed out"]}
    ],
    "wordpress": {
      "installed": true,
      "database": {"name": "wp_shop_example_com", "user": "wordpress", "host": "localhost"},
      "admin": {
        "login_url": "http://shop.example.com/wp-admin",
        "user": "test",
        "email": "admin@shop.example.com",
        "password": "EXAMPLEexample0123456789",
        "password_source": "generated"
      },
      "profile": "default"
    }
  },
  "error": {
    "code": "wordpress_setup_failed",
    "message": "WordPress setup step 'set permalink structure' failed: timed out",
    "details": ["These setup steps did not complete; finish them by hand:", "# set permalink structure", "cd / && sudo …"],
    "state": "partial",
    "rollback": null
  },
  "warnings": []
}
```

**Other commands** (`result` only):

| Command | `result` |
|---|---|
| `list` | `{"sites": [{"name", "active", "managed", "symlink", "ssl", "wordpress", "php_version"}]}`, sorted by name. `ssl`, `wordpress` and `php_version` are `null` for unmanaged sites (not inspected); `php_version` is also `null` when undetectable. No counts: consumers can derive them. |
| `activate`, `deactivate` | `{"site", "exists", "active", "changed"}`. An unknown site exits 0 today and still does: `exists: false`, `active: null`, `changed: false`. |
| `delete` | `{"site", "existed", "steps": [{"step", "status", "message"}]}`; `status`: `removed`, `skipped`, `failed`. |
| `update` | As above; `status`: `changed`, `unchanged`, `failed`, `skipped`. `wordpress` is `null` unless `--wp` or `--setup` ran. |

### Error codes

| Group | Codes |
|---|---|
| Before the command | `usage`, `not_root`, `busy`, `acme_unavailable`, `wp_cli_unavailable`, `config_invalid`, `profile_invalid`, `setup_preflight_failed` |
| Refusals | `invalid_site_name`, `site_exists`, `site_deactivated`, `site_not_found`, `site_not_managed`, `name_conflict`, `target_exists`, `leftovers_found`, `files_in_use`, `php_unavailable`, `php_undetectable`, `wordpress_already_installed`, `not_wordpress`, `nginx_invalid` (broken before e2sp changed anything) |
| Failures | `nginx_config_failed`, `nginx_reload_failed`, `filesystem_failed`, `ssl_failed`, `wordpress_download_failed`, `database_failed`, `wordpress_setup_failed`, `delete_incomplete`, `update_failed` |

A time limit has no code of its own: the code names the step, the message says it timed out.

### Compatibility

- Without a version bump: new fields, new error, warning and step codes, new `status` values. Consumers must ignore what they do not know.
- `schema_version` + 1: removing or renaming a field, changing its type or meaning, or changing the exit code of a situation.
- `message`, `details` and stderr are for people and can change at any time.

## Architecture

```text
main() -> ExitCode
  parse ── error + "--json" in argv ──► usage document
  --json? ──► StdoutGuard: save fd 1, point fd 1 at stderr, colours off
  run command ──► CommandResult = Result<CommandOutput, CommandError>
  human: exit code only (text already printed)   json: envelope to the saved fd
```

| Module | Content |
|---|---|
| `src/cli/outcome.rs` (new, pure) | `ErrorCode`, `SiteState`, `RollbackStep`, `CommandError`, `CommandOutput`, the report structs, envelope builder |
| `src/cli/json_output.rs` (new, I/O) | `StdoutGuard` (`take()`, `write_document()`) and the `--json` argv scan |
| `src/utils/diag.rs` (new, J2.3) | Thread-local recorder: `warn(code, text)` prints the same bytes as today and records them; `take()` drains it |

Rules:

1. **`CommandError::report(code, state, lines)`** prints `lines` to stderr at the point where today's code prints them, and returns the error holding them. Split the text on `\n` first, because nginx and acme.sh errors span several lines inside one string. `message` = first line without `✗ `, `details` = the other non-empty lines, trimmed. Mark the type `#[must_use]`.
2. **Commands return, only `main` ends the process.** Until every command is converted, unconverted callers of shared helpers use a shim `or_exit(result)`; J6 deletes it.
3. **Secrets:** `Secret` (`setup_profile.rs`) must not implement `Serialize`. One struct, `AdminJson`, calls `expose()`, and only when `password_generated()`.
4. The login summary is printed by the human path only.

**Checked with a prototype** (clap 4.x, nix 0.32, serde_json 1.0.157): after saving stdout with `as_fd().try_clone_to_owned()` and calling `nix::unistd::dup2_stdout(stderr)`, `println!`, an unflushed `print!` and a child's stdout all landed on stderr and only the JSON on stdout; the child did not inherit the saved descriptor, so a lingering child cannot keep the consumer's pipe open.

Rejected: a `Reporter` trait passed everywhere (touches 269 print lines and most signatures, and does not cover child processes); capturing text and parsing it (fragile).

## Stack

Rust 2024, MSRV 1.100. `serde` 1.0.230 (present), `serde_json` 1.0.157 (new direct dependency; latest stable on crates.io on 2026-12-22), `nix` 0.32 and `colored` 3 (present), `std::fs::File::try_lock` (no crate). Tests: `assert_cmd`, `tempfile`, the Docker e2e stack.

## Phases

| Phase | Goal | Depends | Parallel with | Effort | Difficulty |
|---|---|---|---|---|---|
| J0 | Golden tests for human output | none | none | S | Easy |
| J1 | JSON core + `list --json` | J0 | none | M | Medium |
| J2.1 | Preflight checks return errors | J1 | none | S | Easy |
| J2.2 | `spawn` returns errors, one rollback call | J2.1 | none | M | Hard |
| J2.3 | `spawn --json` | J2.2 | none | M | Medium |
| J3 | Host lock | J1 | J4.1, J4.2 | S | Medium |
| J4.1 | `activate`/`deactivate --json` | J2.3 | J3 | S | Easy |
| J4.2 | `delete --json` | J4.1 | J3 | S | Medium |
| J5.1 | `update` returns errors | J4.2, `update --ssl` https work merged | none | M | Hard |
| J5.2 | `update --json` | J5.1 | none | M | Medium |
| J6 | Wrap-up: lint, consumer guide | J3, J5.2 | none | S | Easy |

`spawn --json` is usable after J2.3. Tell users to run spawns in parallel only after J3.

Every phase: validation suite green, Docker e2e green, J0 golden files **unchanged**, `args.rs` help, README and CLAUDE.md in sync.

### J0: Golden tests for human output

**Goal:** any later change to human text fails a test.

- Store expected stdout and stderr separately in `tests/golden/human/<case>.{stdout,stderr}`, compared in full.
- Non-root cases (normal tests): the not-root error for `list`; usage errors for no arguments, an unknown command and a missing site name. The not-root text contains the binary's path: replace it with `<E2SP>`.
- Root cases (`#[ignore]`, Docker): `spawn --no-wp`, `spawn --setup`, `spawn --ssl` with `E2SP_FAKE_ACME_FAIL=issue` (rollback), `list`, `deactivate` + a second `deactivate`, `activate`, `update --php`, `update --wp`, `delete`, `delete` of an unknown name.
- Replace varying parts with placeholders: password, versions. `list` shows every site in the container: compare only this test's lines.
- Follow the root-test rules in CLAUDE.md (lock, `*.e2sp.test` names, cleanup guards). Do not match server error texts: the MySQL 8 leg runs the same tests.

**Done when:** all cases pass, and changing one printed character makes a test fail.

### J1: JSON core + `list --json`

**Goal:** the whole path works for the simplest command.

1. Add `serde_json` to `Cargo.toml`. Create `outcome.rs` and `json_output.rs`; add only the error codes this phase uses.
2. `main() -> ExitCode`. Parse with `try_get_matches()`. On `Err(e)`: if `e.use_stderr()` and argv contains `--json` before any `--`, print the human text to stderr and write the `usage` document; else `e.print()`. Return `e.exit_code()`. Help and version have `use_stderr() == false`.
3. In JSON mode call `StdoutGuard::take()` **before anything prints**, then `colored::control::set_override(false)`. If `take()` fails, print the reason to stderr and exit 1 before doing anything.
4. `require_elevated_privileges` returns `Err(not_root)`; the banner text is unchanged.
5. Split `list_sites` (`commands.rs:2917`) into `collect_sites() -> Result<…>` and printing. Map `SiteInfo` to the JSON struct; unmanaged sites get `null`, not `false`.
6. Write the document with one `write_all`. On error: reason to stderr, exit 1.

**Edge cases:** missing `conf.d` directory → `sites: []` + warning `conf_dir_missing`, exit 0 as today. Control characters and ANSI codes in messages are escaped by `serde_json`.

**Tests:** envelope unit tests, including `ok` ⇔ exit 0; golden JSON per `list` case; as non-root `list --json` gives one parsable document on stdout with `not_root`; `list --json --bogus` gives `usage`, exit 2; `delete x --json` is a usage error for now; `list --json >/dev/full` exits 1; root e2e with managed, unmanaged, symlinked and deactivated sites.

**Done when:** `sudo e2sp list --json | jq .` works in Docker.

### J2.1: Preflight checks return errors

**Goal:** the checks before a command return `CommandError`. No visible change.

- `main.rs`: `require_acme_sh`, `require_wp_cli`, `require_config`, `require_setup_profile` and their callers return `Result`. All have `state: unchanged`.
- `setup.rs`: `prepare_setup` returns `Result`; `exit_with_lines` goes away. `prepare_update_setup` uses `or_exit` until J5.1.
- Keep the check order: root, acme.sh, WP-CLI, config, profile.

**Done when:** no `process::exit` is left in `main.rs` or `setup.rs` (except the shim).

### J2.2: `spawn` returns errors, one rollback call

**Goal:** `spawn_site` returns `Result`, and rollback happens in exactly one place. No visible change.

1. Split `spawn_site` (`commands.rs:322`):
   - `check_spawn(...) -> Result<SpawnPlan, CommandError>`: everything before "Phase 2". Nothing to undo.
   - `provision(plan, &mut steps) -> Result<…, CommandError>`: creates things, pushes to `steps`, uses `?`. **Never calls the rollback.**
   - `spawn_site`: runs both; if `provision` fails, calls the rollback once and attaches its report.
2. `revert_site_spawn` returns `Vec<RollbackStep>` instead of exiting. Remove all 16 call sites; the only remaining one is in `spawn_site`.
3. If `steps` is empty (creating the first config file failed, :394), skip the rollback and its message, as today.
4. `refuse()` and the `exit_on_*` / `exit_unless_*` helpers become `check_*` functions returning `Result`; `update` and `delete` call them through `or_exit`.
5. Compute `state` after a rollback. It is `rolled_back` only if every rollback step succeeded **and** the config file, site directory and SSL directory are gone (`symlink_metadata`) **and** no database may be left. These cases are `partial`:
   - `DbError::IoTimeout` from `CREATE DATABASE`: the database may exist (`db.rs:636`).
   - `undo_create` could not drop the database (`db.rs:699`): it needs a way to tell the caller, e.g. a flag next to the error.
   - `create_directory_if_not_exists` made the directory but `chmod` failed (`sites.rs:1183`), or the removal at `commands.rs:410` failed: the step was never recorded.
   - `create_nginx_file` created the file but writing failed (`nginx/utils.rs:248`).

**Tests:** unit tests for the state decision (pure function of the facts above) and for the empty-steps case. Existing rollback e2e tests must pass unmodified.

**Done when:** `sites.rs` and the spawn path have no `process::exit`, and J0 golden files are unchanged.

### J2.3: `spawn --json`

**Goal:** the main use case.

1. Add `utils/diag.rs`. Use `warn` for: PHP CLI fallback (`setup.rs:267`), failed `REVOKE` (`db.rs:848`), acme.sh rollback failure (`ssl.rs:1267`) and unusual config content (`nginx/utils.rs:203`, `:335`). Each prints to the same stream with the same bytes as today. Two failures are ignored silently today (SSL directory ownership :494, `index.html` creation :557): record them without printing.
2. Build `SpawnReport` from `NginxConfig`, the database name and `PreparedSetup`. The URL is `https` exactly when `--ssl` was used.
3. Print the login summary only in human mode. In JSON mode print `Login: see the JSON result` to stderr.
4. Add `json_arg()` to `spawn`, plus help text, README section and a `jq` example.

**Tests:**
- Golden JSON: static, WordPress, `--setup`, `--setup --ssl`, profile password.
- Unit: a profile password never appears in the serialized document; `Debug` of the report shows `***`.
- Root e2e: `spawn --setup --json` → log in with the returned password (`wp user check-password`); the password is **not** on stderr. Failed SSL (`issue`, `install`) → `rolled_back` and nothing left. Failed setup → `wordpress_setup_failed`, `rolled_back`. Name taken → `site_exists`, `unchanged`. SIGINT during the fake's `hang` → empty stdout, killed by the signal.

**Done when:** the examples above match real output.

### J3: Host lock

**Goal:** two e2sp runs on one host cannot break each other.

What can go wrong today:

| Case | Effect |
|---|---|
| Two different sites | `nginx -t` checks **all** of `conf.d`. While run A writes its config (`create_nginx_file` and `append_to_nginx_file` write in place), run B can read a half-written file, fail, and roll back a healthy site. |
| Same site twice | `create_new` lets only one run create the config, and the loser stops before creating anything. Safe. |
| `a.b` and `a-b` (same database name) | Both can pass the name check; the second fails when creating the database and rolls back. Safe, but late and confusing. |
| `delete` during `spawn` or `update` of the same site | Can remove files in use; not protected. |
| Two reloads close together | Harmless: nginx loads the latest files. |
| Shared acme.sh and WP-CLI state | Not verified. |

Design:

- `src/utils/host_lock.rs`: open `/run/e2sp.lock` (constant, mode 0600; only root can write to `/run`), then `File::try_lock()` every 500 ms for up to 30 min. Print `Waiting for another e2sp run to finish...` once, to stderr. On expiry: `busy`, `unchanged`.
- `main` takes it for every command except `list`, after the preflight checks and before the command function. Hold it until the process ends.
- The kernel releases it if e2sp dies, so there is no stale lock. Rust opens files close-on-exec, so children do not keep it (checked with a running child).
- Do not delete the file: removing a lock file that others wait on breaks the lock.

Cost: parallel spawns run one after the other. Finer locks are possible but much harder to get right.

**Tests:** unit with a temp file (free, held, released, expired with a short limit); root e2e: two parallel `spawn --no-wp --json` both succeed; `list` works while the lock is held.

**Done when:** ten parallel spawns of different sites all succeed in Docker.

### J4.1: `activate` / `deactivate --json`

- `toggle_site_config` (`commands.rs:1361`) returns `Changed` or `NothingToDo` instead of `exit(0)`.
- **Edge case:** the rename worked but the reload failed → `nginx_reload_failed`, `state: partial`, `result.changed: true`.

**Done when:** golden JSON covers changed, already in that state, unknown site, unmanaged and both files present.

### J4.2: `delete --json`

- `report_delete_step` (`commands.rs:1038`) also returns the step entry. Step codes: `site_directory`, `nginx_config`, `acme_registration`, `ssl_directory`, `database`.
- Nothing to delete → `ok: true`, `existed: false`, exit 0.
- A failed step → `delete_incomplete`, `partial`, `result.steps` filled. nginx invalid afterwards → `nginx_config_failed`, `partial`, steps still filled.
- Leftovers without `--force` → `leftovers_found`, one per entry in `details`.

**Done when:** golden JSON covers these cases, and an e2e test deletes a site with a failing step.

### J5.1: `update` returns errors

**Goal:** no `process::exit` left in `commands.rs`, no visible change. Start after the `update --ssl` https change is merged: it adds a step to the same functions.

- Convert the checks in `update_site` (`commands.rs:1855`) and its helpers; `exit_with_update_status` returns.
- Step functions keep returning `StepFailure`. Their `eprintln!` calls go through `diag::error_line` (same bytes), and `run_update_steps` drains the recorder after each step to get that step's `messages`.
- Keep the order of steps, the PHP-failure rule for SSL and the exit code calculation.
- Remove `or_exit`.

### J5.2: `update --json`

- Step codes: `php`, `wordpress`, `ssl`, `setup`, plus one for the new https switch, named after what that work ships.
- `error.code`: the specific code if exactly one step failed (`ssl_failed`, …), otherwise `update_failed`. `state`: `unchanged` only if no step changed anything and nothing was left behind; a failed step that installed files is `partial`.
- `AlreadyPresent` counts as failed, as today (exit 1).
- **Password:** `installed_login_lines` (`setup/update.rs:304`) prints it to stderr after a failed step. In JSON mode leave those lines out and put the login in `result.wordpress.admin`.
- No options given → `ok: true`, `steps: []`, exit 0.

**Done when:** the partial-setup example matches an e2e run, and a test proves the password is not on stderr.

### J6: Wrap-up

- `[lints.clippy] exit = "deny"` in `Cargo.toml` (checked: it reports every `process::exit` outside `main`; CI already runs clippy). This stops new code from skipping the document.
- One test runs every subcommand with `--json` as non-root and requires one parsable document. It reads the subcommand list from `build_cli()`, so a new command without `--json` fails it.
- README "Use from scripts and agents": contract, codes, the rules below, and:

```bash
umask 077
if sudo -n e2sp spawn "$site" --setup --json >result.json 2>e2sp.log; then
  jq -r '.result | .url, .wordpress.admin.user' result.json
else
  jq -r '.error | "\(.code) (\(.state)): \(.message)"' result.json
fi
```

Rules for consumers: check the exit code, then `ok`; do not merge stderr into stdout (`2>&1`, `ssh -t`); keep reading stderr or send it to a file; do not kill a running spawn, since there is no rollback on signals; read `result` even when `ok` is false; in GitHub Actions mask the password (`::add-mask::`) before printing anything.

**Done when:** the README example runs as written in Docker.

## Risks

| Risk | Mitigation |
|---|---|
| A spawn continues after its rollback (J2.2) | `provision` never rolls back, only `spawn_site` does; `#[must_use]` errors; e2e rollback tests |
| Human output changes by accident | J0 first; golden files must not change in any later phase |
| Password ends up in CI logs | Only on stdout, never on stderr; README shows a 0600 file and masking; Q1 lets you decide otherwise |
| `rolled_back` reported while something is left | State is derived from checks after the rollback; anything uncertain is `partial` |
| Consumer closes stderr early: `eprintln!` panics (exit 101), possibly mid-spawn, without rollback | Documented rule; proper fix in [Found while planning](#found-while-planning) |
| The lock makes parallel runs slow or `busy` | 30 min limit, clear message, `state: unchanged` so a retry is safe |
| Merge conflicts with parallel work | `update --ssl` https: J5 waits for it. MySQL 8 leg: tests do not match server texts. Real-ACME leg: JSON SSL tests use the fake through `fake_acme_or_skip` |
| The schema turns out wrong | `schema_version`; additive changes are free; `list` and `spawn` ship first |

## Found while planning

Both exist today, independent of JSON:

1. **A closed output pipe crashes e2sp.** `e2sp list | true` and `e2sp list >/dev/full` panic with exit 101 (reproduced as non-root on the not-root message). By the same mechanism, `e2sp spawn x | head -1` can die mid-spawn and leave a half-created site.
2. **A rolled-back spawn does not reload nginx** (`sites.rs:171`, from reading the code, not reproduced). If it fails after the first reload (:432), nginx keeps the removed site in memory until the next reload. In the JSON, `rolled_back` refers to files, database and certificate registration.

## Out of scope

Progress events, a JSON Schema file, JSON input, a `status <site>` command, rollback on signals, running without root.
