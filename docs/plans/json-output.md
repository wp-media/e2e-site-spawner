# Plan: machine-readable output (`--json`)

**Status (2026-12-22):** audited, approved for implementation. Shipped: J0.1-J0.6, J1.1-J1.3, J2.1, J2.2, J3, J4.1, J4.2, J5.1-J5.3. Line numbers refer to commit `453328e`; other work shifts them, so search by function name.

## TLDR

- `e2sp <command> --json` prints **exactly one JSON document on stdout**. Human text goes to stderr as a live log. Without the flag, stdout and stderr keep today's text.
- The document says whether the run worked (`ok`), what exists now (`result`, including every WordPress user **with password**), why it failed (`error.code`), what is left behind (`error.state`) and the exact commands that finish or undo it (`error.recovery`).
- Exit codes stay 0 success, 1 failure, 2 usage error. New, in JSON mode only: 3, the document could not be written.
- `--json` swaps file descriptors first, so every print and every child process writes to stderr. The real work is replacing 37 `process::exit` calls with returned errors, one command at a time.
- Small fixes come first (J0.x): partial files after failed writes, no nginx reload after a rollback, crash on a closed pipe, no time limit on nginx, late refusals. They help human mode too.
- One lock per host makes overlapping runs wait, up to 2400 s by default, adjustable with `--wait <SECONDS>`.

## Decisions

User decisions are marked **(user)** and are final.

| # | Decision | Why |
|---|---|---|
| D1 | Flag `--json`, added per subcommand by one shared `json_arg()`, accepted after the subcommand. Not `--format json`, not an env var, not clap-global. | [clig.dev](https://clig.dev): "Display output as formatted JSON if `--json` is passed"; `npm` does the same. A command without support answers with a usage error instead of silently printing text. |
| D2 | One compact document at the end, one line plus newline. No progress events. | stderr is the live log. A separate flag can add events later. |
| D3 | **(user)** Generated passwords are always in the document. | They are stored nowhere else. |
| D4 | **(user)** Passwords from `/etc/e2sp/config.toml` are too, marked `"password_source": "profile"`. | The calling tool does not read e2sp's config. Consequence, stated in the README: anyone who may run e2sp with sudo, and any log that stores the document, gets the password. |
| D5 | **(user)** The document must be stable, clean, safe and secure to parse. | Enforced by the [contract tests](#contract-tests) from J1.1 on. |
| D6 | **(user)** Overlapping runs: a real lock plus a bounded wait. | See [J3](#j3-host-lock). |
| D7 | Users are an array. `--setup` also creates `non-admin` (contributor, own generated password): shipped (D16 in `wp-auto-setup.md`). | **(user)** wants the second user; an array takes more without a new version. |
| D8 | In JSON mode no password is written to stderr. Colours are off. | stderr usually ends up in logs. |
| D9 | The DB password is not in the document; name, user and host are. | It is a constant already in `wp-config.php`. |
| D10 | `serde_json`, not hand-written JSON. | Already in `Cargo.lock` (1.0.157, via `mysql`), so nothing new is downloaded. |
| D11 | Contract checks use strict test structs, not a JSON Schema file. | Same protection without a validator dependency. |

## Current state

| File | stdout prints | stderr prints | `process::exit` |
|---|---|---|---|
| `src/main.rs` | 28 | 5 | 5 |
| `src/cli/commands.rs` | 71 | 109 | 30 |
| `src/cli/setup.rs` | 4 | 3 | 1 |
| `src/cli/setup/update.rs` | 0 | 4 | 0 |
| `src/utils/sites.rs` | 5 | 4 | 1 |
| `src/utils/ssl.rs` | 24 | 4 | 0 |
| `src/utils/db.rs` | 2 | 3 | 0 |
| `src/nginx/utils.rs` | 2 | 0 | 0 |
| `src/utils/wp_setup.rs` | 1 | 0 | 0 |
| **Total** | **137** | **132** | **37** |

- The not-root text goes to stdout, exit 1. It stays there in human mode.
- `reload_nginx` (`nginx/utils.rs:577`) lets nginx inherit e2sp's stdout and stderr.
- `revert_site_spawn` (`sites.rs:171`) never returns, and its 16 call sites rely on that: the code after them assumes success.
- `update` steps print their errors and return `Err(())` or `StepFailure`; the text is lost to the caller.
- Nothing reads stdin, so no command prompts. Only `sudo` can: automations use `sudo -n`.
- SIGINT, SIGTERM and SIGHUP end the process without output or rollback.

## Output contract

### Envelope

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | `1` |
| `e2sp_version` | string | `CARGO_PKG_VERSION` |
| `command` | string or null | Subcommand; `null` when the command line did not parse |
| `ok` | bool | `true` exactly when the exit code is 0 |
| `result` | object or null | Per command. `null` when the run was refused before its first step, after `internal_error`, and for every failed `spawn` (its site is rolled back, or removed by `recovery`). Otherwise set, even when `ok` is false |
| `error` | object or null | `null` exactly when `ok` is true |
| `warnings` | array | `{code, path, message}`; the run went on. `path`: the file or directory concerned (also one that is missing, e.g. the `index.html` of `index_not_created`), else `null`. It is an exact value (not cleaned, any character); bytes that are not UTF-8 become `U+FFFD`, so such a path names no file |

Every field listed in this contract is always present; "no value" is `null` or `[]`.

`error`:

| Field | Type | Meaning |
|---|---|---|
| `code` | string | Stable, see [codes](#codes) |
| `message` | string | One line for people |
| `details` | string array | More lines for people |
| `state` | string | `unchanged`: this run changed nothing. `rolled_back`: it changed something, and all of it is undone. `partial`: a change remains (wanted or not), or e2sp cannot prove otherwise. **When in doubt: `partial`**. Four harmless leftovers never count: see below |
| `recovery` | string array | Shell commands, to run as root in order, that finish or undo **only what this run touched**. `[]`: nothing to run, or a person must look |
| `rollback` | array or null | `[{step, ok, message}]` in execution order; `null` when no rollback ran |

**Not counted in `state` (decided):** `unchanged` and `rolled_back` ignore exactly these four harmless leftovers:

1. the shared WP-CLI state directory (`/var/cache/e2sp/wp-cli`), which `--setup` creates on first use and nothing removes;
2. the HTTP-01 token in `<webroot>/.well-known/acme-challenge/` after an acme.sh that was killed at its time limit: public by design, and only acme.sh knows its name;
3. the settings of an acme.sh registration from before the run (install paths, reload command), which a failed `--ssl` has updated;
4. what acme.sh keeps under `/root/.acme.sh` once a failed `--ssl` (`spawn` or `update`) has unregistered the domain: `<site>_ecc/` (key, certificates, `<site>.conf.removed`; no renewals), which a later `--ssl` reuses or replaces, and its account at the CA, made on first use. Same with the real acme.sh 3.1.8.

**Invariant: e2sp's rollback and `recovery` never destroy anything this run did not create.** So a failed spawn names its exact leftovers, e.g. `rm -r /var/www/html/<site>`, and never `e2sp delete --force`: that removes everything carrying the name, including an acme.sh registration that existed before. (`delete` itself removes what the user asked for; its recovery may repeat that command.)

**Run `recovery` immediately, before any other run for this name; otherwise discard it.** Later, the same path or database name can belong to a new site.

### Text and passwords

- All free text (`message`, `details`, `messages`) goes through one type, `SafeText`: split on newlines, clean each line with the existing `utils::untrusted::clean_line` (removes whole ANSI escape sequences and control characters except tab, escapes bidi/invisible characters as `\u{…}`), trim each line and skip empty ones, cut each line at 4 KiB and the whole list at 64 KiB, ending with `[truncated]`. acme.sh, nginx and WP-CLI output is untrusted. Child output is captured up to 1 MiB per stream (`bounded_process::OUTPUT_LIMIT`), and error `Display` texts already quote it as `| ` lines, wrapped to 80 columns for the terminal (`clean_line` itself never wraps or cuts).
- Passwords and other exact values are **never** cleaned or cut: a profile password may contain a tab.
- A password appears only in a `password` field. stdout of any step with `SetupStep.stdin_secret` (admin and user passwords, but also custom options, which can be licence keys) is never shown anywhere: `--prompt` echoes the whole command with the password. e2sp drops it, and hides every secret of the run in what it quotes of WP-CLI's output.

### Situations

| Situation | stdout | Exit |
|---|---|---|
| Success, or nothing to do | document, `ok: true` | 0 |
| Refusal, failure, not root, time limit, internal panic (`internal_error`) | document, `ok: false` | 1 |
| Usage error with `--json` or `--json=…` before any `--` | document, code `usage` | 2 |
| `--help`, `--version` where clap accepts them (`e2sp --version`, `e2sp list --json --help`) | human text: the one exception to "stdout is JSON". `list --json --version` and `--json --help` are usage errors | 0 |
| Signal, `kill -9`, consumer timeout | empty or cut, no rollback | killed by the signal |
| `sudo` refuses, or an e2sp without `--json` | empty | 1 or 2 |
| The document cannot be written (reader gone, disk full), whatever the outcome | empty or cut; stderr says so and names what only the document knew: the password reset commands or `recovery` | 3 |
| stdout cannot be reserved: nothing ran | empty | 1 |
| stdout closed at start (`>&-`) | lost: Rust opens `/dev/null` instead | as the run |

**No complete document means "outcome unknown"**, except with exit 1 or 2: then nothing ran. That is why a lost document has its own exit code: `sudo` refusing gives 1 too. Never delete automatically in that case, unless the caller knows the name was free before the run: nothing may have run at all, and the name may belong to a healthy site.

### Results

In the examples `e2sp_version` is illustrative, `details` and `messages` are shortened.

**`spawn --ssl --setup`:**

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
      "profile": "default",
      "login_url": "https://shop.example.com/wp-admin",
      "database": {"name": "wp_shop_example_com", "user": "wordpress", "host": "localhost"},
      "users": [
        {"username": "test", "email": "admin@shop.example.com", "role": "administrator", "password": "EXAMPLEexample0123456789", "password_source": "generated", "created": true},
        {"username": "non-admin", "email": "non-admin@shop.example.com", "role": "contributor", "password": "EXAMPLEexample9876543210", "password_source": "generated", "created": true}
      ]
    }
  },
  "error": null,
  "warnings": []
}
```

- `--no-wp`: `wordpress` is `null`. WordPress without `--setup`: `installed: false`, `profile: null`, `users: []`, and `login_url` still points to `/wp-admin` (the wizard).
- `installed` and `created` are `true`, `false` or `null` (unknown). Consumers select a user by `role`, not by position.
- A profile can change the second user's login, email, role (`editor`, `author`, `contributor`, `subscriber`) and password, or disable it (`non_admin = false`): then `users` holds only the administrator.

**Failure with rollback** (`spawn --ssl`, domain not verified):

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
    "details": ["Please ensure:", "• The domain is pointing to this server's IP"],
    "state": "rolled_back",
    "recovery": [],
    "rollback": [
      {"step": "acme_registration", "ok": true, "message": null},
      {"step": "ssl_directory", "ok": true, "message": null},
      {"step": "site_directory", "ok": true, "message": null},
      {"step": "nginx_config", "ok": true, "message": null},
      {"step": "nginx_reload", "ok": true, "message": null}
    ]
  },
  "warnings": []
}
```

**Partial setup failure.** `spawn --setup` rolls back, so it looks like the example above with `wordpress_setup_failed`. `update --setup` does not: here WordPress is installed, the second user is missing, and **the passwords are in a document with `ok: false`**:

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
      {"step": "wordpress", "status": "changed", "code": null, "messages": []},
      {"step": "setup", "status": "failed", "code": "wordpress_setup_failed", "messages": ["WordPress setup step 'create user non-admin' failed: create user non-admin timed out after 300 s and was killed", "…"]}
    ],
    "wordpress": {
      "installed": true,
      "profile": "default",
      "login_url": "http://shop.example.com/wp-admin",
      "database": {"name": "wp_shop_example_com", "user": "wordpress", "host": "localhost"},
      "users": [
        {"username": "test", "email": "admin@shop.example.com", "role": "administrator", "password": "EXAMPLEexample0123456789", "password_source": "generated", "created": true},
        {"username": "non-admin", "email": "non-admin@shop.example.com", "role": "contributor", "password": "EXAMPLEexample9876543210", "password_source": "generated", "created": null}
      ]
    }
  },
  "error": {
    "code": "wordpress_setup_failed",
    "message": "WordPress setup step 'create user non-admin' failed: create user non-admin timed out after 300 s and was killed",
    "details": ["WordPress is installed. Login: see the JSON result", "WordPress is installed, so `update --setup` will refuse to run again.", "These setup steps did not complete; finish them by hand:", "# create user non-admin"],
    "state": "partial",
    "recovery": [],
    "rollback": null
  },
  "warnings": []
}
```

**`list`:**

```json
{
  "schema_version": 1,
  "e2sp_version": "0.3.0",
  "command": "list",
  "ok": true,
  "result": {
    "sites": [
      {"name": "old.example.com", "active": true, "managed": false, "symlink": false, "ssl": null, "has_wordpress": null, "php_version": null},
      {"name": "shop.example.com", "active": true, "managed": true, "symlink": false, "ssl": true, "has_wordpress": true, "php_version": "8.5"}
    ]
  },
  "error": null,
  "warnings": []
}
```

- Sorted by name. A name can appear twice (`.conf`, then `.conf.deactivated`).
- Every `*.conf` / `*.conf.deactivated` file that is no row has one warning, sorted by path: `config_unreadable`, `config_not_a_site` (no `server` block, whatever the name) or `config_name_invalid` (a `server` block, or a symlink and so unknown, under a name that is no site name). The last one has its own code because nginx may serve such a file: "not a site" would be wrong. Directories and special files get none.
- `null` = not inspected (unmanaged) or it cannot be determined, never `false` for that. `has_wordpress` only means `wp-config.php` exists.
- Only a `conf.d` that does not exist is `conf_dir_missing`. Not a directory, not accessible or not readable is `filesystem_failed`, or a tool would read it as "no sites".
- A site that is being created right now can already be listed.

**Other commands** (`result`):

| Command | Fields |
|---|---|
| `activate`, `deactivate` | `site`, `exists`, `active` (null if no such site), `changed`. `deactivate` of an unknown site exits 0, as before, with `exists: false`; `activate` of one is `site_not_found`. |
| `delete` | `site`, `existed` (`false` only if nothing of the site exists), `steps`; `status`: `removed`, `absent`, `kept` (left on purpose), `failed` |
| `update` | `site`, `url`, `php_version`, `ssl`, `steps`, `wordpress`; `status`: `changed`, `unchanged`, `undone`, `failed`, `skipped`. Details in J5.2 and J5.3 |

`steps` is `[{step, status, code, messages}]` in execution order for both; `code` is an error code when `status` is `failed`, the reason when it is `kept` ([kept codes](#codes)), else `null`; both have `messages`. **`absent`**: it was not there, the goal is reached. **`skipped`**: wanted, but not done (e.g. because an earlier step failed), the goal is not reached. Never use one for the other: one consumer reads the `steps` of all commands. **`kept` is no failure**: the thing is, or may be, there, `ok` stays `true`, and a consumer that needs everything gone must look for it. A step code can repeat (`delete` removes an active and a deactivated config). `nginx_reload` is listed only when the final `nginx -t` or reload **failed**.

### Codes

Error codes and where they come from. "Rollback" = `rolled_back` or `partial`, by the rule in J2.1. `update` steps use the same codes; J5.2 maps them.

| Code | Exit sites (`commands.rs` unless named) | State |
|---|---|---|
| `usage` | clap error | unchanged |
| `not_root` | `main.rs:163` | unchanged |
| `internal_error` | caught panic | `list`: unchanged; others, `spawn` after its rollback included: partial |
| `busy`, `lock_failed` | `cli::locking` | unchanged |
| `acme_unavailable` | `main.rs:193`; `delete` refused because the registration cannot be checked (:900) | unchanged |
| `wp_cli_unavailable` | `main.rs:254` | unchanged |
| `config_invalid` | `main.rs:382`; `main.rs:430` when the file is at fault (see J1.3) | unchanged |
| `profile_invalid` | `main.rs:430` when the requested profile is missing; `setup.rs:309` (`resolve_error_lines`); `setup.rs:311` for a timezone PHP does not know | unchanged |
| `setup_preflight_failed` | `setup.rs:311` (any other check); `setup/update.rs:93` when it cannot tell whether WordPress is installed | unchanged |
| `not_wordpress`, `wordpress_already_installed` | `setup/update.rs:93` (`setup_precondition`) | unchanged |
| `nginx_invalid` | first `nginx -t` of a command: :336, :1492, :1645, :1744, :1970 | unchanged |
| `invalid_site_name` | J0.4: database name too long; :341, :362, :1505, :1658, :1757, :1869, :1964 (for the last six: only if `validate_site_name` fails, else `filesystem_failed`) | unchanged |
| `site_exists` | :354 | unchanged |
| `site_deactivated` | :358; :1980 `Deactivated` | unchanged |
| `site_not_found`, `site_not_managed` | :1980 `Missing` / `Unmanaged`; `site_not_managed` also :1379, :1521 and :2037 (config is a symlink) | unchanged |
| `name_conflict` | :792 (shared DB name, letter case), :856, :915 | unchanged |
| `leftovers_found` | :876; `spawn --ssl` with an existing SSL directory (J0.4) | unchanged |
| `database_exists` | `spawn` with an existing database (J0.4); :520 on `DbError::DatabaseExists`; `update --wp` | unchanged / rollback / unchanged |
| `files_in_use` | :1193 | unchanged |
| `target_exists` | :1381, also if the target appears just before the rename | unchanged |
| `php_unavailable`, `php_undetectable` | :2207 / :2068 | unchanged |
| `filesystem_failed` | SSL path cannot be checked (J0.4); :399, :786, :1387 (failed rename, see J4.1), :1881, :2928; rollback: :411, :418, :448, :476, :539, :551, :565 | unchanged / rollback |
| `nginx_config_failed` | rollback: :428, :490; `delete` :1555 if every removal worked; `activate`/`deactivate`: `nginx -t` after the rename | rollback / partial / rollback |
| `nginx_reload_failed` | rollback: :434, :577; `delete` :1565 if every removal worked; `activate`/`deactivate` :1667, :1766 | rollback / partial |
| `ssl_failed` | rollback: :457, :482 | rollback |
| `wordpress_download_failed` | rollback: :506 (download or extraction) | rollback |
| `database_failed` | rollback: :520 (any other `DbError`); J0.4 check cannot reach MySQL | rollback / unchanged |
| `wordpress_setup_failed` | rollback: :631; `update --setup` | rollback / partial |
| `delete_incomplete` | :1555, :1565 or :1569 with a failed removal | partial |
| `already_enabled`, `wordpress_urls_failed` | `update` steps (`cli::update`, `cli::https_urls`) | J5.2 |
| `update_failed` | `update` with more than one failed entry in `steps` | J5.2 |

Not errors (`ok: true`): :874 nothing to delete, :1377 nothing to toggle, :1865 no update requested.

Warning codes: `conf_dir_missing`, `config_unreadable`, `config_not_a_site`, `config_name_invalid` (`list`), `php_cli_fallback` (`setup.rs:267`), `grant_not_revoked` (`db.rs:848`), `mysql_session_not_ended` (`db.rs:281`), `acme_unusable` (`ssl.rs:1070`), `ssl_ownership_failed` (:494, :3574), `index_not_created` (:557), `wordpress_url_kept`, `wordpress_multisite`, `wordpress_urls_unknown` (`update --ssl`), `https_block_inactive` (`update --setup` installs with `http` although the config has e2sp's HTTPS block, `setup/update.rs`). A failed acme.sh rollback is only in `rollback[]`.

Kept codes (`code` of a `kept` step): `used_by_other_site` (`delete`: the database name belongs to another configured site too). New reasons need no version bump; consumers treat an unknown one as "still there, a person decides".

Step codes: `nginx_config`, `site_directory`, `ssl_directory`, `acme_registration`, `database`, `nginx_reload`; `update`: `php`, `wordpress`, `ssl`, `wordpress_urls`, `setup`.

A time limit has no code of its own: the code names the step, the message says it timed out.

### Compatibility

- No version bump: new fields, codes, `status` and `state` values. Consumers must ignore unknown fields and treat unknown codes and values as generic: an error code as a failure, a `state` as `partial`, a warning as information.
- `result` may be set when `ok` is false, and may then hold the only copy of a password.
- The README names all three `state` values and the shape of `rollback` from the start.
- A situation keeps its `error.code`; finer detail comes in new fields, new codes are for new situations.
- `schema_version` + 1: removing or renaming a field or code, changing its type or meaning, or changing the code or exit code of a situation. One number for all commands; consumers stop on a higher one.
- `message`, `details`, `messages` and stderr can change at any time.

### Contract tests

Written in J1.1, applied to **every** `--json` test, extended by each phase:

1. **One helper:** stdout is one JSON value plus one newline; `ok` ⇔ exit 0; `error` is null ⇔ `ok`.
2. **Strict structs** per result type with `deny_unknown_fields`. Trap: serde accepts a *missing* `Option` field. Add `#[serde(deserialize_with = "Option::deserialize")]` to each one; then a missing field fails (checked).
3. **Append-only lists** of all error, warning and step codes in `tests/golden/json/codes.txt`: a test compares it with the source, so a code cannot change in one place only. A change in both passes: the review must refuse removed lines.
4. **Outcomes per command:** success, no-op, refusal, not root, usage error, `/dev/full`, closed reader, signal.
5. **Hostile child output:** a fake acme.sh that prints ANSI codes, NUL, invalid UTF-8, JSON-looking text and several MB.
6. **Passwords:** each one only in its `password` field, never in other fields or on stderr.

## Architecture

```text
main() -> ExitCode
  parse ── error + "--json" ──► usage document
  --json? ──► StdoutGuard: save fd 1, point fd 1 at stderr, colours off
  catch_unwind { root check ► host checks ► host lock ► command ► unlock }
  human: exit code only (text already printed)   json: envelope to the saved fd
```

| Module | Content |
|---|---|
| `src/cli/outcome.rs` (pure) | `ErrorCode`, `SiteState`, `RollbackStep`, `CommandError`, `CommandOutput`, report structs, `SafeText`, envelope |
| `src/cli/json_output.rs` (I/O) | `StdoutGuard`, argv scan, document writer |
| `src/cli/panic_guard.rs` | Panic hook, `guarded` |
| `src/cli/spawn.rs` | `check_spawn`, `provision`, `transact` (the one rollback) |
| `src/cli/delete.rs` | `check_delete`, `remove_everything`, final nginx result, error and `recovery` of `delete` |
| `src/cli/toggle.rs` | `activate`, `deactivate` |
| `src/cli/update.rs`, `src/cli/update/*.rs` | `check_update`, `run_parts`; `php.rs`, `ssl.rs`, `wordpress.rs`: the steps; `nginx.rs`: the final nginx result; `failure.rs` (pure): the error of a failed run and its `recovery`; `report.rs`: `result` |
| `src/cli/update_steps.rs` (pure) | `Records`: outcome, code, state and lines of every part of an `update`, and what was taken back |
| `src/cli/catch_up.rs` | Check and reload of nginx when nothing had to be changed on the disk (`delete`, the toggles, `update`) |
| `src/cli/recovery.rs` (pure) | `state`, `recovery` and rollback report of a failed `spawn` |
| `src/utils/term.rs` (J0.6) | `out!`, `out_part!`, `err!` macros |
| `src/utils/diag.rs` | Thread-local recorder of warnings, error lines and what a step took back |
| `src/utils/host_lock.rs`, `src/cli/locking.rs` | Host lock; its CLI side |

Rules:

1. `CommandError::report(code, state, text)` prints `text` to stderr where today's code prints it and returns the error (`CommandError::new` only returns it). `message` = first non-empty line without `✗ ` (or clap's `error: `), `details` = the other non-empty lines. `not_root` sets its text explicitly (`message`: "This command must run as root (use sudo)", `details: []`): its banner starts with a line of dashes. Mark the type `#[must_use]`.
2. Commands return; only `main` ends the process. 
3. `Secret` must not implement `Serialize`. Only `UserJson` calls `expose()`; its `Debug` prints `***`.
4. In JSON mode, code that prints a password prints `Login: see the JSON result` instead.

**Checked with prototypes** (nix 0.32, serde_json 1.0.157): after `as_fd().try_clone_to_owned()` and `dup2_stdout(stderr)`, `println!`, an unflushed `print!` and a child's stdout landed on stderr and only the JSON on stdout. Children do not inherit the saved descriptor. A caught panic still produced a document, even with stderr broken.

Rejected: a `Reporter` trait passed everywhere. It touches most signatures and does not cover child processes.

## Stack

Rust 2024, MSRV 1.100. `serde` 1.0.230, `colored` 3 (present); `nix` 0.32 (present); `serde_json` 1.0.157 (new direct dependency, latest stable on 2026-12-22); `std::fs::File::try_lock` for the lock. Tests: `assert_cmd`, `tempfile`, the Docker e2e stack.

## Phases

| Phase | Goal | Depends | Parallel with | Effort | Difficulty |
|---|---|---|---|---|---|
| J0.1 ✅ | No partial files; no crash on odd program paths | none | J0.2, J0.4, E | S | Easy |
| J0.2 ✅ | Time limits on nginx commands | none | J0.1, J0.4, E | S | Easy |
| J0.3 ✅ | nginx reload after a rollback | J0.1, J0.2 | J0.4, E | S | Easy |
| J0.4 ✅ | `spawn` refuses existing SSL directory or database up front | none | J0.1-J0.3, E | S | Easy |
| J0.5 ✅ | Golden tests for human output | J0.1-J0.4 | none | M | Easy |
| J0.6 ✅ | Print macros that survive a closed pipe | J0.5 | **nothing** | S | Easy |
| J1.1 ✅ | JSON core + `list --json` | J0.6 | E | M | Medium |
| J1.2 ✅ | Hardening: panics, slow readers, untrusted text | J1.1 | J1.3, E | S | Medium |
| J1.3 ✅ | Preflight checks return errors | J1.1 | J1.2 | S | Easy |
| J2.1 ✅ | `spawn` returns errors, one rollback call | J1.3 | J1.2 | M | Hard |
| J2.2 ✅ | **`spawn --json`** | J1.2, J2.1, **E** | none | M | Medium |
| J3 ✅ | Host lock and `--wait` | J2.2 | J4.1, J4.2 | M | Medium |
| J4.1 ✅ | `activate`/`deactivate --json` | J2.2 | J3, J4.2 | S | Easy |
| J4.2 ✅ | `delete --json` | J2.2 | J3, J4.1 | S | Medium |
| J5.1 ✅ | `update` returns errors | J4.x, **A** | none | M | Hard |
| J5.2a ✅ | Preparation: one list of records, true states, reload without a change | J5.1 | none | M | Medium |
| J5.2 ✅ | `update --json`: steps and final nginx result | J5.2a | none | M | Medium |
| J5.3 ✅ | `update --setup --json`: setup outcome | J5.2 | none | S | Medium |
| J6 | Consumer guide, final contract test | J3, J5.3 | none | S | Easy |

At most three workers at a time. Overlaps with other work:

| Work | Files it shares | Rule |
|---|---|---|
| **A** `update --ssl` URL switch (`ffcfd86`, in audit) | `commands.rs`, `setup.rs`, `setup/update.rs`, `args.rs` | Merge before J0.6. J5.x builds on `cli/https_urls.rs`: re-check the J5.2 table against what was merged. |
| **E** non-admin user ✅ | `setup_profile.rs`, `wp_setup.rs`, `setup.rs`, `setup/update.rs` | Shipped: "password generated" is per user, and the manual-finish text depends on it. Merge while J0.6 is not open. If it lands after J0.5, it updates the `--setup` golden files on purpose. |
| **C** MySQL 8 e2e (in progress) | `db.rs`, `tests/support/mod.rs`, `docker/` | Merge before J0.6. Tests here must not match server error texts. |
| **D** real-ACME e2e | `docker/`, `tests/support/mod.rs` | No source conflict. SSL tests here use the fake through `fake_acme_or_skip`. |
| **B** MySQL connect limit ✅ | `db.rs` | Shipped: connecting takes at most `DB_IO_TIMEOUT` and fails with `DbError::ConnectionError` (`database_failed`). When **creating** a database it means none was created. When **dropping** one (`delete`, rollback) nothing was dropped: the database and its grant stay. |

Every phase: validation suite and Docker e2e green; from J0.5 on the golden files stay unchanged unless the phase says otherwise; `args.rs` help, README and CLAUDE.md in sync.

### J0.1: No partial files; no crash on odd program paths ✅

- **Shipped:** `utils::fs_new` (`fill_new_file`, `create_new_dir`, `append_or_restore`), used by `create_nginx_file`, `create_file_with_content_if_not_exists` (`wp-config.php`, `index.html`), `create_directory_if_not_exists` and `append_to_nginx_file`: a failed write or `chmod` removes the new file or directory, a failed append cuts the config back to its old length. `create_directory_if_not_exists` returns `Ok` only for a directory it created itself. A path someone else swapped in meanwhile is never removed. `FileCreationError::Leftover { cause, path, reason }` when the removal fails too; its text only states the facts, and `commands::leftover_hint` adds "remove by hand" where no rollback follows. `spawn_site` records `CreateSiteDirectory` before `chown`, so the rollback removes the directory and reports a failure. `main::display_command_line` (`args_os`).
- **Added to the spec:** the append, and `restore_nginx_config` skips the write if the config already has the old content (on a full disk the write fails and an intact config was reported as broken); `spawn --no-wp` warns on stderr when `index.html` cannot be written (exit stays 0).

### J0.2: Time limits on nginx commands ✅

- **Shipped:** `nginx::command::run_nginx`, used by every nginx call (`-t`, `-T`, `-s reload`): `NGINX_TIMEOUT` = 60 s, and at most `NGINX_OUTPUT_LIMIT` = 64 MiB per output stream (`bounded_process::run_with_output_limit`). A cut `nginx -T` is refused by `complete_dump`, so `delete` changes nothing. `reload_nginx` passes nginx's output on. The `openssl x509` expiry check has the same limit; if it cannot answer (`CertificateExpiry::Unknown`), `--install-cert` treats the certificate as valid, and the live HTTPS check refuses to confirm HTTPS (`HttpsProblem::ExpiryUnknown`).
- A timeout takes each caller's normal failure path, and no undo needs nginx (a root test hangs each kind of call). Its message shows nginx's stderr, never the stdout of `-T`: that is the whole configuration.
- **Why 60 s (measured, nginx 1.26):** `-t`, `-T` and reload take about 0.2 s with 300 HTTPS sites, under 2 s with 3000. An unresolvable upstream name makes nginx fail by itself after 10 s; a dead first DNS server costs 5 s per name.
- `-s reload` loads the configuration first and signals the master last, so after a timeout normally nothing was reloaded. Not certain, so `reload_nginx` returns a typed `ReloadError::TimedOut` (J2.1).

### J0.3: nginx reload after a rollback ✅

- **Shipped:** `SpawnSteps::NginxReloaded`, recorded after `spawn`'s first reload, if that succeeded or was killed at its time limit (the latter since J2.1). With it, `revert_site_spawn` ends with `sites::unload_site`: `nginx -t`, then reload. Without it no nginx command runs. The only new line of a rollback that works is `Reverting: Reloading Nginx`, before the nginx calls: a hanging nginx is silent for up to 120 s. nginx's own notices are not shown (`reload_nginx_quietly`).
- **After the loop, not right after the config removal:** a slow nginx (up to 2 × 60 s) or a Ctrl-C then cannot keep anything from being removed. Meanwhile the name answers 404. Missing certificate files do not matter: nginx reads them only when it loads a config.
- If the config file is still there, `nginx -t` does not succeed or the reload fails: one line, `✗ Nginx may still serve site '…': <cause>, then run: sudo nginx -t && sudo systemctl reload nginx`. Nothing is reloaded in the first two cases; the rollback still finishes and exits 1.
- **Not covered** (nothing is printed, the site stays loaded until the next reload): someone else reloads nginx between the config's creation and the spawn's own first reload, and the spawn then fails (J3 rules out another e2sp run, not acme.sh's cron); the running nginx rejects a config that passed `nginx -t` (e.g. a port in use; only its error log says so, as after every e2sp reload); Ctrl-C while the rollback's nginx call hangs.

### J0.4: `spawn` refuses leftovers up front ✅

- **Shipped:** `cli::spawn_checks` (`check_spawn_obstacles` → `SpawnObstacle`, `refusal`), called by `commands::check_spawn_obstacle` after the name and PHP-FPM checks and before `prepare_spawn_setup`. First hit wins: database name too long (WordPress), anything at the SSL path (`--ssl`, `symlink_metadata`), database exists or MySQL cannot be asked (WordPress, one query). A path that cannot be checked is refused too.
- **Audit fixes:** `utils::wp_config_scan` looks for the existing database in `/var/www/html/*/wp-config.php`; a hit or an unreadable file is listed instead of a `DROP` command. `check_if_site_exists` uses `symlink_metadata` (a dangling symlink at the site directory path is refused early). `delete` treats a derived database name that is too long as "no database".
- The creating steps keep their own checks, for another process creating it in between; the rollback leaves such a directory or database alone (tested).

### J0.5: Golden tests for human output ✅

- **Shipped:** `tests/human_golden.rs` with `tests/support/golden.rs`; files in `tests/golden/human/<case>.{stdout,stderr}`, compared in full with the exit code. Masks, regenerating and limits: docker/README.md, "Golden output tests".
- **Cases:** without root: no arguments, unknown command, missing site name, not root (also coloured). In Docker: `spawn --no-wp`, also with `--ssl`; name taken; `update --php --wp --ssl --setup`; `update --setup` coloured; `update --php --ssl` with the certificate refused (exit 1), then succeeding, coloured; `deactivate`; `list` (also coloured; active, deactivated and hand-written site); `activate`; `delete` (also coloured); `spawn --setup`; `spawn --setup` failing in a setup step (rollback with database); `spawn --ssl` refused by the CA (rollback with SSL); database exists (early refusal).
- **Added to the spec:** the success path of every command, because J0.6 touches all prints before J4 and J5. `list` is compared as a whole: only the runner's fixture and the test's sites exist.
- **For J0.6:** the goldens cover the common paths, not every message: most failure branches have no case, so J0.6 also compares the source.
- **For J4, J5:** add cases for the failure paths of a command before restructuring it (`golden.check("<case>", <exit code>, …)`).

### J0.6: Print macros that survive a closed pipe ✅

- **Shipped:** `utils::term`: `out!`, `out_part!` (no line end) and `err!` replace all 283 `println!`/`print!`/`eprintln!` lines outside tests and doc comments. A failed write (reader gone, full disk) is ignored: the run goes on, rolls back if it must, and keeps its exit code. Buffering, order and argument evaluation are as before. `main.rs` denies `clippy::print_stdout`/`print_stderr`/`dbg_macro`; `clippy.toml` allows the prints in tests.
- **Checked:** macro names turned back with `sed`, `cargo fmt`, `diff -r` against the old `src`: only `term.rs`, its imports and `mod` line, and the `deny` attribute differ. Golden files unchanged.
- **Needed no change:** `finish_reload` already ignored write errors; clap ignores them for help, version and usage errors; every child's output is piped, none inherits e2sp's streams; std resets SIGPIPE for children; std opens `/dev/null` for closed descriptors at startup (`>&-` never crashed).
- **Known:** a generated password that could not be printed is lost. Since J1.2 the run says so and exits 1.
- libtest does not capture direct writes, so `cargo test` output is noisier.

### J1.1: JSON core + `list --json` ✅

- **Shipped:** `cli::outcome` (codes, `CommandOutput`, `CommandError`, `SafeText`, envelope), `cli::json_output` (`StdoutGuard`, `asks_for_json`), `main() -> ExitCode` (`run`, `finish_unparsed`, `with_document`), `require_elevated_privileges` returns `not_root`, `list_sites` split into `collect_sites`, `print_listing` and `list_output`. `#![deny(clippy::exit)]`; each unconverted function has an `#[expect]` that names its phase.
- **Contract tests** 1-4: `tests/json_contract.rs`, strict reader `tests/support/json.rs` (use it for every `--json` test), codes in `tests/golden/json/codes.txt`; `cli::outcome` pins whole documents byte for byte.
- **`StdoutGuard`:** descriptor 1 is never switched back, so text still buffered at exit goes to stderr. Checked: a child that inherits stdout writes to stderr and does not get the saved descriptor (close-on-exec); descriptors closed at start; SIGINT, SIGTERM, SIGHUP and SIGKILL leave stdout empty. If stdout cannot be reserved: reason on stderr, exit 1, nothing run.
- **Added to the spec:** three warning codes with a `path` instead of the planned `config_skipped`, see [Results](#results); an active config is listed before a deactivated one of the same name (was directory order, in human mode too); `SafeText` exists already, without limits, because file names and the command line reach the document; a document that cannot be written already gives its own exit code (1, since J2.2: 3) and a line on stderr.
- **Human `list` changed too:** a site whose `server` block is written `server{` or with the brace on another line is listed (`nginx::https_block::has_server_block`; when in doubt it says yes); a `conf.d` that exists but is no readable directory ends with exit 1 instead of "No Nginx configuration directory found" and 0.

### J1.2: Hardening ✅

- **Panics:** `cli::panic_guard`. `guarded` wraps everything after `StdoutGuard::take()` except writing the document, in both modes: `internal_error`, exit 1 (was 101), `unchanged` only for `list` and usage errors, else `partial`. The hook prints place, version and thread, plus the calling e2sp function when the place is outside `src/` (e.g. in std; found by name in a backtrace, release build included); the message only if it is a constant of the program, since one built at run time can quote a password (a bad string slice quotes the whole string). `RUST_BACKTRACE` still works. A profile with `panic = "abort"` does not compile.
- **Helper threads** (pipe readers and writer, MySQL connect): their panic was already turned into an error of the call; only the printed text changed.
- **Not covered:** a second panic while unwinding, or a stack overflow, aborts: killed by a signal, stdout empty.
- **Slow readers:** `write_fully` repeats `Interrupted`, sleeps 10 ms on `WouldBlock`, without a limit, as a blocking write would wait. A reader that leaves ends it (exit 3), signals still kill.
- **Lost login, human mode:** `print_setup_summary` flushes std's buffer, then writes the block straight to the descriptor (`term::write_stdout`), so a failed line cannot surface later. If that fails and a password was generated: exit 1, no rollback, and a note on stderr with one command per such user. A full non-blocking pipe counts as failed at once. When a later step of `update --setup` failed, the login goes to stderr and may be lost with it (exit 1 already). Not detectable: text the system took but nobody read, and `>&-` or `/dev/null`.
- **Reset command:** the sandboxed argv e2sp itself uses (`manual_step_lines`), `wp user update <user> --skip-email --prompt=user_pass`. Without `--skip-email` WordPress mails the user (seen: `sendmail: not found`). An empty answer changes nothing; WP-CLI shows the new password, and the note says so (all checked, WP-CLI 3.0.1).
- **`SafeText`:** 4 KiB per line and 64 KiB per text, mark included, cut between characters. `warnings` has no limit on the number of entries, and `path` is never cut: tools need them.
- **Lost document:** `StdoutGuard::finish` prints `CommandOutput::if_lost` when the document cannot be written (`PreparedSetup::lost_document_lines`), or an error's `recovery` (`outcome::lost_document_lines`). An `Err` outcome that holds passwords has `if_lost` too (J5.3).
- **Raw nginx output:** `reload_nginx` (`finish_reload`) passes nginx's stderr on unquoted, `reload_nginx_quietly` only for a failed reload. Only root-written configs influence it. If it is ever recorded as a warning, it must go through `SafeText`.

### J1.3: Preflight checks return errors ✅

- **Shipped:** `main.rs`: `require_acme_sh`, `require_wp_cli`, `require_config`, `require_setup_profile` and their callers `run_spawn` / `run_update` return `Result<_, CommandError>`. `setup.rs`: `prepare_setup` too; `resolve_and_check` fails with `SetupRefusal { code, lines }`. `CommandError::refusal(code, &lines)` prints a refusal and returns it as `unchanged`; use it for every check before the first change.
- **Codes:** `acme_unavailable`, `wp_cli_unavailable`, `config_invalid`, `profile_invalid`, `setup_preflight_failed`, `not_wordpress`, `wordpress_already_installed`. The last two come from `inspect_setup_target`.
- **File or profile (decided):** `config_invalid` if the file is at fault, `profile_invalid` if the requested profile is missing or unfit, `setup_preflight_failed` if the host is. `ConfigError` (`main::config_error_code`): `Insecure`, `Unreadable`, `Parse` and `InvalidProfileNames` (any bad table name, also when another profile is requested) → `config_invalid`; `UnknownProfile`, `NoConfigFile` → `profile_invalid`. `PreflightError::code`: `UnknownTimezone` → `profile_invalid`; `StateDir`, `Cli`, `Php`, `TimezoneCheck` (could not run) → `setup_preflight_failed`. Both matches are exhaustive.
- **Golden cases**, recorded before the change: `preflight-*` (everything broken, repaired one by one, so the order is pinned; `spawn` and `update` alike) and `{spawn,update}-setup-*` for a refused setup.
- **Known:** the text of an unknown timezone names the profile's value, in human mode as before, so it will be in `error.message`. No other refusal shows a value from the config file.

### J2.1: `spawn` returns errors, one rollback call ✅

- **Shipped:** `cli::spawn`: `check_spawn` (every check, changes nothing), `provision` (creates and records, never rolls back), `transact` (calls `revert_site_spawn` at most once, after an error or a panic, and not without a completed step). A panic in the rollback goes on to `panic_guard`: no second rollback. `revert_site_spawn` returns a `Rollback` report; order, grouping and reload logic are as before. `refuse()` and the `exit_on_*` / `exit_unless_*` helpers are `check_*` functions with codes.
- **Visible changes:**
  - A panic after the first step is rolled back; before, everything stayed.
  - If the first nginx reload is killed at its time limit, the rollback reloads nginx (one more line, `Reverting: Reloading Nginx`): nginx may have got the signal at the last moment and would go on serving the site. If nginx still hangs, that takes up to 2 minutes more and the state is `partial`.
  - A connection lost during `CREATE DATABASE` gets the hint a timeout has (`delete <site> --force`), also in `update --wp`: the database may exist (seen on MariaDB).
- **`state`** (`cli::recovery`, pure) is `partial` if any of these holds, else `rolled_back`, or `unchanged` without a completed step:
  - `provision` panicked, or a rollback step failed;
  - a new file or directory could not be removed again (`FileCreationError::Leftover`), unless the rollback then removed the directory around it; likewise the private download directory in `/tmp` (`DownloadLeft`);
  - a database or its grant may be left: `CREATE DATABASE` got no answer (timeout **or** lost connection), or could not be undone (`db::create_site_database` → `CreateFailure::left`); or the database was dropped but its grant not revoked (`DropOutcome::GrantLeft`, a failed `database` step), or the `GRANT` got no answer and its session could not be ended, so it may still be applied (`StatementFailure::pending`).
- **`recovery`**, always in this order. Every command was run as pasted, on both databases and with the real acme.sh:

| Leftover | Commands |
|---|---|
| `database` | ``mysql -e 'DROP DATABASE IF EXISTS `wp_…`'``, then the next row: the grant outlives the database |
| Grant of a dropped database | `mysql -e '…'`: revokes only if there is a grant. A plain `REVOKE` fails without one, which would stop a script before the reload |
| Database after an unanswered `CREATE` | none: nothing proves that it is this run's (invariant above); `message` names the way out, after a timeout and a lost connection |
| `acme_registration` | `<resolved acme.sh path> --remove -d <site>` |
| `site_directory`, `ssl_directory`, download directory | `rm -r <path>` |
| `nginx_config` | `rm /etc/nginx/conf.d/<site>.conf` |
| `nginx_config` or `nginx_reload` | `nginx -t && nginx -s reload`, always last. Also after a failed config removal: the rollback does not reload then (J0.3) |

- **Lost login (decided):** an error without rollback, `wordpress_setup_failed`, `partial`, no recovery. It exists in human mode only, so code and state never reach a document.
- **Not counted as left:** acme.sh keeps key and certificate files after `--remove` (reused by the next `spawn --ssl`); an acme.sh registration from before the run (its step is `ok`).
- **Golden cases**, recorded before the change: one per refusal and per failing step, and `spawn-rollback-fails`, in which every rollback step fails.

### J2.2: `spawn --json` ✅

- **Shipped:** `utils::diag` (`warn` prints and records, `record` only records, `take` drains; one list per thread). `main::with_document` drains it once, after `panic_guard`, and `outcome::with_warnings` puts it in front of the command's own warnings, after a failure and a panic too. `spawn_site` returns `Spawned`; `Spawned::report(json)` prints the login or hands it over. `SpawnReport` … `UserReport` in `cli::outcome`. README "Use from scripts and agents", `spawn --help`.
- **Added to the spec (decided):**
  - The document escapes control characters from U+007F on, line separators (U+0085, U+2028, U+2029) and invisible or text-reversing characters as `\uXXXX`: some readers split lines there (Python's `splitlines`), terminals obey some. Parsed values are the same.
  - A secret in the WP-CLI output of an error becomes `***`, in human mode too (`WpCliError::redacted`; `utils::redact` cleans the text first, or cleaning would put the halves of a secret together): PHP of the site can write anything there. Since J5.2a every secret of the run, not only the step's own. Only the exact value, from 8 bytes on; an escaped or cut form is not recognized.
  - A lost document of a success always says that the site was created and stays; with generated passwords, the reset commands follow. After a `partial` failure the `recovery` commands follow.
  - A deactivated site is `site_deactivated` with the `activate` hint also if its directory exists, as it normally does, in human mode too. An active config next to it, or a directory alone, is `site_exists`.
  - What nginx says about a failed reload is printed apart, so the document adds it: to `details`, and to the `nginx_reload` step of the rollback (`ReloadError::with_output`, `sites::StillLoaded`).
  - The log says `Login: see the JSON result` where the login would be.
  - New warning codes: `php_cli_fallback`, `grant_not_revoked`, `mysql_session_not_ended`, `ssl_ownership_failed`, `index_not_created`.
- **Tests** (`tests/json_spawn.rs`): byte-for-byte documents and logs in `tests/golden/json/spawn/` (static, WordPress, `--setup`, `--ssl --setup`, odd profile passwords, warnings, name taken, one rollback, one `partial`); code, state and rollback steps of every refusal and failing step; both logins through WP-CLI and the login form; `recovery` run as given; SIGINT; hostile acme.sh output; lost documents; umask 077. Passwords are searched for in the log, the arguments and environment of all processes, and the files of the host, also after failed setup steps that print them. Shared helpers: `tests/support/spawn_env.rs`.
- **For J5:** a failed command returns its `result` with `CommandError::with_output`, see J4.1.

### J3: Host lock ✅

- **Shipped:** `utils::host_lock::with_lock`, `cli::locking::with_host_lock`, `--wait`, codes `busy` and `lock_failed`. README "Several runs at once" has the rules for users, `tests/json_lock.rs` the proofs.
- **Why:** runs for the **same** site removed or rewrote each other's files, and a removed config broke runs for **other** sites: nginx expands `conf.d/*.conf` first and then opens each file, so its `nginx -t` failed on the missing one and a healthy spawn was reverted (seen in 4 of 60 runs of four parallel failing spawns, J0.3).
- **Lock:** `flock` on `/run/e2sp.lock` (0600), `File::try_lock` every 500 ms, monotonic clock. Only `WouldBlock` means "held". The file is opened anew for each attempt, with `O_NOFOLLOW`, and must be a regular file of root. A mode with group or other bits (e.g. after `sudo touch`) is tightened to 0600 through the descriptor: whoever can open the file, even only to read, can lock it. **Remaining gap:** a descriptor opened before that still can, until its process ends. The file holds pid, start and command for messages only: untrusted text, never a basis for a decision. Creating it does not count as a change (`unchanged`).
- **Hard to misuse:** the lock itself is private to `utils::host_lock`; a command runs as a closure inside `with_lock`, so no caller can drop it too early (`let _ = …`).
- **Order:** before it only root, acme.sh, WP-CLI phar and config file; after it everything about the site. Do not move a check out. A new command locks unless `run_command` exempts it. Freed before `spawn`'s login summary and before the document.
- **Frees itself:** return, panic, signals, `kill -9`. Checked: during `acme.sh --issue` only e2sp has the file open (close-on-exec), and after `kill -9` the lock is free at once. acme.sh itself then gets SIGTERM, but its current child (e.g. `curl`) lives on **until it ends by itself**, not just a moment; WP-CLI's PHP was gone within a second.

**Why 2400 s:** a run that hangs in its longest step and then hits every limit of the rollback still ends in time (rows checked against the code; `constants.rs` breaks the build if a limit outgrows the wait):

| Part | Constant | Seconds |
|---|---|---|
| Longest single step | `max(ACME_ISSUE_TIMEOUT, WP_CLI_NETWORK_TIMEOUT)` | 900 |
| Rollback, acme.sh: `--info`, `--remove` | 2 × `ACME_LOCAL_TIMEOUT` | 600 |
| Rollback, database: connect, `DROP`, `REVOKE`, then connect and `KILL` | 5 × `DB_IO_TIMEOUT` (it also limits each connect as a whole) | 600 |
| Rollback, nginx: `-t`, reload | 2 × `NGINX_TIMEOUT` | 120 |
| **Sum** | | **2220** |
| Room for the steps that ran normally | | 180 |

This is the worst case: a language download that hangs after the database exists. A hung certificate request has no database yet: 900 + 600 + 120 = 1620 s. The non-admin user is one local step (300 s). The reload that J2.1 added to the rollback is the one in the table: it also runs after a *first* reload killed at its limit, but then those 60 s replace the longest step. A run in which every step hits its limit needs about two hours; waiting for that helps nobody. `delete` alone stays below it even if everything hangs: nginx 4 × 60 s, acme.sh 2 × 300 s, MySQL 10 × 120 s (look for leftovers: connect, `SELECT`, connect, `KILL`; drop: the five of the table and a `SELECT`), 2040 s in all.

- **Tests of the 60 s nginx limit** overlap on purpose, or their hangs would add up (six runs: 60 s → 6 min). They delete the lock file as soon as a run has it (`let_the_next_run_overlap`), so the next run locks a new file: no switch in e2sp, and it shows why nobody else may delete the file.
- **Not covered:** see the README. New for callers: two runs of one name no longer collide, but the lock does not reserve a name, so "it was free before my run" proves nothing if another caller may use it too.

### J4.1: `activate` / `deactivate --json` ✅

- **Shipped:** `cli::toggle` (moved out of `commands.rs`), `ToggleReport`, README "Toggle JSON output". No new code.
- **An error with a result:** `CommandError` holds a boxed `CommandOutput` (`result`, `warnings`, `if_lost`) that is not serialized as part of `error`. `with_output` sets it, `with_recovery` sets `recovery` without a rollback. A lost document prints `recovery`, then `if_lost`. J4.2 and J5 use the same.
- **One transaction:** rename → `nginx -t` → reload. `✓ … successfully` is printed only after the last step.

| Step that fails | `error.code` | State, `changed` | `rollback` | `recovery` |
|---|---|---|---|---|
| Rename, target appeared meanwhile | `target_exists` | `unchanged`, `result: null` | `null` | |
| Rename, otherwise | `filesystem_failed` | `unchanged`, `false`; `partial`, `true` if both files exist | `null` | |
| `nginx -t`: refused, hung or could not run | `nginx_config_failed` | `rolled_back`, `false` | `nginx_config`, ok | |
| The undo as well | `nginx_config_failed` | `partial`, `true` if the new name exists | `nginx_config`, failed | rename back, `nginx -t && nginx -s reload`; none if something else changed the files |
| Reload | `nginx_reload_failed` | `partial`, `true` | `null` | `nginx -t && nginx -s reload` |

- **An unfinished check undoes too:** the running nginx has not loaded the change, so going back is safe, while an unchecked configuration could keep nginx from starting. For the same reason no reload follows an undo.
- **No check after the reload:** the one before it sees the same files. It is needed because `nginx -s reload` exits 0 for faults that only the running nginx finds (seen: `limit_req` with a zone that the deactivated config defined). A `listen` port held by another program escapes both; the README says so.
- **A failed reload is not undone:** the configuration is valid and what the user asked for; only the reload, or a start of nginx, is missing.
- **Unknown site (decided):** `activate` fails with `site_not_found`, as `update` does, also in human mode (was exit 0, "Nothing to activate"): the caller wants an active site and there is none. `deactivate` stays exit 0: the site is not active.
- **Nothing to rename reloads too** (`cli::catch_up`, shared with `delete`; `nginx -t`, then a reload; silent if both work), also for `deactivate` of an unknown site: a run killed between rename and reload, or a failed reload whose `recovery` nobody ran, leaves the right name on the disk and the old state in nginx. Without it the repeat said `ok: true` and nginx did the opposite. If it fails: `nginx_config_failed` (`recovery: []`) or `nginx_reload_failed` (the reload), `partial`, `changed: false`, `rollback: null`; exit 1 in human mode too.
- **Not handled:** killed between a rename that nginx rejects and its undo, the configuration stays invalid and every command refuses with `nginx_invalid`. The README has the way back.
- **`result` is read from the disk** after a success and after every failure from the rename on, never derived from what should be there.
- **Recovery** checks that the old name is free: `mv -n` alone skips an existing one and exits 0.
- **Human output changed on purpose:** the undo; a hint after a failed reload; no `✓` before a failure.
- **Tests:** `tests/json_toggle.rs`, golden files in `tests/golden/json/toggle/`; human golden cases `activate-*` and `deactivate-*`, recorded before the change.

### J4.2: `delete --json` ✅

- **Shipped:** `cli::delete` (moved out of `commands.rs`), `StepReport`, `StepStatus`, `KeepReason` and `DeleteReport` in `cli::outcome`, warning `acme_unusable`. What `delete` removes and prints is unchanged, but for the reload without a site (below). README "`delete` from a program", `delete --help`.
- **Open, waits for the user:** which resources `delete` may remove, see "What `delete` may remove" in [`wp-auto-setup.md`](wp-auto-setup.md#follow-ups). The contract is ready for the safer rule: a resource that is not proven to be the site's becomes a `kept` step with a new reason code, exit 0, `ok: true`. The README already says that later versions may keep more. What the rule must bring along:
  - **A repeat changes its answer:** after a successful `delete` that kept something, the same command finds leftovers without a config and is refused with `leftovers_found`, exit 1, where it is `existed: false`, exit 0, today. The README announces it.
  - **`recovery` must differ:** `delete <site> --force` would remove what this run kept because it was not proven. After such a run `recovery` must not contain `--force`: name the exact rest, or `[]`.
- **`removed` is never said of something that was not there,** or the rule above would later turn it into another status. So the document tells a missing site directory and a missing database as `absent`, although the text only says `ok`. `db::drop_database_if_present` asks before the drop: the note of `DROP DATABASE IF EXISTS` is missing with `sql_notes = 0` or `max_error_count = 0`, and MariaDB is going to remove `sql_notes`.
- Codes of failed steps: `site_directory`, `nginx_config`, `ssl_directory` → `filesystem_failed`; `acme_registration` → `ssl_failed`; `database` → `database_failed`, also when it is not dropped because nobody can tell which sites use it. A grant that stays is only the warning `grant_not_revoked`, exit 0.
- Nothing to delete → `ok: true`, `existed: false`. `steps` has only a `kept` database that another site uses, so that "is anything left?" has the same answer in every run, a failed `nginx_reload`, and the `absent` database of the next line.
- **A grant without its database** (a run killed between `DROP` and `REVOKE`) is revoked in every `delete`, also when nothing else of the site exists, but never if another configured site may use the name, or if the database exists. The `database` step is then `absent` with a message, **not `removed`**: no data was there. `existed` stays `false`: a grant alone is no site. If the revoke fails: warning `grant_not_revoked`, exit 0.
- **Nothing to delete reloads nginx too** (`nginx -t`, reload; silent if both work): after a `delete` killed before its reload nothing is left on the disk, but nginx still serves the site, HTTPS included, and a repeat must end that. If it fails: rows 1 and 2 below with `existed: false`, also `partial`: this run changed nothing, but e2sp cannot prove that nothing of the site remains. In human mode this is exit 1 as well (was 0), also with a stopped nginx.
- Outcome after the removals (state always `partial`):

| Removals | Final nginx | `error.code` | `recovery` |
|---|---|---|---|
| all fine | `nginx -t` fails | `nginx_config_failed` | `[]`: a person must fix the config first |
| all fine | reload fails | `nginx_reload_failed` | `nginx -t && nginx -s reload` |
| one failed | fine | `delete_incomplete` | `e2sp delete <site> --force` |
| one failed | `nginx -t` fails | `delete_incomplete` | `[]`, as above |
| one failed | reload fails | `delete_incomplete` | `e2sp delete <site> --force`, then `nginx -t && nginx -s reload` |

- **`recovery` works as pasted:** it names the full path of the program unless `e2sp` on the `PATH` is the same file. It is left out if `delete --force` would be refused: the site's config is gone and another site's name differs only in letter case.
- **Repeating `delete --force` goes by the name:** it would also delete a site created in the meantime. Help and README say so, and that `recovery` expires at once.
- `message` of `delete_incomplete` is its own line (`Site '…' was only partially deleted`), and `details` has the errors of all failed steps: the first printed line would be about nginx, and after a failed reload the text never says that the delete is incomplete (unchanged).
- Refused leftovers → one per entry in `details`, `recovery: []`: they may belong to someone else.
- **Tests:** human golden cases `delete-*`, recorded before the change; `tests/json_delete.rs`.

### J5.1: `update` returns errors ✅

- **Shipped:** `cli::update` (moved out of `commands.rs`; the steps `--ssl` and `--wp` in `update/ssl.rs`, `update/wordpress.rs`): `check_update` (every check, changes nothing), `apply_update` (steps, final nginx result, URL switch, setup). `or_exit` and every `process::exit` outside tests are gone. Text, order, exit codes, restore logic and re-run hints are unchanged.
- **Codes and states** are those of the J5.2 table, in `StepError { failure, code, state }`; `failure` alone still drives the restore and the re-run hints. New codes: `php_undetectable`, `already_enabled`, `wordpress_urls_failed`, `update_failed`.
- **Error text:** `diag::error_line` prints and records; `update` takes the lines after each part. Of a failed setup only the cause is recorded: the lines after it can hold a generated password.
- **Added to the spec:** `update/failure.rs` already combines code, `message`, `details` and `state` by the rules of J5.2, since the error would otherwise claim something untrue. Decided on the way, now in the tables below: an unsafe uploads path, a database that appears after the check, and the state of a failed URL switch.
- **Tests:** human golden cases `update-*`, recorded before the change; codes and states as unit tests with hosts that fail at one part (`SslHost`, `WordpressHost`), and `update_errors_have_code_and_state_as_root`.

### J5.2a: Preparation of `update --json` ✅

- **One list:** `Records` (`cli::update_steps`), one `StepRecord { part, outcome, lines }` per part in execution order. `UpdatePart` is a requested step, `NginxReload` (only if it failed), `WordpressUrls` or `Setup`; `StepOutcome` is `Changed`, `Unchanged`, `Undone`, `Skipped` or `Failed(StepError)`. The final nginx action, re-run hints, exit code and error (`failure::update_error`) come only from it.
- `run_parts` runs the parts through the trait `UpdateParts`; the real ones are `SiteUpdate`. nginx is behind `NginxHost`. `update/php.rs` and `update/nginx.rs` are new.
- A retried restore belongs to the step that left the config modified. A replaced `--ssl` step has a record, in front of the others: it is decided before them.
- **Reload without a change:** see "nginx always gets a reload" in J5.2.
- **Secrets:** every secret of the run is hidden in WP-CLI output, not only the step's own (`wp_setup::secrets_of`; `spawn` too), and in the "installed?" checks before the steps and the setup (`is_installed_before`).
- **Tests:** each of the 13 mutations that survived J5.1's tests is now caught by a unit test; `test_repeat_of_a_killed_*_as_root` kills e2sp at its reload and repeats the command.

### J5.2: `update --json`: steps and final nginx result ✅

- **Shipped:** `update/report.rs` (`result`), `failure::recovery`, `Records::rollback`, `UpdateReport`, step codes and statuses of `update`. README "`update` from a program", `update --help`.
- **What was taken back** is recorded where it happens (`diag::record_undone`: the one function that restores a config, and the removal of the SSL directory, the registration and the database), so the order is that of the run and no caller can forget it. `Records` collects it after each part.
- **Corrected here while building it:** `url` (below), `recovery` also for the certificates of an `ssl` step whose own restore failed, and never after `RestoreFailed`; the `database` entry of `rollback`; `php_cli_fallback` is recorded in the URL switch too.
- `delete` has a step type of its own (`Removal`).
- **Registration:** if an `ssl` step is undone at the end, the acme.sh registration stays, like the certificates. `recovery` removes both, with the commands of `spawn` (`Left`), but the registration only if there was none before the run (`check_ssl_fits`). An older one now has this run's paths (README).
- **Known:** `recovery` is `[]` if something could not be removed where it was being created, before the step had it: a new SSL directory whose mode could not be set (`Leftover`), a database whose grant failed. The log says what is left.
- **Tests:** the rules as unit tests (`report.rs`, `failure.rs`), `tests/json_update.rs`, golden files in `tests/golden/json/update/`.

**After the run, `ssl`, `php_version` and `url` are read from the config on disk**, never from the request: an undone change must not show up as done. `null` if unreadable. `ssl` and `php_version` use the detection of `list`. **`url` is `https` only if e2sp's HTTPS block is active on port 443 with e2sp's certificate** (`https_block_in`), as for `--setup`: with a disabled or edited block `ssl` is `true`, as in `list`, but only `http` is sure to work. `wordpress`: `null` unless `--wp` or `--setup` was requested and `wp-config.php` exists at the end. With `--wp` alone: `installed: false` if this run added the files, also if a later part of the step failed, `null` if they were there before; `users: []`.

**No update requested** (:1865, before the name is even checked): `ok: true`, `steps: []`, everything else except `site` is `null`.

**Failed steps:**

| Step | Cause | Code | State |
|---|---|---|---|
| `php` | config not readable or not writable | `filesystem_failed` | unchanged |
| `php` | config cannot be rewritten (`set_php_version`) | `php_undetectable` | unchanged |
| `php` | `nginx -t` fails after the switch | `nginx_config_failed` | rolled_back; partial if the restore failed |
| `wordpress` | `wp-config.php` exists | `already_enabled` | unchanged |
| `wordpress` | the uploads directory would be created through a symlink | `filesystem_failed` | unchanged |
| `wordpress` | database exists | `database_exists` | unchanged; partial if it appeared after the check |
| `wordpress` | database cannot be checked; its name is too long | `database_failed`; `invalid_site_name` | unchanged |
| `wordpress` | download or extraction | `wordpress_download_failed` | partial: files may be there |
| `wordpress` | database not created | `database_failed` | partial: files stay |
| `wordpress` | `wp-config.php`, uploads directory or ownership | `filesystem_failed` | partial |
| `ssl` | HTTPS block exists but is disabled, edited, not e2sp's, not live (expired certificate included), the config refers to the SSL directory (`ExistingSsl`), or the WordPress URLs cannot be read | `already_enabled` | unchanged |
| `ssl` | SSL directory exists and the config does not refer to it | `leftovers_found` | unchanged |
| `ssl` | registration cannot be checked | `ssl_failed` | unchanged |
| `ssl` | SSL directory not created | `filesystem_failed` | unchanged; partial with `Leftover` |
| `ssl` | certificate not issued or installed | `ssl_failed` | rolled_back; partial if the directory or the new registration stayed |
| `ssl` | config not read or not extended | `filesystem_failed` | as above; partial if the restore failed |
| `ssl` | `nginx -t` fails with the HTTPS block | `nginx_config_failed` | same |

- PHP already at that version: `unchanged`, no error, but see the next point. SSL not tried because PHP failed: `skipped`, not a failure of its own.
- **nginx always gets a reload in this run (shipped, J5.2a).** If no step changed the config, `update` runs `cli::catch_up` as `delete` and the toggles do: silent if it works, human mode too, not for "no update requested"; before `wordpress_urls` and `setup`. Else the repeat of a run that ended before its reload says "nothing to change" while nginx runs the old PHP version. Also if a step failed (`--php X --wp` on a site that has WordPress), unless that step left the config modified. If it fails (and is no known fault, see `CheckFailed` below): step `nginx_reload`, `failed`, with its code; state `partial`; `recovery`: see "Combining".
  - **With `--ssl` on an existing HTTPS block, the reload comes before `check_site_https`** (`UrlSwitch::prepare`), and not again at the end. If it fails, nobody can tell whether HTTPS works: `nginx_reload` is `failed` as above and `ssl` `skipped` (`UrlSwitch::NotLoaded`); the other steps still run.
  - **At most one `nginx_reload` entry per run:** if the reload after the steps fails too, it joins the first (messages of both in order, the later code, the worse state). If only the first failed, the entry stays, next to e.g. a `php: changed` that is live by then: exit 1 is right, as HTTPS was never judged.
- **`--ssl` on a site that already serves HTTPS is a no-op** (exit 0, `UrlSwitch::AlreadyEnabled`): `ssl` is `unchanged`, `ok: true`. Same with other flags, `--setup` included. Only the refusals in the table give `already_enabled` (exit 1).

**Final nginx result** (`NginxApply`):

| Result | Effect on the document |
|---|---|
| `Reloaded` | none |
| `NotNeeded` | none of its own: the reload was done or tried before the steps |
| `CheckFailed`: no step changed the config (a resumed switch included), but `nginx -t` fails; nothing is restored | add `nginx_reload`, `failed`, `nginx_config_failed`, `partial`. **Nothing if a step met that fault already** (`nginx_config_failed`, config restored) and no other step is `unchanged` in the belief that nginx runs the file (`check_failure_is_known`): the same fault gives the same document, whenever it begins |
| `ReloadFailed` | steps stay `changed` (it is on disk, not live); add `nginx_reload`, `failed`, `nginx_reload_failed`, always `partial`: also if no step changed anything (a resumed switch), as in `delete` and the toggles |
| `Restored`, `RestoreFailed` after the combined `nginx -t` failed | add `nginx_reload`, `failed`, `nginx_config_failed` |
| `Restored`, `RestoreFailed` because a step left the config modified | no extra entry: that step is already `failed`. It stays `partial` even if this retry worked, so `partial` can come with `recovery: []` |
| `Restored`, `RestoreFailed` with `RunningNginx::MaybeNewPhp` (`--php` changed the config, then acme.sh ran) | nginx may run the new PHP version although the file does not say so: see "Combining" |
| any `Restored` | also turn `changed` of `php` and `ssl` into `undone`; `ssl` files stay on disk |
| any `RestoreFailed` | `php` and `ssl` stay `changed`: the modified config is still there |

**URL switch** (item A, `https_urls.rs`), entry `wordpress_urls`:

| Outcome | Status | Also |
|---|---|---|
| Not requested, static site, `ssl` failed or undone, WordPress added in this run (also by a `wordpress` step that failed after it wrote `wp-config.php`), `--setup` given | no entry | |
| All switchable URLs switched | `changed` | warning `wordpress_url_kept` per URL left on purpose |
| Nothing to switch | `unchanged` | same warnings |
| Multisite | `unchanged` | warning `wordpress_multisite` |
| WordPress not installed yet | `unchanged` | there is nothing to switch yet |
| Site or WP-CLI cannot be asked | `skipped` | warning `wordpress_urls_unknown`; `ok: true`, exit 0 as today (decided): consumers check for `skipped`, see the README |
| Postponed because the reload failed | `skipped` | |
| HTTPS not live (expired certificate included), or any URL not switched (write failed, read-back failed, a plugin overrides it) | `failed` | `wordpress_urls_failed`, state unchanged only if HTTPS is not live, or every write failed and both database rows are what they were; else partial (also for an overridden value: the option was written) |

In a **resumed** switch and in the no-op the SSL step does not run (`UrlSwitch::replaces_ssl_step`): `ssl` is `unchanged` (recorded since J5.2a), then `wordpress_urls` with what was found. If `--ssl` is refused (`UrlSwitch::Refused`), `ssl` fails with `already_enabled` and `wordpress_urls` still reports what was found; when the refusal is *because* the URLs cannot be read, the human text appears once, in `ssl`, and `wordpress_urls` is `skipped` with the `wordpress_urls_unknown` warning. Each URL is written independently, so a `failed` `wordpress_urls` may have switched one of them.

**Combining:**
- `error.code`: the code of the only `failed` entry, or `update_failed` with several. `skipped` and `undone` do not count.
- `message`: the first line of the first `failed` entry; `details`: the other error lines in order.
- `state`: `partial` if any entry is `changed`, if a failed one is `partial`, if `ssl` was undone (its files stay), if the restore failed or with `MaybeNewPhp` after a restore; else `rolled_back` if anything was undone or rolled back; else `unchanged`.
- `recovery`: after `ReloadFailed`, a failed reload before the steps (also if a second failure joined it and has another code), or `Restored` with `MaybeNewPhp`, `nginx -t && nginx -s reload`. After `Restored` with an `ssl` step that is undone, or whose own restore had failed (it keeps the certificates then), before that `acme.sh --remove -d <site>` (only a registration of this run) and `rm -r /etc/nginx/ssl/<site>`, both only if the config no longer refers to the directory (`removable`). A failed step: the same commands, or those for the database, for each failed entry of `rollback`. Else `[]`, and always after a failed last restore: a person must repair the config.
- `error.rollback`: what was taken back, in execution order; `null` if nothing was tried. `rolled_back` never comes with `null`, as in the other commands. The same shape and step codes as for `spawn`:

| What ran | Entries |
|---|---|
| A step restored the config itself (`php`, `ssl`) | `nginx_config`, `ok` by the result |
| Failed `ssl`: new SSL directory and new registration removed | `ssl_directory`, `acme_registration`, each only if tried; a registration from before the update is not touched and has no entry |
| Failed `wordpress`: the database of a `wp-config.php` that was not written is dropped | `database`; as for `spawn`, failed also if only the grant stays |
| `NginxApply::Restored` / `RestoreFailed` | `nginx_config`, `ok: true` / `false` with the cause. A second try after a step's own failed restore is a second entry |
| Reload after a restore | `nginx_reload`, only if one ran. None runs today: with `MaybeNewPhp` it is in `recovery` instead |

### J5.3: `update --setup --json`: setup outcome ✅

- **Shipped:** `cli/setup/end.rs`: `SetupEnd` has one variant per row below and decides code, state, `installed`, `created` and which logins are reported; `EndedSetup` adds the setup itself for `report::with_setup` and the lost document. `LoginOutput` (`Terminal`, `Document`) says where the logins of a run go. Warning `https_block_inactive`. Every command supports `--json` now.
- **Tests:** the rules as unit tests (`setup/end.rs`, `setup/update.rs`, `report.rs`), all rows in `tests/json_update.rs`; `SimulatedWpCli` can wait, and print the passwords it got.

Entry `setup`. `installed` and `users`:

| Outcome | Status, code | `installed` | `users` |
|---|---|---|---|
| All steps done | `changed` | `true` | all, `created: true` |
| Skipped because a step or nginx failed | `skipped` | `false`: this run checked it, or added the files | `[]` |
| Second check: already installed | `failed`, `wordpress_already_installed` | `true` | `[]`: these passwords are not the site's |
| Second check: no `wp-config.php` | `failed`, `not_wordpress` | object is `null` | |
| Second check could not run | `failed`, `setup_preflight_failed` | `null` | `[]`: `core install` never started |
| `core install` never started | `failed`, `wordpress_setup_failed` | `false` | `[]` |
| `core install` started, any failure | `failed`, `wordpress_setup_failed` | `null` | all; administrator `created: null`, others `false` |
| `core install` says already installed | `failed`, `wordpress_already_installed` | `true` | `[]` |
| A later step failed | `failed`, `wordpress_setup_failed` | `true` | all; `created` is `true` for finished steps, `null` for the failed one, `false` for steps not reached |

- `profile` is the requested one in every row.
- `wordpress` is `null` without a `wp-config.php` only if `users` is empty: a file that disappears must not take the only copy of a password with it.

- **Credentials are left out only when it is proven that this run's `core install` never started or did nothing.** Proof of "never started" is `NotFound`, `Insecure`, `InsecureParent` or `Io`. **`Spawn` is not proof:** it is also returned after the command ran, even after exit 0 ("writing stdin of…", `bounded_process.rs:652`). Match the variants without a wildcard, so a new one must be classified.
- The state of a failed `setup` is `unchanged` if `core install` never started or did nothing, else `partial`.
- Commands to finish by hand can need a secret on stdin, so they stay in `details`, not in `recovery`.
- The second user's `created` is `wp_setup::non_admin_state(plan, failed)`: `Created` → `true`, `Unknown` → `null`, `NotCreated` → `false`; after a failed `core install` it is `NotCreated`, as in the table.
- **Log and `details` are the same lines** (`document_failure_lines`), never with a password: the cause, `Login: see the JSON result`, the commands to finish by hand. The one for a second user that was not created says to use its password from the document, also one from the profile, which the caller may not know. Without `--json` only the cause is recorded, as the printed lines hold passwords.
- After a `core install` that may have worked, the text says so instead of "WordPress was not installed", which would contradict `installed: null`. Human output decides by `SetupEnd` too and shows the administrator's login, never recorded for the error: a generated password must be shown at least once.
- **Half an administrator:** WordPress counts as installed as soon as its options exist, then come the user and its role. So the text after such a failure has `wp user create` and `wp user set-role` for the administrator (`complete_admin_steps`): run in order they are right in every case.
- **"Already installed" is proof only as a line of its own** (`check_fresh_install`): WP-CLI repeats the command, title included. As a part of a line without WP-CLI's success line it is `InstallUnknown`.
- **Lost document:** a reset command for each generated password whose user exists or may exist (`created` not `false`); after `InstallUnknown` also that the user may be missing.

**Done when:** each row and each preflight code has a test, `Spawn` included, and a root e2e run matches the partial-setup example in fields, codes, statuses and state.

### J6: Wrap-up

- One test runs every subcommand of `build_cli()` with `--json` as non-root and checks the document, so a new command without `--json` fails.
- README "Use from scripts and agents" covers every command. Still to add:
  - **Two rules for `error.code`** (decided, both stay): a failed removal in `delete` is always `delete_incomplete`, whose steps have the causes; one failed step in `update` gives its own code, several give `update_failed`.

**Done when:** the README examples run as written in Docker, each branch of them.

## Risks

| Risk | Mitigation |
|---|---|
| A spawn continues after its rollback (J2.1) | `provision` never rolls back; `#[must_use]` errors; rollback tests |
| An automation deletes data it did not create | J0.4 refuses early; J0.1 never adopts an existing directory; `recovery` names only this run's leftovers and expires at once; unknown outcome → no automatic delete |
| Human output changes by accident | Golden files from J0.5 on |
| Passwords in logs | Only on stdout, only in `password`; README on file mode and masking; D4 accepted by the user |
| The mechanical replacement (J0.6) conflicts with other branches | It runs alone |
| nginx needs more than 60 s on a slow host | One constant; the message names the limit |
| A bug panics after `core install`: `internal_error` with `result: null`, so the generated logins are lost and no reset command is printed (accepted) | No such panic is known, and after it e2sp only runs WP-CLI and formats text. Logins would have to go through the panic guard, which hides all run-time text on purpose. `wp user update` sets new passwords (README) |
| A consumer never reads stderr and blocks e2sp while it holds the lock | Documented; other runs stop at `--wait` |
| The schema turns out wrong | Additive changes are free; `list` and `spawn` ship first |

## Out of scope

Progress events, a published JSON Schema file, JSON input, a `status <site>` command, rollback on signals, running without root.
