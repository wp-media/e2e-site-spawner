# Machine-readable output (`--json`)

**Status (2026-12-23): done.** Every phase (J0.1-J6) is shipped in `feat/wp-auto-setup`. What is left here: the contract, the decisions with their reasons, measured facts, risks. For users: README "Use from scripts and agents". Open: [what `delete` may remove](#j42-delete---json), which waits for the user.

## TLDR

- `e2sp <command> --json` prints **exactly one JSON document on stdout**. Human text goes to stderr as a live log. Without the flag, stdout and stderr keep their text.
- The document says whether the run worked (`ok`), what exists now (`result`, including every WordPress user **with password**), why it failed (`error.code`), what is left behind (`error.state`) and the exact commands that finish or undo it (`error.recovery`).
- Exit codes: 0 success, 1 failure, 2 usage error, 3 (JSON mode only) the document could not be written.
- One lock per host makes overlapping runs wait, up to 2470 s by default, adjustable with `--wait <SECONDS>`.

## Decisions

User decisions are marked **(user)** and are final.

| # | Decision | Why |
|---|---|---|
| D1 | Flag `--json`, added per subcommand by one shared `json_arg()`, accepted after the subcommand. Not `--format json`, not an env var, not clap-global. | [clig.dev](https://clig.dev): "Display output as formatted JSON if `--json` is passed"; `npm` does the same. A command without support answers with a usage error instead of silently printing text. |
| D2 | One compact document at the end, one line plus newline. No progress events. | stderr is the live log. A separate flag can add events later. |
| D3 | **(user)** Generated passwords are always in the document. | They are stored nowhere else. |
| D4 | **(user)** Passwords from `/etc/e2sp/config.toml` are too, marked `"password_source": "profile"`. | The calling tool does not read e2sp's config. Consequence, stated in the README: anyone who may run e2sp with sudo, and any log that stores the document, gets the password. |
| D5 | **(user)** The document must be stable, clean, safe and secure to parse. | Enforced by the [contract tests](#contract-tests). |
| D6 | **(user)** Overlapping runs: a real lock plus a bounded wait. | See [J3](#j3-host-lock). |
| D7 | Users are an array. `--setup` also creates `non-admin` (contributor, own generated password): shipped (D16 in `wp-auto-setup.md`). | **(user)** wants the second user; an array takes more without a new version. |
| D8 | In JSON mode no password is written to stderr. Colours are off. | stderr usually ends up in logs. |
| D9 | The DB password is not in the document; name, user and host are. | It is a constant already in `wp-config.php`. |
| D10 | `serde_json`, not hand-written JSON. | Already in `Cargo.lock` (1.0.157, via `mysql`), so nothing new is downloaded. |
| D11 | Contract checks use strict test structs, not a JSON Schema file. | Same protection without a validator dependency. |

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
| `state` | string | `unchanged`: this run changed nothing. `rolled_back`: it changed something, and all of it is undone. `partial`: a change remains (wanted or not), or e2sp cannot prove otherwise. **When in doubt: `partial`**. Five harmless leftovers never count: see below |
| `recovery` | string array | Shell commands, to run as root in order, that finish or undo **only what this run touched** (one exception: the invariant below), or that repeat the run, if that is all it takes (`migration_incomplete`). `[]`: nothing to run, or a person must look |
| `rollback` | array or null | `[{step, ok, message}]` in execution order; `null` when no rollback ran |

**Not counted in `state` (decided):** `unchanged` and `rolled_back` ignore exactly these five harmless leftovers:

1. the shared WP-CLI state directory (`/var/cache/e2sp/wp-cli`), which `--setup` creates on first use and nothing removes;
2. the root-owned directory for HTTP-01 tokens, `/var/lib/e2sp/acme`, which `--ssl` creates on first use and nothing removes, and the token in its `.well-known/acme-challenge/` after an acme.sh that was killed at its time limit: public by design, and only acme.sh knows its name;
3. the settings of an acme.sh registration from before the run (install paths, reload command), which a failed `--ssl` has updated. `spawn` puts its webroot back; if that fails, the state is `partial`. `update` keeps it, and with it the challenge locations that it has just added to an old config: its renewals may need them, and without them it would fail silently;
4. what acme.sh keeps under `/root/.acme.sh` once a failed `--ssl` (`spawn` or `update`) has unregistered the domain: `<site>_ecc/` (key, certificates, `<site>.conf.removed`; no renewals), which a later `--ssl` reuses or replaces, and its account at the CA, made on first use. Same with the real acme.sh 3.1.8;
5. the webroot of an acme.sh registration from before the run that an `update --ssl` on a site with HTTPS moved from the site directory to `/var/lib/e2sp/acme` (`settle_left_over`), if another part fails then: `update --wp --ssl` on a site that has WordPress is `unchanged`. It is wanted, the config served that directory before, and a repeat has nothing to do; the log says it.

**Invariant: e2sp's rollback and `recovery` never destroy anything this run did not create.** So a failed spawn names its exact leftovers, e.g. `rm -r /var/www/html/<site>`, and never `e2sp delete --force`: that removes everything carrying the name, including an acme.sh registration that existed before. (`delete` itself removes what the user asked for; its recovery may repeat that command.) If others than root can replace the site directory or one above it (open modes of `/var/www/html`), there is no command for it: `rm -r` goes by path, so root would remove whatever they have put there since. A person must look.

**One exception (decided): `wordpress_incomplete`**, with `migration_incomplete` the only `unchanged` with `recovery`. The command deletes the tables that an earlier, interrupted `core install` left, as `--setup` can never work before that. It is only given if the database has nothing but tables of WordPress itself, all empty (no routine, event or trigger either), the site's account may see all of it, and no other site may use it ([J5.3](#j53-update---setup---json)). Not noticed, accepted: rows that another session has not committed yet, and rows of a MyISAM table whose index file is damaged. e2sp never runs it itself.

**Run `recovery` immediately, before any other run for this name; otherwise discard it.** Later, the same path or database name can belong to a new site, and the database that `wordpress_incomplete` empties can hold a finished one.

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
| `update` | `site`, `url`, `php_version`, `ssl`, `steps`, `wordpress`; `status`: `changed`, `unchanged`, `undone`, `failed`, `skipped`. Details in [J5.2](#j52-update---json) and [J5.3](#j53-update---setup---json) |
| `migrate-acme` | `sites`: `[{site, status, code, state, messages}]`; `status`: `changed`, `unchanged`, `failed`, `skipped`. Details in [J7](#j7-migrate-acme---json) |

`steps` is `[{step, status, code, messages}]` in execution order for both; `code` is an error code when `status` is `failed`, the reason when it is `kept` ([kept codes](#codes)), else `null`; both have `messages`. **`absent`**: it was not there, the goal is reached. **`skipped`**: wanted, but not done (e.g. because an earlier step failed), the goal is not reached. Never use one for the other: one consumer reads the `steps` of all commands. **`kept` is no failure**: the thing is, or may be, there, `ok` stays `true`, and a consumer that needs everything gone must look for it. A step code can repeat (`delete` removes an active and a deactivated config). `nginx_reload` is listed only when the final `nginx -t` or reload **failed**.

### Codes

`tests/golden/json/codes.txt` lists all of them; the README explains each, the enums in `cli::outcome` say where they belong.

- A refusal before the first change is `unchanged`. `internal_error` is `unchanged` for `list`, else `partial`, `spawn` after its rollback included. The states of later failures: [J2.1](#j21-spawn-rollback-state-and-recovery), [J4.1](#j41-activate--deactivate---json), [J4.2](#j42-delete---json), [J5.2](#j52-update---json).
- **File, profile or host (decided):** `config_invalid` if `/etc/e2sp/config.toml` is at fault (also a bad name of another profile), `profile_invalid` if the requested profile is missing or unfit (a timezone PHP does not know included), `setup_preflight_failed` if the host is.
- `invalid_site_name` only if the name itself is not valid or too long; a missing directory e2sp needs is `filesystem_failed`.
- **Two rules (decided, both stay):** a failed removal in `delete` is always `delete_incomplete`, whose steps have the causes; one failed entry in `update` gives its own code, several give `update_failed`.
- Not errors (`ok: true`): nothing to delete, nothing to toggle, no update requested.
- A failed acme.sh rollback is only in `rollback[]`, not a warning.
- New reasons of a `kept` step need no version bump; consumers treat an unknown one as "still there, a person decides".
- A time limit has no code of its own: the code names the step, the message says it timed out.

### Compatibility

- No version bump: new fields, codes, `status` and `state` values. Consumers must ignore unknown fields and treat unknown codes and values as generic: an error code as a failure, a `state` as `partial`, a warning as information.
- `result` may be set when `ok` is false, and may then hold the only copy of a password.
- The README names all three `state` values and the shape of `rollback` from the start.
- A situation keeps its `error.code`; finer detail comes in new fields, new codes are for new situations.
- `schema_version` + 1: removing or renaming a field or code, changing its type or meaning, or changing the code or exit code of a situation. One number for all commands; consumers stop on a higher one.
- `message`, `details`, `messages` and stderr can change at any time.

### Contract tests

For **every** `--json` test:

1. **One helper:** stdout is one JSON value plus one newline; `ok` ⇔ exit 0; `error` is null ⇔ `ok`.
2. **Strict structs** per result type with `deny_unknown_fields`. Trap: serde accepts a *missing* `Option` field. Add `#[serde(deserialize_with = "Option::deserialize")]` to each one; then a missing field fails (checked).
3. **Append-only lists** of all error, warning and step codes in `tests/golden/json/codes.txt`: a test compares it with the source, so a code cannot change in one place only. A change in both passes: the review must refuse removed lines.
4. **Outcomes per command:** success, no-op, refusal, not root, usage error, `/dev/full`, closed reader, signal.
5. **Hostile child output:** a fake acme.sh that prints ANSI codes, NUL, invalid UTF-8, JSON-looking text and several MB.
6. **Passwords:** each one only in its `password` field, never in other fields or on stderr.
7. **Every command of `--help`** answers `--json` with a document of its name, and has a section in the README.
8. **The README:** its JSON examples pass the strict structs, its shell examples run as written in Docker, each branch of them, and it names every published code (`tests/readme_examples.rs`).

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
| `src/cli/migrate.rs`, `src/cli/migrate/*.rs` | `migrate-acme`: which sites, each site, a last look, `result` and `recovery`; `hint.rs`: the warnings of other commands |
| `src/cli/recovery.rs` (pure) | `state`, `recovery` and rollback report of a failed `spawn` |
| `src/utils/term.rs` | `out!`, `out_part!`, `err!` macros |
| `src/utils/diag.rs` | Thread-local recorder of warnings, error lines and what a step took back |
| `src/utils/host_lock.rs`, `src/cli/locking.rs` | Host lock; its CLI side |

Rules:

1. `CommandError::report(code, state, text)` prints `text` to stderr and returns the error (`CommandError::new` only returns it). `message` = first non-empty line without `✗ ` (or clap's `error: `), `details` = the other non-empty lines. `not_root` sets its text explicitly (`message`: "This command must run as root (use sudo)", `details: []`): its banner starts with a line of dashes. Mark the type `#[must_use]`.
2. Commands return; only `main` ends the process.
3. `Secret` must not implement `Serialize`; its `Debug` prints `***`. In the document only `UserReport::password` shows it.
4. In JSON mode, code that prints a password prints `Login: see the JSON result` instead.

**Checked with prototypes** (nix 0.32, serde_json 1.0.157): after `as_fd().try_clone_to_owned()` and `dup2_stdout(stderr)`, `println!`, an unflushed `print!` and a child's stdout landed on stderr and only the JSON on stdout. Children do not inherit the saved descriptor. A caught panic still produced a document, even with stderr broken.

Rejected: a `Reporter` trait passed everywhere. It touches most signatures and does not cover child processes.

## Design notes

The numbers are those of the phases; code and tests refer to them.

### J0: Groundwork, human mode too

- **No partial files** (`utils::fs_new`): a failed write or `chmod` removes the new file or directory, a failed append cuts the config back. Only a directory e2sp created itself counts as created, and a path someone else swapped in is never removed. `restore_nginx_config` skips the write if the config already has the old content: on a full disk an intact config was reported as broken.
- **nginx limits:** `NGINX_TIMEOUT` = 60 s, `NGINX_OUTPUT_LIMIT` = 64 MiB per stream. Measured (nginx 1.26): `-t`, `-T` and reload take about 0.2 s with 300 HTTPS sites, under 2 s with 3000; an unresolvable upstream name fails by itself after 10 s; a dead first DNS server costs 5 s per name. A cut `nginx -T` is refused, so `delete` changes nothing. The message of a timeout never shows the stdout of `-T`: that is the whole configuration. After a reload killed at its limit normally nothing was reloaded, but it is not certain (`ReloadError::TimedOut`).
- **Reload after a rollback:** only if nginx may have loaded the site (`SpawnSteps::NginxReloaded`), and after everything is removed, so that a slow nginx or a Ctrl-C keeps nothing from being removed. **Not covered:** someone else reloads nginx between the config's creation and the spawn's own first reload, and the spawn then fails (e.g. acme.sh's cron); the running nginx rejects a config that passed `nginx -t` (only its error log says so); Ctrl-C while the rollback's nginx call hangs.
- **Early refusals** (`cli::spawn_checks`): the creating steps keep their own checks, for another process creating the thing in between; the rollback leaves such a directory or database alone. A database that some `wp-config.php` names, or may name, is never suggested for a `DROP`.
- **Prints** (`utils::term`): a failed write is ignored, the run goes on. std resets SIGPIPE for children and opens `/dev/null` for closed descriptors. libtest does not capture direct writes, so `cargo test` output is noisier.
- The human golden files cover the common paths, not every message: add a case for a failure path before restructuring it.

### J1: JSON core

- **`StdoutGuard`:** descriptor 1 is never switched back, so text still buffered at exit goes to stderr. A child that inherits stdout writes to stderr and does not get the saved descriptor (close-on-exec).
- **Panics** (`cli::panic_guard`): `guarded` wraps everything but writing the document, in both modes: exit 1 instead of 101. The hook prints place, version and thread; the message only if it is a constant of the program, since one built at run time can quote a password. **Not covered:** a second panic while unwinding, or a stack overflow, aborts: killed by a signal, stdout empty. A profile with `panic = "abort"` does not compile.
- **Slow readers:** `write_fully` waits on `WouldBlock` without a limit, as a blocking write would.
- **Lost login, human mode:** `print_setup_summary` writes the block straight to the descriptor (`term::write_stdout`). If that fails and a password was generated: exit 1, no rollback, one command per such user on stderr. A full non-blocking pipe counts as failed at once. Not detectable: text the system took but nobody read, and `>&-` or `/dev/null`.
- **Reset command:** `wp user update <user> --skip-email --prompt=user_pass`, sandboxed as e2sp itself runs it. Without `--skip-email` WordPress mails the user. An empty answer changes nothing; WP-CLI shows the new password, and the note says so (checked, WP-CLI 3.0.1).
- `warnings` has no limit on the number of entries, and `path` is never cut: tools need them.
- **Raw nginx output:** `reload_nginx` passes nginx's stderr on unquoted. Only root-written configs influence it. In the document it goes through `SafeText`.
- **Known:** the text of an unknown timezone names the profile's value, so it is in `error.message`. No other refusal shows a value from the config file.

### J2.1: `spawn`: rollback, state and recovery

- `cli::spawn`: `check_spawn` changes nothing, `provision` creates and records but never rolls back, `transact` calls `revert_site_spawn` at most once, after an error or a panic, and not without a completed step. A panic in the rollback goes on to `panic_guard`: no second rollback.
- **First reload killed at its limit:** the rollback reloads nginx, as it may have got the signal at the last moment and would go on serving the site.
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
| `acme_registration` | `<resolved acme.sh path> --remove -d <site>`, with `--ecc` for a certificate with an ECC key (acme.sh's default): without it acme.sh may look in the directory of an RSA one |
| Webroot of an `acme_registration` from before the run | none: `--remove` would take what is not this run's. The step's `message` has the file and the line to put back |
| `site_directory`, `ssl_directory`, download directory | `rm -r <path>`; none for a site directory that others can replace (`safe_dir::is_out_of_reach`) |
| `nginx_config` | `rm /etc/nginx/conf.d/<site>.conf` |
| `nginx_config` or `nginx_reload` | `nginx -t && nginx -s reload`, always last. Also after a failed config removal: the rollback does not reload then |

- **Lost login (decided):** an error without rollback, `wordpress_setup_failed`, `partial`, no recovery. It exists in human mode only, so code and state never reach a document.
- **Not counted as left:** acme.sh keeps key and certificate files after `--remove` (reused by the next `spawn --ssl`); an acme.sh registration from before the run (its step is `ok` once it has its webroot back, and comes first, before the config that serves the new webroot goes).

### J2.2: `spawn --json`

- **Warnings** (`utils::diag`): one list per thread, drained once by `main::with_document`, after `panic_guard`, and put in front of the command's own, after a failure and a panic too.
- **Decided:**
  - The document escapes control characters from U+007F on, line separators (U+0085, U+2028, U+2029) and invisible or text-reversing characters as `\uXXXX`: some readers split lines there (Python's `splitlines`), terminals obey some. Parsed values are the same.
  - A secret in the WP-CLI output of an error becomes `***`, in human mode too (`WpCliError::redacted`; `utils::redact` cleans the text first, or cleaning would put the halves of a secret together): PHP of the site can write anything there. Every secret of the run, not only the step's own. Only the exact value, from 8 bytes on; an escaped or cut form is not recognized.
  - A lost document of a success always says that the site was created and stays; with generated passwords, the reset commands follow. After a `partial` failure the `recovery` commands follow.
  - A `.conf.deactivated` that is not e2sp's (or no regular file) is `site_not_managed`, as for the other commands: `activate` would refuse it.
  - A deactivated site is `site_deactivated` with the `activate` hint also if its directory exists, as it normally does, in human mode too. An active config is `site_exists`; a directory alone is `leftovers_found`, as for `delete`: to `update` and `activate` it is no site either (`site_not_found`).
  - What nginx says about a failed reload is printed apart, so the document adds it: to `details`, and to the `nginx_reload` step of the rollback (`ReloadError::with_output`, `sites::StillLoaded`).
  - The log says `Login: see the JSON result` where the login would be.

### J3: Host lock

- **Why:** runs for the **same** site removed or rewrote each other's files, and a removed config broke runs for **other** sites: nginx expands `conf.d/*.conf` first and then opens each file, so its `nginx -t` failed on the missing one and a healthy spawn was reverted (seen in 4 of 60 runs of four parallel failing spawns, J0.3).
- **Lock:** `flock` on `/run/e2sp.lock` (0600), `File::try_lock` every 500 ms, monotonic clock. Only `WouldBlock` means "held". The file is opened anew for each attempt, with `O_NOFOLLOW`, and must be a regular file of root. A mode with group or other bits (e.g. after `sudo touch`) is tightened to 0600 through the descriptor: whoever can open the file, even only to read, can lock it. **Remaining gap:** a descriptor opened before that still can, until its process ends. The file holds pid, start and command for messages only: untrusted text, never a basis for a decision. Creating it does not count as a change (`unchanged`).
- **Hard to misuse:** the lock itself is private to `utils::host_lock`; a command runs as a closure inside `with_lock`, so no caller can drop it too early (`let _ = …`).
- **Order:** before it only root, acme.sh, WP-CLI phar and config file; after it everything about the site. Do not move a check out. A new command locks unless `run_command` exempts it. Freed before `spawn`'s login summary and before the document.
- **Frees itself:** return, panic, signals, `kill -9`. Checked: during `acme.sh --issue` only e2sp has the file open (close-on-exec), and after `kill -9` the lock is free at once. acme.sh itself then gets SIGTERM, but its current child (e.g. `curl`) lives on **until it ends by itself**, not just a moment; WP-CLI's PHP was gone within a second.

**Why 2470 s:** a run that hangs in its longest step and then hits every limit of the rollback still ends in time (rows checked against the code; `constants.rs` breaks the build if a limit outgrows the wait):

| Part | Constant | Seconds |
|---|---|---|
| Longest single step | `max(ACME_ISSUE_TIMEOUT, WP_CLI_NETWORK_TIMEOUT)` | 900 |
| Rollback, acme.sh: `--remove`, once per kind of key (a run registers one) | 2 × `ACME_LOCAL_TIMEOUT` | 600 |
| Rollback, database: connect, `DROP`, `REVOKE`, then connect and `KILL` | 5 × `DB_IO_TIMEOUT` (it also limits each connect as a whole) | 600 |
| Rollback, nginx: `-t`, reload | 2 × `NGINX_TIMEOUT` | 120 |
| Check for challenges, before WordPress | `CHALLENGE_CHECK_TIMEOUT` + 30 | 90 |
| Wait for PHP to see that a site is closed, before WordPress (only if its name is used again) | `GUARD_LIVE_TIMEOUT` + `GUARD_REQUEST_TIMEOUT` | 70 |
| **Sum** | | **2380** |
| Room for the steps that ran normally | `NORMAL_STEPS` | 90 |

This is the worst case: a language download that hangs after the database exists. A hung certificate request has no database yet: 900 + 600 + 120 = 1620 s for `spawn`, 2220 s for `update --ssl` (up to 9 nginx commands and two checks for challenges). An `update` that hangs after its certificate adds up to 1900 s at most: 900, 600 for the database, three checks for challenges (270), three whether HTTPS works (3 × 20: `HTTPS_LIVE_TIMEOUT` + 2 × `TLS_PROBE_TIMEOUT`, e.g. for the address of the wizard) and 70 for PHP. All three sums, each with the 90 s, are in `constants.rs`. The non-admin user is one local step (300 s). The rollback also reloads after a *first* reload killed at its limit, but then those 60 s replace the longest step. A run in which every step hits its limit needs about two hours; waiting for that helps nobody. `delete` alone stays below it even if everything hangs: nginx 4 × 60 s, acme.sh 3 × 300 s (`--info`, two `--remove`), MySQL 10 × 120 s (look for leftovers: connect, `SELECT`, connect, `KILL`; drop: the five of the table and a `SELECT`), 2340 s in all.

- **Tests of the 60 s nginx limit** overlap on purpose, or their hangs would add up (six runs: 60 s → 6 min). They delete the lock file as soon as a run has it (`let_the_next_run_overlap`), so the next run locks a new file: no switch in e2sp, and it shows why nobody else may delete the file.
- **Not covered:** see the README. New for callers: two runs of one name no longer collide, but the lock does not reserve a name, so "it was free before my run" proves nothing if another caller may use it too.

### J4.1: `activate` / `deactivate --json`

- **An error with a result:** `CommandError` holds a boxed `CommandOutput` (`result`, `warnings`, `if_lost`) that is not serialized as part of `error`. `with_output` sets it, `with_recovery` sets `recovery` without a rollback. A lost document prints `recovery`, then `if_lost`. `delete` and `update` use the same.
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

### J4.2: `delete --json`

- **Open, waits for the user:** which resources `delete` may remove, see "What `delete` may remove" in [`wp-auto-setup.md`](wp-auto-setup.md#follow-ups). The contract is ready for the safer rule: a resource that is not proven to be the site's becomes a `kept` step with a new reason code, exit 0, `ok: true`. The README already says that later versions may keep more. What the rule must bring along:
  - **A repeat changes its answer:** after a successful `delete` that kept something, the same command finds leftovers without a config and is refused with `leftovers_found`, exit 1, where it is `existed: false`, exit 0, today. The README announces it.
  - **`recovery` must differ:** `delete <site> --force` would remove what this run kept because it was not proven. After such a run `recovery` must not contain `--force`: name the exact rest, or `[]`.
- **`removed` is never said of something that was not there,** or the rule above would later turn it into another status. So the document tells a missing site directory and a missing database as `absent`, although the text only says `ok`. `db::drop_database_if_present` asks before the drop: the note of `DROP DATABASE IF EXISTS` is missing with `sql_notes = 0` or `max_error_count = 0`, and MariaDB is going to remove `sql_notes`.
- Codes of failed steps: `site_directory`, `nginx_config`, `ssl_directory` → `filesystem_failed`; `acme_registration` → `ssl_failed`; `database` → `database_failed`, also when it is not dropped because nobody can tell which sites use it. A grant that stays is only the warning `grant_not_revoked`, exit 0.
- Nothing to delete → `ok: true`, `existed: false`. `steps` has only a `kept` database that another site uses, so that "is anything left?" has the same answer in every run, a failed `nginx_reload`, and the two `absent` entries of the next lines.
- **Temporary configs** (`nginx::temp_files`: `conf.d/.<site>.conf.<pid>.<hash>.tmp`, regular files of root), left by a run killed while it replaced the config, are removed, one `nginx_config` entry each. If the site does not exist: one `absent` entry with a message, `existed: false`.
- **A grant without its database** (a run killed between `DROP` and `REVOKE`) is revoked in every `delete`, also when nothing else of the site exists, but never if another configured site may use the name, or if the database exists. The `database` step is then `absent` with a message, **not `removed`**: no data was there. `existed` stays `false`: a grant alone is no site. If the revoke fails: warning `grant_not_revoked`, exit 0.
- **Nothing to delete reloads nginx too** (`nginx -t`, reload; silent if both work): after a `delete` killed before its reload nothing is left on the disk, but nginx still serves the site, HTTPS included, and a repeat must end that. If it fails: rows 1 and 2 below with `existed: false`, also `partial`: this run changed nothing, but e2sp cannot prove that nothing of the site remains. In human mode this is exit 1 as well (was 0), also with a stopped nginx.
- Outcome after the removals (state always `partial`):

| Removals | Final nginx | `error.code` | `recovery` |
|---|---|---|---|
| all fine | `nginx -t` fails | `nginx_config_failed` | `[]`: a person must fix the config first |
| all fine | reload fails | `nginx_reload_failed` | `nginx -t && nginx -s reload` |
| one failed | fine | `delete_incomplete` | `e2sp delete <site> --force` |
| one failed | `nginx -t` fails | `delete_incomplete` | `[]`, as above |
| one failed, and the site directory is refused | fine; reload fails | `delete_incomplete` | `[]`; only the reload: a person must look at the directory |
| one failed | reload fails | `delete_incomplete` | `e2sp delete <site> --force`, then `nginx -t && nginx -s reload` |

- **`recovery` works as pasted:** it names the full path of the program unless `e2sp` on the `PATH` is the same file. It is left out if `delete --force` would be refused: the site's config is gone and another site's name differs only in letter case, or the site directory is somebody's private one or behind a planted symlink (`sites::may_remove_site`). The other parts are removed all the same.
- **Repeating `delete --force` goes by the name:** it would also delete a site created in the meantime. Help and README say so, and that `recovery` expires at once.
- `message` of `delete_incomplete` is its own line (`Site '…' was only partially deleted`), and `details` has the errors of all failed steps: the first printed line would be about nginx, and after a failed reload the text never says that the delete is incomplete (unchanged).
- Refused leftovers → one per entry in `details`, `recovery: []`: they may belong to someone else.

### J5.2: `update --json`

- **One list** (`Records`, `cli::update_steps`), one record per part in execution order: `--php`, `--ssl`, the final nginx action if it failed, `--wp`, the URL switch, `--setup`. Nothing about nginx or acme.sh may come between `--wp` and `--setup`: a WordPress that nobody has installed belongs to whoever opens it first. The final nginx action, re-run hints, exit code, error and `steps` come only from it. A retried restore belongs to the step that left the config modified. A replaced `--ssl` step has a record in front of the others: it is decided before them.
- **Error text:** `diag::error_line` prints and records. Of a failed setup in human mode only the cause is recorded: the lines after it can hold a password.
- **What was taken back** is recorded where it happens (`diag::record_undone`: the one function that restores a config, and the removal of the SSL directory, the registration and the database), so the order is that of the run and no caller can forget it. `Records` collects it after each part.
- **Registration:** if an `ssl` step is undone at the end, the acme.sh registration stays, like the certificates. `recovery` removes both, with the commands of `spawn` (`Left`), but the registration only if there was none before the run (`check_ssl_fits`). An older one now has this run's paths (README).
- **Known:** `recovery` is `[]` if something could not be removed where it was being created, before the step had it: a new SSL directory whose mode could not be set (`Leftover`), a database whose grant failed. The log says what is left.

**After the run, `ssl`, `php_version` and `url` are read from the config on disk**, never from the request: an undone change must not show up as done. `null` if unreadable. `ssl` and `php_version` use the detection of `list`. **`url` is `https` only if e2sp's HTTPS block is active on port 443 with e2sp's certificate** (`https_block_in`), as for `--setup`: with a disabled or edited block `ssl` is `true`, as in `list`, but only `http` is sure to work. `wordpress`: `null` unless `--wp` or `--setup` was requested and `wp-config.php` exists at the end. With `--wp` alone: `installed: false` if this run added the files, also if a later part of the step failed, `null` if they were there before; `users: []`.

**No update requested:** name, nginx configuration and site are checked as in every update (or a script that builds an empty flag list gets a success for a site that does not exist); then `ok: true`, `steps: []`, everything else except `site` is `null`. No reload.

**Failed steps:**

| Step | Cause | Code | State |
|---|---|---|---|
| `php` | config not readable or not writable | `filesystem_failed` | unchanged |
| `php` | config cannot be rewritten (`set_php_version`) | `php_undetectable` | unchanged |
| `php` | `nginx -t` fails after the switch | `nginx_config_failed` | rolled_back; partial if the restore failed |
| `wordpress` | `wp-config.php` exists | `already_enabled` | unchanged |
| `wordpress` | `--setup` was given, and a part before it failed: nobody would finish the installation, and anybody could | none: `skipped` | unchanged |
| `wordpress` | the uploads directory would be created through a symlink | `filesystem_failed` | unchanged |
| `wordpress` | database exists | `database_exists` | unchanged; partial if it appeared after the check |
| `wordpress` | database cannot be checked; its name is too long | `database_failed`; `invalid_site_name` | unchanged |
| `wordpress` | download, or a damaged archive | `wordpress_download_failed` | partial: files may be there |
| `wordpress` | the archive cannot be written to `/tmp` (curl's exit code 23, e.g. a full disk), or an intact one cannot be extracted (`tar -t` can read all of it: `sites::archive_is_intact`), e.g. no permission or a full disk; same in `spawn` | `filesystem_failed` | partial: files may be there |
| `wordpress` | database not created | `database_failed` | partial: files stay |
| `wordpress` | `wp-config.php`, uploads directory or ownership | `filesystem_failed` | partial |
| `ssl` | e2sp's HTTPS block is commented out (or only its `listen`), or not live (expired certificate included), or that cannot be checked | `https_not_working` | unchanged |
| `ssl` | the config has TLS that e2sp does not recognise (edited, not e2sp's), or only e2sp's marker or a mention of the SSL directory (`ExistingSsl`) | `already_enabled` | unchanged |
| `ssl` | SSL directory exists, the config does not refer to it, and no other config uses it, by name or through symlinks (`nginx::dir_use`: `nginx -T`, `conf.d`) | `leftovers_found` | unchanged |
| `ssl` | the same, but another config uses it, or that cannot be checked: no `rm` is suggested, it would break nginx for the whole host | `files_in_use` | unchanged |
| `ssl` | registration cannot be checked | `ssl_failed` | unchanged |
| `ssl` | directory for challenges refused, or config not writable | `filesystem_failed` | unchanged |
| `ssl` | challenge locations added to an old config, then `nginx -t` or the reload fails | `nginx_config_failed`, `nginx_reload_failed` | rolled_back; partial if they could not be taken back and loaded |
| `ssl` | nginx does not serve the directory for challenges, or nobody can tell | `challenge_not_served` | as above; unchanged for an edited config, which is never written |
| `ssl` | SSL directory not created | `filesystem_failed` | unchanged; partial with `Leftover` |
| `ssl` | certificate not issued or installed | `ssl_failed` | rolled_back; partial if the directory or the new registration stayed (then the new challenge locations stay, too), or if the locations could not be taken back |
| `ssl` | config not read or not extended | `filesystem_failed` | as above; partial if the restore failed |
| `ssl` | `nginx -t` fails with the HTTPS block | `nginx_config_failed` | same |

- **`https_not_working` has its own code (decided):** `already_enabled` sounds harmless, so a tool would take an expired certificate for done.
- PHP already at that version: `unchanged`, no error, but see the next point. SSL not tried because PHP failed: `skipped`, not a failure of its own.
- **nginx always gets a reload in this run.** If no step changed the config, `update` runs `cli::catch_up` as `delete` and the toggles do: silent if it works, human mode too, not for "no update requested"; before `wordpress_urls` and `setup`. Else the repeat of a run that ended before its reload says "nothing to change" while nginx runs the old PHP version. Also if a step failed (`--php X --wp` on a site that has WordPress), unless that step left the config modified. If it fails (and is no known fault, see `CheckFailed` below): step `nginx_reload`, `failed`, with its code; state `partial`; `recovery`: see "Combining".
  - **With `--ssl` on an existing HTTPS block, the reload comes before `check_site_https`** (`UrlSwitch::prepare`), and not again at the end. If it fails, nobody can tell whether HTTPS works: `nginx_reload` is `failed` as above and `ssl` `skipped` (`UrlSwitch::NotLoaded`); the other steps still run.
  - **At most one `nginx_reload` entry per run:** if the reload after the steps fails too, it joins the first (messages of both in order, the later code, the worse state). If only the first failed, the entry stays, next to e.g. a `php: changed` that is live by then: exit 1 is right, as HTTPS was never judged.
- **`--ssl` on a site that already serves HTTPS is a no-op** (exit 0, `UrlSwitch::AlreadyEnabled`): `ssl` is `unchanged`, `ok: true`. Same with other flags, `--setup` included. Only the refusals in the table fail (exit 1).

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
| any `Restored` | also turn `changed` of `php` and `ssl` into `undone`; `ssl` files stay on disk, and so do challenge locations added in this run |
| any `RestoreFailed` | `php` and `ssl` stay `changed`: the modified config is still there |

**URL switch** (item A, `https_urls.rs`), entry `wordpress_urls`:

| Outcome | Status | Also |
|---|---|---|
| Not requested, static site, `ssl` failed or undone, WordPress added in this run (also by a `wordpress` step that failed after it wrote `wp-config.php`), `--setup` given | no entry | |
| All switchable URLs switched | `changed` | warning `wordpress_url_kept` per URL left on purpose |
| Nothing to switch | `unchanged` | same warnings |
| Multisite | `unchanged` | warning `wordpress_multisite` |
| WordPress not installed yet | `unchanged` | there is nothing to switch yet |
| Site or WP-CLI cannot be asked, certificate new | `skipped` | warning `wordpress_urls_unknown`; `ok: true`, exit 0 as today (decided): consumers check for `skipped`, see the README |
| The same, HTTPS set up before and live (`UrlSwitch::UrlsUnknown`) | `failed` | `wordpress_urls_failed`, state unchanged: `ssl` is `unchanged`, as HTTPS works |
| The same, HTTPS not live or nginx not reloaded | `skipped` | warning `wordpress_urls_unknown`, next to the failed `ssl` or `nginx_reload` |
| Postponed because the reload failed | `skipped` | |
| A URL is to be switched, but HTTPS is not live (expired certificate included) | `failed` | `https_not_working`, state unchanged: one code for dead HTTPS, whatever the stored URLs are |
| Any URL not switched (write failed, read-back failed, a plugin overrides it) | `failed` | `wordpress_urls_failed`, state unchanged only if every write failed and both database rows are what they were; else partial (also for an overridden value: the option was written) |

In a **resumed** switch and in the no-op the SSL step does not run (`UrlSwitch::replaces_ssl_step`): `ssl` is `unchanged`, then `wordpress_urls` with what was found. If HTTPS is not live (`UrlSwitch::NotLive`), `ssl` fails with `https_not_working` and `wordpress_urls` still reports what was found. Each URL is written independently, so a `failed` `wordpress_urls` may have switched one of them.

**Combining:**
- `error.code`: the code of the only `failed` entry, or `update_failed` with several. `skipped` and `undone` do not count.
- `message`: the first line of the first `failed` entry; `details`: the other error lines in order.
- `state`: `partial` if any entry is `changed`, if a failed one is `partial`, if `ssl` was undone (its files stay), if the restore failed or with `MaybeNewPhp` after a restore; else `rolled_back` if anything was undone or rolled back; else `unchanged`.
- `recovery`: after `ReloadFailed`, a failed reload before the steps (also if a second failure joined it and has another code), or `Restored` with `MaybeNewPhp`, `nginx -t && nginx -s reload`. After `ReloadFailed` with a `changed` `ssl` then also `e2sp update <site> --ssl` (`needs_ssl_again`): it moves an earlier registration out of the site, or warns, and switches the WordPress URLs. After `Restored` with an `ssl` step that is undone, or whose own restore had failed (it keeps the certificates then), before that `acme.sh --remove -d <site> [--ecc]` (only a registration of this run) and `rm -r /etc/nginx/ssl/<site>`, both only if the config no longer refers to the directory (`removable`). A failed step: the same commands, or those for the database, for each failed entry of `rollback`. Else `[]`, and always after a failed last restore: a person must repair the config.
- `error.rollback`: what was taken back, in execution order; `null` if nothing was tried. `rolled_back` never comes with `null`, as in the other commands. The same shape and step codes as for `spawn`:

| What ran | Entries |
|---|---|
| A step restored the config itself (`php`, `ssl`; also the challenge locations of `ssl`, after its registration) | `nginx_config`, `ok` by the result |
| Failed `ssl`: new SSL directory and new registration removed | `ssl_directory`, `acme_registration`, each only if tried; a registration from before the update is not touched and has no entry |
| Failed `wordpress`: the database of a `wp-config.php` that was not written is dropped | `database`; as for `spawn`, failed also if only the grant stays |
| `NginxApply::Restored` / `RestoreFailed` | `nginx_config`, `ok: true` / `false` with the cause. A second try after a step's own failed restore is a second entry |
| Reload after a restore | `nginx_reload`, only if one ran: after the challenge locations were taken back. If it fails, `recovery` has the reload. With `MaybeNewPhp` none runs, and it is in `recovery` |

### J5.3: `update --setup --json`

Entry `setup`. `installed` and `users`:

| Outcome | Status, code | `installed` | `users` |
|---|---|---|---|
| All steps done | `changed` | `true` | all, `created: true` |
| Skipped because a step or nginx failed | `skipped` | `false`: this run checked it, or added the files; `null` if it found an interrupted setup on a closed site | `[]` |
| Second check: already installed | `failed`, `wordpress_already_installed` | `true` | `[]`: these passwords are not the site's |
| Second check: no `wp-config.php` | `failed`, `not_wordpress` | object is `null` | |
| Second check could not run | `failed`, `setup_preflight_failed` | `null` | `[]`: `core install` never started |
| Closed site: PHP runs another `wp-config.php` | `failed`, `php_unavailable` | `null` | `[]`: the same |
| Second check: an interrupted install, or one with unexpected users | `failed`, `wordpress_incomplete` | `null` | `[]`: the same |
| `core install` never started | `failed`, `wordpress_setup_failed` | `false`; `null` as above | `[]` |
| `core install` started, any failure | `failed`, `wordpress_setup_failed` | `null` | all; administrator `created: null`, others `false` |
| `core install` says already installed | `failed`, `wordpress_already_installed` | `true` | `[]` |
| A later step failed | `failed`, `wordpress_setup_failed` | `true` | all; `created` is `true` for finished steps, `null` for the failed one, `false` for steps not reached |

- `profile` is the requested one in every row.
- `wordpress` is `null` without a `wp-config.php` only if `users` is empty: a file that disappears must not take the only copy of a password with it.

- **Credentials are left out only when it is proven that this run's `core install` never started or did nothing.** Proof of "never started" is `NotFound`, `Insecure`, `InsecureParent` or `Io`. **`Spawn` is not proof:** it is also returned after the command ran, even after exit 0 ("writing stdin of…", `bounded_process.rs:652`). Match the variants without a wildcard, so a new one must be classified.
- **Interrupted install** (`cli::setup::incomplete`, `utils::wp_tables`; both checks). `core install` creates its tables first and stores the address later; WordPress refuses everything in between ("One or more database tables are unavailable"), its own installer included. Measured by cutting the real `core install` (WordPress 7.2) at 18 points:

| Cut | Tables | Answer of a repeat |
|---|---|---|
| before the first table | none | works |
| before the options have a row | all empty, the options table missing or not | `wordpress_incomplete`, `recovery` |
| before `siteurl` | the options have a row, e.g. only `cron` | `wordpress_incomplete`, `recovery: []` |
| later | `siteurl` is there | closed site: completed, or `wordpress_incomplete`, `recovery: []` if there are users that this setup would not have made; else `wordpress_already_installed` |

  - `recovery` also needs: every table is one of WordPress's with the site's prefix (no view, no other table), there is no routine, event or trigger, the site's account has the rights to see all that (`SEES_ALL_SQL`: a reset also deletes what it cannot see), the database is the one e2sp makes for this site, and no other site or `wp-config.php` may use it. On any doubt `[]`, and the text says why; if somebody else may use the database, it has no command at all.
  - Asked with `wp db query`: the account, server and client of the reset. `--defaults` in both: WP-CLI skips the host's MySQL option files otherwise, and in the MySQL image the client then looks for the wrong socket. If the database cannot be asked, `setup_preflight_failed` stays.
- The state of a failed `setup` is `unchanged` if `core install` never started or did nothing, else `partial`.
- Commands to finish by hand can need a secret on stdin, so they stay in `details`, not in `recovery`.
- The second user's `created` is `wp_setup::non_admin_state(plan, failed)`: `Created` → `true`, `Unknown` → `null`, `NotCreated` → `false`; after a failed `core install` it is `NotCreated`, as in the table.
- **Log and `details` are the same lines** (`document_failure_lines`), never with a password: the cause, `Login: see the JSON result`, the commands to finish by hand. The one for a second user that was not created says to use its password from the document, also one from the profile, which the caller may not know. Without `--json` only the cause is recorded, as the printed lines hold passwords.
- After a `core install` that may have worked, the text says so instead of "WordPress was not installed", which would contradict `installed: null`. Human output decides by `SetupEnd` too and shows the administrator's login, never recorded for the error: a generated password must be shown at least once.
- **Closed site** (`SetupEnd::StillClosed`, `utils::wp_guard`): the first step failed and no visitor can get in, so a repeat with the same administrator completes everything with new passwords. The text has only the cause, that command and a note that the site is closed: no login, no commands by hand, nothing for a lost document. `installed` and `users` are as in the table. The next two points are about sites whose WordPress was added without `--setup`.
- **Half an administrator:** WordPress counts as installed as soon as its options exist, then come the roles, the user and its role. So the text after such a failure has `wp role reset --all`, `wp user create` and `wp user set-role` for the administrator (`restore_roles_step`, `complete_admin_steps`): run in order they are right in every case. The first one would take capabilities from the standard roles that a plugin added: it is for a new site only.
- **"Already installed" is proof only as a line of its own** (`check_fresh_install`): WP-CLI repeats the command, title included. As a part of a line without WP-CLI's success line it is `InstallUnknown`.
- **Lost document:** a reset command for each generated password whose user exists or may exist (`created` not `false`); after `InstallUnknown` also that the user may be missing.

### J7: `migrate-acme --json`

The run is about many sites, so the shape was judged once more before it was published (2026-12-24): can a script or an agent tell which sites are not in order, why, and what to run next?

- **Which:** `result.sites`, sorted by name, one entry for each site that was to be moved, whatever became of it. In order: `changed`, `unchanged`. Not: `failed`, `skipped`. Exit 0 ⇔ all are in order. `[]`: e2sp manages no site.
- **Why:** `code`, set exactly if `failed`. `error.code` is always `migration_incomplete`, also for one site: as with `delete_incomplete`, a consumer need not count.
- **`state` per site (added in the review), set exactly if `failed`:** `error.state` is the greatest of all sites, so one site that was moved as wanted makes it `partial`. That hid whether a *failed* site is as before or half changed.
- **What next:** `error.recovery` is the command of the run itself, or empty. It is there if a repeat brings at least one more site in order without a person: `skipped`; the record written back by acme.sh; the certificate is also for a site that was moved only later in the run, and for none that failed. The whole command and not one per site, so that its success still means "all in order". It is not there for a deactivated site, although the message has two commands: activating it puts a site online that somebody took offline. Nor for `migrate-acme <site>` if its certificate waits for a site that was not asked for: that would move another site, and `messages` have both commands.
- `recovery` is empty if the run failed before the first site (`nginx_reload_failed`): the reload has just failed, nothing of this run is left, and a repeat does it again.
- `rollback` is always `null`: its steps do not say of which site they are. `state` does.
- A foreign domain below `/var/www` is a warning with exit 0: e2sp cannot bring it in order, so the exit code would never become 0. Every warning has a `path` that tells what it is about: a record of acme.sh, or a site's config.
- The other commands name `migrate-acme` in warnings (`cli::migrate::hint`): `update --ssl` if the config is older or edited, `activate`. Read from files alone: no acme.sh, no nginx, never a failure.

## Risks

| Risk | Mitigation |
|---|---|
| A spawn continues after its rollback (J2.1) | `provision` never rolls back; `#[must_use]` errors; rollback tests |
| An automation deletes data it did not create | `spawn` refuses early and never adopts an existing directory; `recovery` names only this run's leftovers and expires at once; unknown outcome → no automatic delete |
| Human output changes by accident | Golden files |
| Passwords in logs | Only on stdout, only in `password`; README on file mode and masking; D4 accepted by the user |
| nginx needs more than 60 s on a slow host | One constant; the message names the limit |
| A bug panics after `core install`: `internal_error` with `result: null`, so the generated logins are lost and no reset command is printed (accepted) | No such panic is known, and after it e2sp only runs WP-CLI and formats text. Logins would have to go through the panic guard, which hides all run-time text on purpose. `wp user update` sets new passwords (README) |
| A consumer never reads stderr and blocks e2sp while it holds the lock | Documented; other runs stop at `--wait` |
| The schema turns out wrong | Additive changes are free, anything else raises `schema_version` |

## Out of scope

Progress events, a published JSON Schema file, JSON input, a `status <site>` command, rollback on signals, running without root.
