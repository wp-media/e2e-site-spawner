# E2E Site Spawner

[![CI](https://github.com/wp-media/e2e-site-spawner/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/wp-media/e2e-site-spawner/actions/workflows/ci.yml)

CLI for provisioning and managing WordPress or static sites on the QA LNMP server fleet. The tool orchestrates nginx, filesystem layout, SSL certificates, and MySQL/MariaDB databases so that each site follows the same hardened baseline.

## Feature Highlights

- **End-to-end lifecycle** – `spawn`, `delete`, `deactivate`, `activate`, `update`, and `list` commands cover the entire site lifecycle.
- **Safe automation** – every provisioning step is tracked so the tool can roll back partial work automatically when failures occur.
- **WordPress aware** – downloads the latest WordPress build, creates a dedicated database, and generates a salted `wp-config.php` file. With `--setup` it also finishes the install through WP-CLI (admin and non-admin user, title, permalinks, …), so no setup wizard is needed.
- **HTTPS ready** – integrates with [`acme.sh`](https://github.com/acmesh-official/acme.sh) to request and install Let's Encrypt certificates, then appends the HTTPS server block to nginx.
- **Static sites supported** – `--no-wp` produces a static site skeleton backed by the bundled `default-index.html` template.
- **Site inventory** – `list` command provides a comprehensive overview of all configured sites with their status and features.

> **IMPORTANT**
>
> This binary is tailored for the WP Media QA LNMP environment documented in the [QA LNMP runbook](https://www.notion.so/wpmedia/LNMP-WordPress-site-on-Nginx-137b1ef929d14b029a940567f0605a4c). Paths, users, and services are hard-coded to match that stack. Other LNMP servers that share similar configuration might be compatible as well. However, it should be possible to use in environments with different configuration if values of constants are adapted for it.

## Prerequisites

### System requirements

- Linux host with a running nginx (the tool reloads it with `nginx -s reload`) and PHP-FPM. systemd and `sudo` are only needed for `--ssl`: acme.sh's reload hook runs `sudo systemctl reload nginx`.
- PHP-FPM: 8.5 is the default version (socket `/var/run/php/php8.5-fpm.sock`); any installed `X.Y` can be chosen with `spawn --php X.Y` or switched later with `update --php X.Y` (socket `/var/run/php/phpX.Y-fpm.sock`). Static (`--no-wp`) sites need it too, because every generated config contains `fastcgi_pass`. `spawn`, `update --php` and `update --ssl` check the socket of the version they write before changing anything and refuse to run (exit 1, listing the installed PHP-FPM versions) when it is missing; a socket only exists while that PHP-FPM version is installed **and running**.
- Root or sudo privileges. All commands exit early if they are not executed by root.
- `curl` and `tar` for downloading and unpacking WordPress (`tar` runs as `www-data` through `runuser`, from util-linux).
- `mysql`/`mariadb` server reachable at `localhost` (host constant can be changed) with a root account that can create databases and grant privileges.
- DB user `'wordpress'@'localhost'` (password `DB_PASSWORD` in `src/constants.rs`): every `wp_<site>` database is granted to it, but the tool never creates it.
- Writable directories that match the built-in paths:
  - Sites root: `/var/www/html`
  - Nginx configs: `/etc/nginx/conf.d`
  - SSL certs: `/etc/nginx/ssl` (must exist even without SSL: `delete` fails when it is missing)

### WordPress setup requirements (`--setup`)

- [WP-CLI](https://make.wordpress.org/cli/handbook/guides/installing/) phar at `/usr/local/bin/wp`. It must be a regular file owned by root, not group/world-writable (root hands it to the web server user's PHP) and world-readable (that user must read it), and `/usr/local/bin` and `/usr/local` must be root-owned and not group/world-writable (so no other user can replace it; on an old Debian host still using `root:staff` `2775`, run `sudo chmod g-w /usr/local /usr/local/bin`); `--setup` checks this before changing anything and prints the install commands when it fails. The tool never installs it:

  ```bash
  curl -O https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar
  php wp-cli.phar --info
  chmod +x wp-cli.phar
  sudo mv wp-cli.phar /usr/local/bin/wp
  sudo chown root:root /usr/local/bin/wp && sudo chmod 755 /usr/local/bin/wp
  ```

- `php<X.Y>-cli` and `php<X.Y>-mysql` for the site's PHP-FPM version (`/usr/bin/php<X.Y>`). If that binary is missing, `php` from `PATH` is used with a `⚠` warning; a PHP CLI without `mysqli` is refused before anything is created.
- `runuser` (util-linux): WP-CLI always runs as `www-data`, never as root.

### SSL requirements

- [`acme.sh`](https://github.com/acmesh-official/acme.sh) must be installed as root for any `--ssl` or `update --ssl` operation. e2sp runs the first `acme.sh` on root's `PATH`, else `/root/.acme.sh/acme.sh` (where the official installer puts it; it only adds a shell alias, not a `PATH` entry). That fallback is used only if it is a regular file (not a symlink), owned by root, executable by its owner and not group/world-writable, and `/root/.acme.sh` and `/root` are real directories (not symlinks), owned by root and not group/world-writable; otherwise it is refused (never run). The tool checks `acme.sh --version` before continuing.
- DNS must already point the requested domain to the server and port 80 must be reachable for the HTTP-01 challenge.
- A failed certificate request is recoverable: the tool inspects what acme.sh holds for the domain before issuing, overwrites leftover state from an earlier attempt (`acme.sh --issue --force`), reuses a still-valid certificate instead of re-issuing it (after `delete` or a rollback, acme.sh no longer tracks it: its registration is restored when it names the same domain and webroot, otherwise the certificate is re-issued so renewals keep working), and refuses to install anything until acme.sh has actually produced a certificate. Just fix the DNS and run the command again.
- `openssl` is used to check the validity of a certificate acme.sh already holds; when it is unavailable the certificate is assumed to be still valid.

## Installation

Install Rust 1.100 or newer (`rust-version` in `Cargo.toml`) by following the instructions at [rust-lang.org](https://www.rust-lang.org/tools/install), then build and install the CLI:

```bash
git clone <repository-url>
cd e2e-site-spawner

# Build and install to /usr/local/bin for system-wide access
cargo build --release
sudo cp target/release/e2sp /usr/local/bin/
sudo chown root:root /usr/local/bin/e2sp
sudo chmod 755 /usr/local/bin/e2sp
```

The binary is now available system-wide and can be run with `sudo e2sp` without PATH issues.

### Alternative: Install to custom location

If you prefer to use Cargo's install mechanism:

```bash
# Install to a temporary location
cargo install --path . --root /tmp/e2sp-install

# Copy to system location
sudo cp /tmp/e2sp-install/bin/e2sp /usr/local/bin/
sudo chown root:root /usr/local/bin/e2sp
sudo chmod 755 /usr/local/bin/e2sp

# Clean up temporary files
rm -rf /tmp/e2sp-install
```

### Upgrading

To upgrade to the latest version:

```bash
cd e2e-site-spawner
git pull

# Rebuild and replace the binary
cargo build --release
sudo cp target/release/e2sp /usr/local/bin/
sudo chown root:root /usr/local/bin/e2sp
sudo chmod 755 /usr/local/bin/e2sp
```

### Uninstalling

To remove the binary:

```bash
sudo rm /usr/local/bin/e2sp
```

If you originally installed with `cargo install --path .` to your user directory:

```bash
# Also remove from user's cargo bin if it exists there
cargo uninstall e2e-site-spawner
```

## Usage

All lifecycle commands require elevated privileges:

```bash
sudo e2sp --help
```

Site names are case-insensitive and stored lowercase (`Example.COM` is `example.com`). A site created with uppercase letters before this change is not reachable by its lowercased name: every command (`spawn`, `delete`, `deactivate`, `activate`, `update`) refuses the lowercased name with a letter-case hint (exit 1) and never acts on the old site; rename or remove it by hand.

Database names fold `.` and `-` to `_` (`wp_<site>`), so `a-b.example.com` and `a.b.example.com` would share `wp_a_b_example_com`: `spawn` of a WordPress site and `update --wp` refuse a name whose database name belongs to another configured site (before any change), and `delete` never drops a database that another configured site maps to (it prints `✓ Database '<db>' is used by site '<other>'; not dropped.`), unless that site is a static e2sp site (managed config, site directory without `wp-config.php`), which uses no database.

| Command | Description |
| --- | --- |
| `spawn <site> [--ssl] [--no-wp] [--php X.Y] [--setup [--profile NAME]] [--json]` | Creates a new site, sets up nginx, filesystem, default WordPress install, optional SSL. `--php` picks the PHP-FPM version (default `8.5`). `--setup` finishes the WordPress install (no wizard), with values from a [setup profile](#setup-profiles). `--json` prints the result, passwords included, as [one JSON document](#use-from-scripts-and-agents). |
| `delete <site> [--force] [--json]` | Removes nginx configs (`.conf` and/or `.conf.deactivated`), site files, SSL certificates, and the MySQL database. Refuses sites not managed by e2sp; `--force` only cleans leftovers of a site with no e2sp config. `--json`: [for programs](#delete-from-a-program). |
| `deactivate <site> [--json]` | Renames the nginx config to `.conf.deactivated` to take the site offline without deleting assets. Refuses sites not managed by e2sp. `--json`: [one JSON document](#toggle-json-output). |
| `activate <site> [--json]` | Reverts the `.deactivated` config back to `.conf` and reloads nginx. Refuses sites not managed by e2sp. `--json`: [one JSON document](#toggle-json-output). |
| `update <site> [--wp] [--ssl] [--php X.Y] [--setup [--profile NAME]] [--json]` | Switches an existing site's PHP-FPM version, adds WordPress to a static site and/or enables SSL on an HTTP-only deployment (an installed WordPress is switched to `https` URLs). `--php` has no default (omitted = keep the current version). `--setup` then finishes a not-yet-installed WordPress (no wizard), with values from a [setup profile](#setup-profiles). `--json`: [for programs](#update-from-a-program), with `--setup` including the passwords. |
| `list [--json]` | Displays all configured sites with their status, features, and management information. `--json` prints them as [one JSON document](#json-output). |

Every command but `list` also takes `--wait <SECONDS>`, see [Several runs at once](#several-runs-at-once).

Use `e2sp <command> --help` for command-specific usage text and examples.

### Several runs at once

Runs that change something take turns, whatever site they are for. A run that finds another one active says so once on stderr, `Waiting for another e2sp run (pid 1234, spawn shop.example.com, running for 95 s)...`, and starts when that one has ended, its rollback included. `list` never waits.

- `--wait <SECONDS>` (0 to 86400, default 2400) limits the wait; `0` does not wait. Then: `✗ Another e2sp run is …` (`busy`), exit 1, nothing changed, safe to repeat. The default covers a run whose longest step hangs and whose whole rollback hangs too.
- Everything about the site is checked after the wait: of two `spawn`s of one name, the second gets `site_exists`. Only root, acme.sh, WP-CLI and the config file are checked before it.
- Waiting runs are not served in order. Ctrl-C while waiting changes nothing.
- The lock is on `/run/e2sp.lock` and ends with its run, even after `kill -9`. Never delete that file while an e2sp runs: two runs could then overlap. Its text is only information; `sudo lslocks` shows who really has the lock.
- Only root may use the file: e2sp sets a wider mode back to 0600 and refuses a file of another user (`lock_failed`). Whoever opened it before that can still block e2sp until that process ends.
- **Not covered:** acme.sh's own renewal cron, anything else that changes nginx, MySQL or the site (other tools, people, the commands of `error.recovery`), and `list`, which can show a site that is just being created or removed. After a `kill -9` of e2sp, a program that acme.sh started (its `curl`) can live on without the lock until it ends by itself.
- **No time limit ends these runs, and they keep the lock:** one that is stopped (Ctrl-Z, SIGSTOP), and one whose stdout or stderr nobody reads (only `spawn`'s login summary and the JSON document are written without the lock). [What to do](#troubleshooting).

### Command details

#### `spawn`

Creates `/var/www/html/<site>` along with `/etc/nginx/conf.d/<site>.conf`. Refuses (exit 1, nothing created) a name whose site directory, `.conf` or `.conf.deactivated` already exists (`✗ Site '<site>' already exists as a deactivated site (…)` suggests `activate` or `delete`). It also refuses, before any change:

- with `--ssl`: anything at `/etc/nginx/ssl/<site>`, a dangling symlink included. An existing acme.sh registration is no obstacle and survives a rollback.
- with WordPress: an existing database `wp_<site>`, a MySQL server that does not answer, or a site name over 61 characters (the database name would exceed MySQL's 64).

The message names what exists and how to remove only that; for a database that a `/var/www/html/<site>/wp-config.php` names (or one that cannot be read), it lists those files instead of a `DROP`. So a failed `spawn` never removes an SSL directory or database it did not create.

When WordPress is enabled (default):

- Downloads the latest WordPress release from wordpress.org, or the archive set by [`[wordpress] download_url`](#wordpress-download-mirror).
- Creates a MySQL database named `wp_<site>` (punctuation replaced with `_`).
- Generates `wp-config.php` with salts and the credentials defined in `src/constants.rs`.

Flags:

- `--ssl` – triggers certificate issuance via acme.sh and appends the HTTPS server block.
- `--no-wp` – skips the WordPress install and drops in the default static `index.html`. The site still needs a live PHP-FPM socket (see `--php`): the generated config always contains `fastcgi_pass`.
- `--php X.Y` – PHP-FPM version the nginx config passes PHP requests to (default `8.5`). Must be `X.Y` with 1–2 digits per part (e.g. `8.3`); anything else is rejected with exit code 2. If `/var/run/php/phpX.Y-fpm.sock` does not exist, `spawn` exits 1 before creating anything and lists the installed versions (this applies to `--no-wp` sites too), e.g. `sudo e2sp spawn example.com --php 8.3`.
- `--setup` – installs and configures WordPress with WP-CLI as `www-data` (see [WordPress setup requirements](#wordpress-setup-requirements---setup)), so the site is ready to log in to. Conflicts with `--no-wp` (exit 2). Values come from the `default` profile (built in, overridable in the [config file](#setup-profiles)):

  | Setting | Value |
  | --- | --- |
  | Title | `<site>` |
  | Admin user / email | `test` / `admin@<site>` |
  | Second user / email / role | `non-admin` / `non-admin@<site>` / `contributor` |
  | Passwords | One per user: 24 random alphanumeric characters, printed **once** at the end (never stored, never in argv) |
  | Locale / timezone | `en_US` / `UTC` |
  | Permalinks | `/%postname%/` |
  | Search engine visibility | discouraged (`blog_public = 0`) |
  | Site URL | `https://<site>` with `--ssl`, otherwise `http://<site>` |

  Before creating anything it checks the profile, the site name (database name length), WP-CLI, the PHP CLI's `mysqli` extension and the timezone; any failure exits 1 with nothing created (except the shared WP-CLI state directory). A setup step that fails after the site was created reverts the whole spawn. On success it prints:

  ```text
  ✓ WordPress is installed and configured:
    Login:    http://example.com/wp-admin
    User:     test
    Password: <generated>  (generated; shown only once, save it now)
    Role:     administrator

    User:     non-admin
    Password: <generated>  (generated; shown only once, save it now)
    Role:     contributor
  ```

- `--profile NAME` – uses profile `NAME` from [`/etc/e2sp/config.toml`](#setup-profiles) instead of `default`. Requires `--setup` (exit 2 otherwise); `NAME` must be 1–32 characters of `a-z`, `0-9`, `_`, `-`, starting with a letter or digit (exit 2 otherwise).
- `--json` – for programs: one JSON document on stdout, everything else on stderr, see [Use from scripts and agents](#use-from-scripts-and-agents). It holds the login of both users; the summary above is not printed.

#### Setup profiles

The optional root-owned config file `/etc/e2sp/config.toml` holds setup profiles and the [WordPress download mirror](#wordpress-download-mirror). It is read once per run, and only by runs that install WordPress (`spawn` without `--no-wp`, `update --wp`) or use `--setup`; a broken file stops those runs (exit 1, nothing changed) until it is fixed or moved away. They load it before checking the site name or whether the site exists, so a broken file is reported first.

`--setup` takes its values from a profile. Without a config file only the built-in `default` (table above) exists. The optional file `/etc/e2sp/config.toml` overrides `default` and adds named profiles for `--profile NAME`:

```toml
# /etc/e2sp/config.toml   (root:root, 0600 when it holds a password, options or download_url)
[profiles.default]            # overrides the built-in default profile
admin_user = "qa"
admin_password = "…"          # omit → generated and printed once
non_admin_role = "editor"     # or non_admin = false → no second user

[profiles.rocket]
title = "Rocket QA {site}"
locale = "fr_FR"
timezone = "Europe/Paris"
blog_public = false
[profiles.rocket.options]
date_format = "Y-m-d"
posts_per_page = 20
```

| Field | Type | Built-in default | Rules |
| --- | --- | --- | --- |
| `title` | string | `{site}` | 1–200 characters, no control characters. `{site}` → site name |
| `admin_user` | string | `test` | 1–60 of `A-Z a-z 0-9 space _ . @ -`; no leading `-`, no leading/trailing/double spaces; a letter, digit or `_` in the first 50 characters, and not just `0` (WordPress refuses e.g. `.` and `0`) |
| `admin_email` | string | `admin@{site}` | Valid address after rendering `{site}`, ≤100 characters, no `&` (WordPress would store `&amp;`) |
| `admin_password` | string | generated (24 alphanumeric), printed once | 8–128 characters, no line breaks or NUL, no leading/trailing whitespace |
| `non_admin` | bool | `true` | `false` creates no second user and ignores the other `non_admin_*` fields |
| `non_admin_user` | string | `non-admin` | Like `admin_user`; must differ from `admin_user` and `admin_email` (letter case ignored, as in WordPress) |
| `non_admin_email` | string | `non-admin@{site}` | Like `admin_email`, no leading `-`; must differ from `admin_email` and `admin_user` (letter case ignored) |
| `non_admin_password` | string | generated (24 alphanumeric), printed once | Like `admin_password` |
| `non_admin_role` | string | `contributor` | `editor`, `author`, `contributor` or `subscriber` |
| `locale` | string | `en_US` | Like `en_US`, `pt_BR`, `de_DE_formal`; other than `en_US` installs the language pack |
| `timezone` | string | `UTC` | A PHP timezone identifier (checked with the site's PHP before anything is created) |
| `permalink_structure` | string | `/%postname%/` | `""` keeps WordPress' plain links; otherwise starts with `/`, no whitespace, ≤200 |
| `blog_public` | bool | `false` | Search-engine visibility |
| `[…options]` | table | none | Extra `wp option update` values: `name = string \| integer \| bool` (bool → `1`/`0`). Names `^[a-z0-9_]{1,64}$`, values ≤64 KiB; floats, dates, arrays and tables are rejected. Options owned by the fields above (`siteurl`, `home`, `blogname`, `admin_email`, `blog_public`, `timezone_string`, `permalink_structure`, `WPLANG`) are refused |

- **Precedence:** each unset field falls back to the **built-in** default, never to the file's `[profiles.default]` (no inheritance). `{site}` is allowed only in `title`, `admin_email` and `non_admin_email`.
- **Resolution:** no file → only the built-in `default` (any other `--profile` exits 1). File present → `[profiles.NAME]`, or the built-in `default` when the file does not define it; an unknown name exits 1 listing the available ones.
- **Strict parsing:** unknown keys, wrong types and invalid profile names are errors (exit 1). Errors show only line/column and the reason: a wrong-typed value is named by its type, never quoted, so no value (including passwords and option values) is printed; key names (e.g. an unknown field) may be.
- **Permissions** (checked before anything is created; violations exit 1): the file must be a regular file (symlinks refused) owned by root and not group/world-writable; if any profile sets `admin_password`, `non_admin_password` or a non-empty `[…options]` table (values may be license keys), or `download_url` is set (treated as sensitive: it may reveal internal hosts/paths), it must not be group/world-readable either (0644 is refused; use 0600). An empty `[…options]` table does not count. `/etc/e2sp` and `/etc` must be root-owned directories that are not group/world-writable.

  ```bash
  sudo install -d -o root -g root -m 0755 /etc/e2sp
  sudo install -o root -g root -m 0600 config.toml /etc/e2sp/config.toml
  ```

#### WordPress download mirror

Every WordPress install (`spawn`, `update --wp`) downloads `https://wordpress.org/latest.tar.gz` unless the [config file](#setup-profiles) names another archive:

```toml
[wordpress]
download_url = "https://mirror.example.com/wordpress/latest.tar.gz"   # or a pinned https://wordpress.org/wordpress-6.8.3.tar.gz
```

- The archive must be a `.tar.gz` laid out like wordpress.org's (top-level `wordpress/` directory). The output names only its host (`downloaded from <host>`).
- Validated before anything is created (exit 1 otherwise, naming the broken rule, never the URL): `https://` only; a host (letters, digits, `-`, `.`; no trailing dot; a numeric host must be a dotted-quad IPv4 such as `10.0.0.5`, so forms like `127.1` or `2130706433` are refused; or a valid `[bracketed]` IPv6 address) with an optional port; a path; printable ASCII (percent-encode the rest); ≤2048 bytes. Credentials (`user:pass@`), query strings (`?…`) and fragments (`#…`) are refused. Never put tokens or credentials anywhere in the URL, path included: it is passed to `curl` on the command line, visible to every local user (`ps`) during the download.
- `curl` follows up to 5 redirects, only to `https` (`--proto =https --proto-redir =https`), possibly to another host: a mirror that redirects to `http` fails with `curl: (1)`. Same timeouts and retries as for wordpress.org (see [Troubleshooting](#troubleshooting)).
- The archive is not checksum- or signature-verified (neither is wordpress.org's today): trust comes only from HTTPS, so use a mirror you control.
- Only the core archive comes from the mirror: language packs (`locale` other than `en_US`) still come from wordpress.org (bounded by the 900 s step limit).
- Setting it makes the file sensitive (internal hosts/paths): mode `0600` (see Permissions above).

#### `delete`

Destroys everything created by `spawn`, including SSL directories and databases, then reloads nginx. This command is destructive and cannot be undone. It removes the site's nginx config whether it is active (`.conf`) or deactivated (`.conf.deactivated`).

Like `deactivate`, `activate` and `update`, it only acts on sites managed by e2sp: if `<site>.conf` or `<site>.conf.deactivated` exists without e2sp's marker comment (a hand-written config) or cannot be read, it exits 1 with `✗ Site '<site>' is not managed by e2sp. Cannot delete.` and changes nothing (files, SSL, acme.sh and database included). A symlinked config counts as unmanaged (e2sp never creates one).

When neither config exists, e2sp cannot tell whose the name's remaining resources are (e.g. a site served by a differently named config). If nothing exists (site dir, SSL dir, database `wp_<site>`, acme.sh registration) it reloads nginx, which may still serve the site from memory after an interrupted `delete`, prints `✓ Site '<site>' does not exist; nothing to delete.` and exits 0 (1 if nginx cannot be reloaded, e.g. because it is stopped); a database that belongs to another site is only noted (`Note: database … is used by site …`), and a grant that an interrupted `delete` left on the name of the missing database is revoked, unless another site may use that name. On a host without acme.sh (it is only needed for `--ssl`), nothing counts as registered with it, unless `/root/.acme.sh/<site>[_ecc]/<site>.conf` exists (see below). Otherwise it exits 1 with `✗ Site '<site>' does not exist (no e2sp Nginx config), but leftovers were found:`, one line per leftover (a check that could not run, e.g. MySQL down, is listed as `(could not check: …)`), and changes nothing. `e2sp delete <site> --force` removes those leftovers anyway; it never removes or overrides a config not managed by e2sp, nor a database used by another site, nor a config differing only in letter case.

Before removing anything, `delete` (with or without `--force`) refuses when another config uses the site directory or `/etc/nginx/ssl/<site>`: anything nginx loads (`nginx -T`: `conf.d`, `sites-enabled`, `include`d files; paths relative to `/etc/nginx` such as `ssl/<site>/…` and spellings like `./ssl/<site>` or `/etc/nginx//ssl/<site>` count; paths built from variables cannot be detected) plus deactivated `conf.d` configs. Removing them would break that config. It exits 1 with `✗ Cannot delete site '<site>': another Nginx config uses its files:` plus one `- <dir> is used by <file>` line each and changes nothing. If `nginx -T` fails or a config cannot be read, it refuses too (`… cannot check whether another Nginx config uses its files:`). A symlink at either path is removed as a link, never followed.

It also refuses up front, `--force` included, when the site's acme.sh registration (`/root/.acme.sh/<site>[_ecc]/<site>.conf`) exists but acme.sh is missing, untrusted (only an unsafe `/root/.acme.sh/acme.sh`), cannot be started (e.g. `Exec format error`) or does not answer within 300 s: removing the site would leave a renewal behind that e2sp cannot stop. It exits 1 with `✗ Cannot delete site '<site>': …` naming the cause and the conf, and changes nothing; install or fix acme.sh for root, or run `acme.sh --remove -d <site>`, then re-run `delete`. Without that conf, an untrusted, unstartable or hung acme.sh only prints a `⚠ … treating it as not registered` warning naming the cause, so sites without SSL can still be deleted. This refusal comes after the unmanaged-config, letter-case and files-in-use refusals, and before `--force` announces any removal; on the no-config path acme.sh is queried earlier (the leftovers list needs the answer), so its `⚠` warning may print before those refusals.

`delete` keeps going when a step fails (e.g. MySQL is down) so it cleans as much as it can, but then exits 1 with `✗ Site '<site>' was only partially deleted: …`; re-run it (with `--force` once the config is gone). If `nginx -t` fails after the removals, nginx is not reloaded and it exits 1 with `✗ Nginx configuration is invalid after deleting site '<site>'; Nginx was not reloaded.` (`could not be checked` instead of `is invalid` if `nginx -t` could not finish; plus the partial-delete line when a step also failed).

#### `deactivate` / `activate`

Toggle site availability by renaming the nginx configuration (`example.conf` ↔ `example.conf.deactivated`). Site files, SSL assets, and databases remain untouched. A site already in that state prints `Nothing to deactivate/activate …` and exits 0. So does `deactivate` of a site that does not exist; `activate` of one exits 1. Before that answer nginx is checked and reloaded too, as an earlier run may have been interrupted before its reload; if that fails (e.g. nginx is stopped), the exit code is 1. Both exit 1 without renaming when the config is not managed by e2sp (a symlink included), or when the other name already exists (the rename is atomic and never overwrites it).

nginx must accept the configuration after the rename (`nginx -t`): if not, e.g. because another config uses a zone that this one defines, the rename is undone and the exit code is 1. If only the reload fails, the rename stays (exit 1): start nginx if it is stopped, else reload it.

**Killed between the rename and its undo** (`kill -9`, Ctrl-C), such a rename leaves a configuration that nginx rejects, and every e2sp command but `list` then refuses with `nginx_invalid`. Rename the file back by hand, here after a `deactivate`: `sudo mv -nT /etc/nginx/conf.d/<site>.conf.deactivated /etc/nginx/conf.d/<site>.conf`, then check with `sudo nginx -t`.

##### Toggle JSON output

`deactivate shop.example.com --json` ([one document](#use-from-scripts-and-agents) on one line, wrapped here):

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
  "command": "deactivate",
  "ok": true,
  "result": {"site": "shop.example.com", "exists": true, "active": false, "changed": true},
  "error": null,
  "warnings": []
}
```

- `exists`: `<site>.conf` or `<site>.conf.deactivated` exists, whatever it is; `list` leaves out what is no site config, e.g. a directory of that name. `deactivate` of an unknown site is no error: `ok: true`, `exists: false`, `active: null`.
- `active`: the `.conf` name exists now. nginx follows a moment after e2sp has ended. `ok: true` means that `nginx -t` and the reload command worked, not that the running nginx took it over: what neither can see, e.g. a `listen` port held by another program, is only in nginx's error log.
- `changed`: this run renamed the config, and that was not undone. `false` with `ok: true`: it had the wanted name already, and nginx was reloaded all the same.
- **No complete document** (the run was killed): run the same command again. It finishes the job, or says what is wrong.

| `error.code` | `state` | `result` | Meaning |
| --- | --- | --- | --- |
| `usage`, `not_root`, `busy`, `lock_failed`, `invalid_site_name`, `nginx_invalid` | `unchanged` | `null` | As for `spawn` |
| `site_not_found` | `unchanged` | `null` | `activate` only: there is no such site |
| `site_not_managed`, `target_exists`, `name_conflict` | `unchanged` | `null` | The config is not e2sp's; both config names exist; only a site whose name differs in letter case exists |
| `filesystem_failed` | `unchanged`, `partial` | set, or `null` if a directory e2sp needs is missing | The rename failed; `result` says what exists now. `partial`, `recovery: []`: both names exist, a person must compare them |
| `nginx_reload_failed` | `partial` | set | The config has the wanted name (`changed`: since this run) and is valid, but maybe not loaded. `recovery` reloads nginx, which finishes the job. It fails while nginx is stopped: starting nginx is enough then |
| `nginx_config_failed` | `rolled_back` | `changed: false` | `nginx -t` does not accept the result, or could not run. The rename is undone; fix the cause (`details`), then run the command again |
| `nginx_config_failed` | `partial` | set | `rollback` is set: the same, but the undo failed too. `recovery` finishes it; if it is `[]`, something else changed the files, and a person must look. `rollback` is `null`: there was nothing to rename, but nginx may still run an older state; fix the cause, then run the command again |
| `internal_error` | `partial` | `null` | A bug in e2sp |

#### `update`

Extends an existing site in-place. Only active sites managed by e2sp: a hand-written config exits 1 (`not managed by e2sp`), a deactivated site exits 1 asking to `e2sp activate <site>` first. Options:

- `--wp` – installs WordPress into an existing static site after ensuring no previous installation or database exists. Downloads from wordpress.org or the [mirror](#wordpress-download-mirror); the config file is checked before any step.
- `--php X.Y` – rewrites every `fastcgi_pass` socket in the site's config to `/var/run/php/phpX.Y-fpm.sock` (atomic write, symlinks refused), validates nginx, and restores the original file on failure. Changes nothing if the site already uses `X.Y`, but nginx is reloaded (see below). Refuses hand-edited configs whose `fastcgi_pass` is not a managed socket (e.g. `127.0.0.1:9000`). Exits 1 before changing anything if the socket is missing.
- `--setup` – finishes the WordPress install with WP-CLI, like `spawn --setup` (same requirements, `default` [profile](#setup-profiles) and login summary). Counts as an update on its own (`update <site> --setup` for a site created without it), or combine it with `--wp` for a static site. Before any step runs it checks the profile, WP-CLI, the PHP CLI (the `--php` target, else the site's detected version; an undetectable version exits 1) and, without `--wp`, that the site has a `wp-config.php` (`✗ not a WordPress site (use --wp --setup)`) and is not installed yet (installed sites are refused, never overwritten). With `--wp` on a site that already has a `wp-config.php`, an installed WordPress is refused the same way, before any step. It runs last, only if every other requested step succeeded and nginx was validated and reloaded; otherwise it prints `✗ setup skipped: …` plus the command to re-run and the update exits 1. That command can succeed as printed: it repeats the flags whose change did not stick (e.g. `--ssl --setup`, so the site URL stays right) plus `--profile NAME` when not `default`; it never repeats a flag whose feature already exists (`--ssl` on a site with an HTTPS block, `--wp` with a `wp-config.php`: a note says so). When something must be done first it lists numbered steps: after a failed reload, reload nginx (the changes are on disk, so they are not repeated); after the pre-update config was restored, remove the certificates the restore kept (`sudo rm -r /etc/nginx/ssl/<site>`, `--ssl` refuses while they exist); if that restore failed, repair the config first. Preflight refusals end with `Nothing was changed.`. The site URL is `https://<site>` if e2sp's HTTPS block was active before or `--ssl` succeeded in this run, else `http://<site>`; when the block is there but commented out, edited or using another certificate, a `⚠` says so and how to get `https`. Nothing is reverted on failure:
  - `core install` failed → fix the cause and re-run `update <site> --setup` (plus `--profile NAME` when not `default`, as printed; the `php<X.Y>-cli php<X.Y>-mysql` hint is printed for this step, or when WP-CLI's error names PHP or `mysqli`). Unless WP-CLI could not even be started, WordPress may be installed all the same, so the administrator's login is printed: save it. If the re-run is refused, that login is the right one, but the administrator may be missing or lack its role; the two printed commands fix both.
  - a later step failed → WordPress **is** installed, so a re-run is refused. The tool prints the login of each user that exists (a generated password is not shown again: save it) and the exact sandboxed `wp` command for each step that did not complete (run them as root from `/`; a failed timezone read-back is listed from its write). Public values (timezone, `blog_public`) are piped in literally; custom option values are shown reading `$VALUE` (set it to the profile's value) and are never printed. The command that creates the second user reads its password from `$VALUE` the same way: the profile's `non_admin_password`, or a new one of your choice. If creating it is what failed, the user may exist without its role: its password and the command that sets the role are printed too.
- `--ssl` – refuses a site whose config already has an HTTPS block on any port (unless it is e2sp's and live, see below) or refers to `/etc/nginx/ssl/<site>` (comments count), or whose `/etc/nginx/ssl/<site>` holds certificate files the config does not use (the message names the directory to remove). Otherwise it generates certificates, backs up the nginx config, appends the HTTPS block, validates nginx, and reverts on failure (restoring the config and removing the new SSL directory). The HTTPS block uses the site's current PHP version (or the `--php` target), so both blocks always match; if the version cannot be detected, `--ssl` exits 1 before issuing a certificate or changing anything (fail closed): pass `--php X.Y` when the `fastcgi_pass` lines name different versions, or fix them by hand when they are missing or not a managed socket (e.g. `127.0.0.1:9000`). Like `--php` (but not `--wp`, which never writes the nginx config), it also refuses a site config that is a symlink or not a regular file, since a failed change could not be rolled back through it. That revert also unregisters the domain from acme.sh (`acme.sh --remove`, so it stops renewing it) when this run registered it; a registration that existed before is kept (acme.sh still tracks it: re-run `update --ssl` to reuse it, or `e2sp delete` / `acme.sh --remove -d <site>` to stop renewals). acme.sh's certificate files are kept either way.
  - **Site already on HTTPS**: when e2sp's HTTPS block is active in the config and nginx answers a local TLS handshake with the installed, unexpired certificate, `--ssl` is a no-op (exit 0, `✓ SSL is already enabled …; nothing to change`), also combined with other flags, which then run normally. A block that is commented out, edited beyond recognition (e.g. a certificate other than `/etc/nginx/ssl/<site>/fullchain.pem`) or not live is refused with the cause (exit 1). nginx is reloaded before that is decided, so a repeat also finishes an `--ssl` that was killed before its reload. An expired certificate counts as not live: the message shows the `acme.sh --renew` command.
  - **Installed WordPress**: once nginx really serves HTTPS (checked the same way), e2sp switches `siteurl` and `home` from `http://<site>[:80][/path]` to `https://<site>[/path]` with WP-CLI, then reads them back (`✓ WordPress home: http://… -> https://…`). Links stored in posts, widgets or other options are **not** rewritten (use `wp search-replace` for those). A not-yet-installed WordPress and static sites have nothing to switch; with `--setup`, setup writes the `https` URL itself.
  - Left unchanged, with a `⚠` naming the reason: a URL on another host or a custom port; a URL set by `WP_HOME`/`WP_SITEURL` (the option would be ignored: the message names the constant, plus the `define()` to set when the current value shows it); a multisite; a site whose URLs cannot be read (no usable WP-CLI or `php<X.Y>-cli`/`-mysql`, broken site or database). None of these fails a new `--ssl`; WP-CLI is **not** required for it.
  - If HTTPS is not live, or a URL could not be switched, the update exits 1 with the cause per option and how to finish; SSL stays enabled and the other URL is still switched.
  - Re-running `update <site> --ssl` finishes an incomplete switch (exit 0): no new certificate, only an nginx reload and what is still on `http://`. While the URLs cannot be read it exits 1, since something may be left to do.
  - Behind a proxy or CDN that ends TLS and reaches this server over plain http, WordPress needs `X-Forwarded-Proto` handling (e.g. in `wp-config.php`), or `https` URLs can cause a redirect loop in wp-admin.
- `--profile NAME` – uses profile `NAME` from [`/etc/e2sp/config.toml`](#setup-profiles) instead of `default`, exactly as on `spawn` (loaded before any step; requires `--setup`, exit 2 otherwise; invalid names exit 2), e.g. `sudo e2sp update example.com --wp --setup --profile qa`.
- `--json` – for programs: one JSON document on stdout, everything else on stderr, see [`update` from a program](#update-from-a-program). With `--setup` it holds the logins; the summary is not printed.

Steps run in the order `--php` → `--wp` → `--ssl` (→ `--setup`, see above), each even if another failed — except `--ssl`, which is skipped (and counted as failed) when `--php` failed, because its HTTPS block would not match the HTTP block. If a successful step changed the nginx config, the combined result is validated and nginx is reloaded so the change takes effect; if that final validation fails, the config is restored to its pre-update state. If no step changed it, nginx is reloaded all the same, without a word and also if a step failed: an earlier run may have been killed before its own reload. If nginx cannot be checked or reloaded then (e.g. it is stopped), the update exits 1. If a step's own rollback fails, the update restores the pre-update config (which also undoes earlier successful nginx changes, such as a `--php` switch in the same run), does not reload nginx, and keeps any certificates or WordPress files the successful steps created; the exit status is `1`. After `--php` with `--ssl`, nginx may then still run the new PHP version, because acme.sh reloads it when installing the certificate: the output says so and prints the command that makes nginx load the restored config. The command exits with status `1` if any requested step (including `--setup`), the validation, the reload, or a needed switch of the WordPress URLs to https failed.

#### `list`

Provides a comprehensive inventory of all configured sites on the server. The command scans `/etc/nginx/conf.d/` for configuration files and displays:

- **Site name** – The domain name extracted from the config filename
- **Features** – Indicates if SSL and/or WordPress are enabled, and the PHP-FPM version (color-coded)
- **Status** – Shows if the site is active or deactivated
- **Management** – Identifies sites managed by e2sp vs. external configurations

Output format (`<features>` is a comma-separated list in the order `ssl` (only when HTTPS is configured), `wp` (only when WordPress is installed), `php X.Y` (`php ?` if it cannot be detected)):

```text
<site> - <features> - (active|deactivated)            # managed by e2sp
<site> - (active|deactivated) - not managed by e2sp   # any other config
<site> - (active|deactivated) - not managed by e2sp (symlink)   # a symlinked config
```

Example:

```text
Site list:

  example.com - ssl, wp, php 8.5 - (active)
  test-site.com - wp, php 8.1 - (deactivated)
  static-site.com - php 8.5 - (active)
  custom-site.com - php ? - (active)
  old-site.com - (active) - not managed by e2sp
  shared-site.com - (active) - not managed by e2sp (symlink)

Summary:
  Total sites: 6 (5 active, 1 deactivated)
  Managed by e2sp: 4
  Not managed by e2sp: 2
```

Color coding:

- Site names: bright white
- SSL indicator: green
- WordPress indicator: blue
- PHP version: magenta (`php ?` in yellow)
- Active status: green
- Deactivated status: yellow
- Unmanaged sites: dimmed gray

The command detects:

- **SSL status** by checking for HTTPS configuration markers in the nginx config
- **WordPress** by verifying the presence of `wp-config.php` in the site directory
- **PHP version** from the config's `fastcgi_pass unix:/var/run/php/phpX.Y-fpm.sock;` lines; shown as `php ?` when there are none, they point elsewhere (e.g. `127.0.0.1:9000`), or they disagree. Unmanaged sites show no PHP version
- **Active/Deactivated** based on the config file extension (`.conf` vs `.conf.deactivated`)
- **e2sp management** by looking for specific configuration markers added by the tool. A symlinked config is always unmanaged and marked `(symlink)` (and refused by every other command). Every symlinked `*.conf` / `*.conf.deactivated` entry is listed whatever its target is (a file, a directory, nothing), because e2sp never reads or follows it. Regular configs are read without following links or blocking, and skipped if they are no longer regular files. Regular files without a `server` block (`server {`, `server{` or the brace on the next line; files they `include` are not looked at), files whose name is not a valid site name (e.g. `default.conf`), directories and other special files are not listed

Sites are sorted by name; if a name has both a `.conf` and a `.conf.deactivated`, the active one comes first. Without `/etc/nginx/conf.d` there is nothing to list (exit 0); if it is not a directory or cannot be checked or read, `list` exits 1.

No arguments are required:

```bash
sudo e2sp list
```

##### JSON output

`list --json` prints the same as [one JSON document](#use-from-scripts-and-agents):

```bash
sudo -n e2sp list --json >list.json 2>e2sp.log && jq -r '.result.sites[] | select(.managed) | .name' list.json
```

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
  "command": "list",
  "ok": true,
  "result": {
    "sites": [
      {"name": "example.com", "active": true, "managed": true, "symlink": false, "ssl": true, "has_wordpress": true, "php_version": "8.5"},
      {"name": "old-site.com", "active": true, "managed": false, "symlink": false, "ssl": null, "has_wordpress": null, "php_version": null}
    ]
  },
  "error": null,
  "warnings": [
    {"code": "config_not_a_site", "path": "/etc/nginx/conf.d/gzip.conf", "message": "'/etc/nginx/conf.d/gzip.conf' is not listed: it has no `server` block"}
  ]
}
```

`null` in a site: not inspected (unmanaged), or it cannot be determined. `has_wordpress`: `wp-config.php` exists; WordPress may still need its wizard. Error codes: `not_root`, `filesystem_failed`, `internal_error`. Warnings:

| Code | Meaning |
| --- | --- |
| `config_unreadable` | The file cannot be read (or is not UTF-8): `sites` may lack a site. |
| `config_name_invalid` | Its name is not a valid site name (e.g. `default.conf`), but it has a `server` block, or is a symlink: nginx may serve a site that `sites` lacks. |
| `config_not_a_site` | It has no `server` block, e.g. global settings. Harmless. |
| `conf_dir_missing` | `/etc/nginx/conf.d` does not exist; `sites` is empty. |

Directories and special files named `*.conf` are left out without a warning.

## Use from scripts and agents

Every command accepts `--json`.

### Calling it

```bash
umask 077   # result.json will hold passwords
status=0
sudo -n e2sp spawn "$site" --setup --json >result.json 2>e2sp.log || status=$?
if ! jq -e . result.json >/dev/null 2>&1; then
  echo "no result (exit $status), see e2sp.log" >&2
elif jq -e .ok result.json >/dev/null; then
  jq -r '.result.wordpress.users[] | select(.role == "administrator") | .username, .password' result.json
else
  jq -r '.error | "\(.code) (\(.state)): \(.message)"' result.json >&2
fi
```

- **stdout** gets exactly one line, a JSON document (UTF-8), when everything else is done. **stderr** gets the usual text as a live log, without colours and passwords. Keep them apart (no `2>&1`, no `ssh -t`), and read both or send stderr to a file: a full pipe that nobody reads blocks e2sp. Never close stdout (`>&-`): the document is then lost without any notice.
- **Nothing asks for input**; `sudo -n` fails instead of asking for a password.
- **Parallel calls are safe**: [runs take turns](#several-runs-at-once), also with one you gave up on. Only callers that use the same name must agree on who has it: the lock orders their runs, it does not reserve the name between two runs.
- **Killing a `spawn` rolls nothing back.** It normally takes seconds to minutes. If you need a timeout, allow at least 40 minutes (the longest step, 900 s, and then a rollback in which everything hangs, 1320 s, take 37) **plus `--wait`**: 80 minutes by default, 45 with `--wait 300`. Send SIGTERM to `sudo`, which passes it on (`timeout` or Python's `Popen.terminate()` do). SIGKILL (`timeout -s KILL`, `Popen.kill()`, Python's `subprocess.run(timeout=…)`) ends only `sudo`: **e2sp runs on**. The next e2sp command waits for it; before you touch the site in another way, wait until `pgrep -x e2sp` finds nothing.

| Exit code | Meaning | stdout |
| --- | --- | --- |
| 0 | Done | document, `ok: true` |
| 1 | Refused or failed | document, `ok: false` |
| 1 | Nothing ran: `sudo` refused or did not find e2sp, or stdout cannot be used; stderr says which | empty |
| 2 | The command line is wrong | document, code `usage`, `command: null`; empty from an e2sp without `--json` |
| 3 | The document could not be written (reader gone, disk full), whatever the run did. stderr says so, and what is left to do | empty or cut |
| other, or a signal | e2sp or `sudo` was killed | empty or cut |

**No complete document, and neither exit 1 nor 2: the outcome is unknown.** The site may exist, half or complete; look at the log and `list --json`. Clean up automatically only if the name was free before the run: `list --json` had neither the site nor a warning about its config, and `/var/www/html/<site>` and `/etc/nginx/ssl/<site>` did not exist, and if nobody else can have used it since (your run may have been killed while it waited for theirs). Then `sudo -n e2sp delete <site>` removes what the run created (and an older acme.sh registration of the name), except for the WordPress download: a killed `spawn` can leave a root-only `/tmp/e2sp-wp-download-*` (the archive alone is about 40 MB); remove such directories while no e2sp runs. After `activate`, `deactivate` or `delete`, just run the same command again ([toggles](#toggle-json-output), [`delete`](#delete-from-a-program)); after `update` too, but read [what a repeat can answer](#update-from-a-program). It never asks. Do not add `--force`: if `delete` refuses, a person must look.

`--help` and `--version` print text and exit 0.

### Success

`spawn shop.example.com --ssl --setup --json` (always one line, wrapped here):

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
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

- **nginx applies the new configuration a moment after e2sp ends**: a new site can refuse the connection or answer 404 at first. Poll `url` for a few seconds before you use it.
- `--no-wp`: `wordpress` is `null`. Without `--setup`: `installed` is `false`, `profile` is `null`, `users` is `[]`, and `login_url` leads to the install wizard.
- `users`: select by `role`, not by position. A [profile](#setup-profiles) can change both users, set their passwords (`password_source` is then `profile`) or leave out the second one.
- `installed` and `created` can be `null` (unknown), so far only in [`update`](#update-from-a-program).

### Failure

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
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

`error.state` tells what to do:

| `state` | Meaning | Next |
| --- | --- | --- |
| `unchanged` | This run changed nothing. | Fix the cause, run again. |
| `rolled_back` | It changed something and undid all of it. | The same. |
| `partial` | Something remains, or e2sp cannot prove otherwise. | Run the commands in `recovery` **at once, as root, in this order**. If it is `[]`, a person must look: `message`, `details` and the log say what remains. |

```bash
set -o pipefail   # with `jq -e`: no commands is a failure too
jq -er '.error.recovery[]' result.json | while IFS= read -r command; do
  sudo -n sh -c "$command" </dev/null || { echo "failed: $command" >&2; exit 1; }
done || { echo "not cleaned up, a person must look" >&2; exit 1; }
```

If all of them work after a `spawn`, nothing of the run is left and you can `spawn` again. If one fails (e.g. MySQL is down), fix the cause and go on with that command, but only while nobody has used the name again: `recovery` of a `spawn` removes only what that run created, e.g. `rm -r /var/www/html/shop.example.com`, but later the same path or database can belong to a new site. The one of a `delete` goes by the name alone: see [below](#delete-from-a-program).

Retry automatically only after `busy`, `wordpress_download_failed` and `database_failed`, a few times with a pause, and never while the state is `partial`. Do not loop on `ssl_failed`: Let's Encrypt limits failed attempts.

`rollback` is `null` when none ran; a `step` is `nginx_config`, `site_directory`, `ssl_directory`, `acme_registration`, `database` or `nginx_reload`. A `message` that ends with a colon goes on in `details`. Four harmless leftovers never count as a change, so `unchanged` and `rolled_back` are said in spite of them: the shared WP-CLI state directory, which `--setup` creates on first use; the public challenge file in `.well-known/acme-challenge/` after an acme.sh that was killed at its time limit; the updated settings (install paths, reload command) of an acme.sh registration that existed before; and what acme.sh keeps under `/root/.acme.sh` when a failed `--ssl` has unregistered the domain: `<site>_ecc/` (key, certificates, `<site>.conf.removed`; no renewals), which a later `--ssl` reuses or replaces, and its account at the CA.

| `error.code` of `spawn` | Cause |
| --- | --- |
| `usage`, `not_root` | Wrong command line; not started as root |
| `site_exists`, `site_deactivated`, `name_conflict` | The name is taken, belongs to a deactivated site (`activate` serves it again), or clashes with another site (letter case, database name) |
| `leftovers_found`, `database_exists` | The SSL directory or the database of that name exists already |
| `invalid_site_name` | No valid domain name, or too long for a database name |
| `config_invalid`, `profile_invalid` | `/etc/e2sp/config.toml` is unusable; the requested profile is missing or one of its values is |
| `acme_unavailable`, `wp_cli_unavailable`, `php_unavailable`, `setup_preflight_failed`, `nginx_invalid` | The host is not ready: acme.sh, WP-CLI, that PHP-FPM version, PHP for WP-CLI, or the nginx configuration before any change |
| `ssl_failed`, `wordpress_download_failed`, `wordpress_setup_failed`, `database_failed`, `nginx_config_failed`, `nginx_reload_failed`, `filesystem_failed` | That step failed. A time limit has no code of its own: `message` says so |
| `busy` | Another e2sp run was active for all of `--wait`; `message` names it |
| `lock_failed` | `/run/e2sp.lock` cannot be used, e.g. it is a symlink or belongs to another user, or `/run` is missing |
| `internal_error` | A bug in e2sp |

`warnings` lists what the run went on without, also when it failed: `code`, `path` (the file or directory concerned, else `null`) and `message`.

| Warning of `spawn` | Meaning |
| --- | --- |
| `php_cli_fallback` | WP-CLI runs with another PHP version than the site |
| `index_not_created` | The static site works but has no page yet |
| `ssl_ownership_failed` | The certificate directory belongs to root alone. Harmless |
| `grant_not_revoked` | The database is gone, but the MySQL user keeps its grant on the name; `message` has the statement |
| `mysql_session_not_ended` | A MySQL statement that e2sp gave up on may still take effect |

### `delete` from a program

`delete shop.example.com --json`, wrapped here, `steps` shortened:

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
  "command": "delete",
  "ok": false,
  "result": {
    "site": "shop.example.com",
    "existed": true,
    "steps": [
      {"step": "site_directory", "status": "removed", "code": null, "messages": []},
      {"step": "ssl_directory", "status": "absent", "code": null, "messages": ["No SSL directory found, skipping removal."]},
      {"step": "database", "status": "failed", "code": "database_failed", "messages": ["Failed to drop database 'wp_shop_example_com': …"]}
    ]
  },
  "error": {
    "code": "delete_incomplete",
    "message": "Site 'shop.example.com' was only partially deleted",
    "details": ["Failed to drop database 'wp_shop_example_com': …"],
    "state": "partial",
    "recovery": ["e2sp delete shop.example.com --force"],
    "rollback": null
  },
  "warnings": []
}
```

- **Repeating it is safe while the name is unused.** A site that does not exist is a success: `ok: true`, `existed: false`. nginx is reloaded then too, so a repeat also finishes a `delete` that was killed before its reload. `steps` holds only what is still there, a `kept` database or a failed `nginx_reload`, and an `absent` database whose leftover grant was revoked.
- **A repeat can be refused in later versions:** if they keep more (`kept`, below), a repeat after a successful `delete` finds what was kept and answers `leftovers_found`, exit 1, instead of `existed: false`. Nothing is lost then; a person decides.
- **It goes by the name alone:** a site created under this name in the meantime is deleted like the old one, with or without `--force`. So run `recovery` at once and never keep it for later, and never repeat a `delete` after someone may have used the name again.
- **Never add `--force` yourself.** `leftovers_found` means that the name has no e2sp config and that `details` lists things that may belong to someone else: a person decides. The `--force` in `recovery` only finishes the run that printed it.
- `result` is `null` when the run was refused (`state` is `unchanged`) or hit a bug (`internal_error`). Otherwise `steps` has every part in order, also when `ok` is `false`. There is no rollback: what is removed stays removed.

| `status` | Meaning | `code` |
| --- | --- | --- |
| `removed` | It was there and is gone | `null` |
| `absent` | It was not there. A `database` can have left a grant for its name (after a killed `delete`): it is revoked, and `messages` says so | `null` |
| `kept` | Left alone on purpose, so no failure (`ok` can be `true`): it is, or may be, still there | The reason. `used_by_other_site`: the database name belongs to another site too |
| `failed` | It did not work | An error code |

**If nothing may be left, check for `kept` too**: `jq -e '.ok and all(.result.steps[]; .status != "kept")'`. Later versions may keep more, with new reasons; treat an unknown one as "still there, a person decides". A `step` can appear twice (an active and a deactivated config), and `nginx_reload` appears only if it failed. `skipped` is not used by `delete`: in `update` it means "wanted, but not done", never "nothing to do".

| `error.code` of `delete` | Cause, and what `recovery` holds |
| --- | --- |
| `delete_incomplete` | At least one part is left. The command that removes the rest; `[]` if nginx rejects its configuration or another site's name differs only in letter case: a person must look first |
| `nginx_config_failed` | Everything is removed (or was not there: `existed: false`), but nginx rejects its configuration, or could not check it, and was not reloaded: `[]`, a person must repair it |
| `nginx_reload_failed` | The same, but the reload failed, so nginx may still serve the site: the reload. It fails while nginx is stopped: starting nginx is enough then |
| `leftovers_found`, `site_not_managed`, `name_conflict` | Refused: no e2sp config, see above; a config that is not e2sp's; another site whose name differs only in letter case |
| `files_in_use` | Refused: another nginx config uses the site's files, or that cannot be checked |
| `acme_unavailable` | Refused: acme.sh has the domain, but cannot be run to remove it |
| `busy`, `lock_failed`, `nginx_invalid`, `invalid_site_name`, `filesystem_failed`, `usage`, `not_root`, `internal_error` | As for `spawn`; `filesystem_failed`: a directory e2sp needs is missing |

Warnings: `acme_unusable` (acme.sh cannot be asked, but nothing on the disk says that it knows the domain), `grant_not_revoked` and `mysql_session_not_ended` as above.

**No complete document:** `delete` stops where it was killed. Run it again; if it then answers `leftovers_found`, and only if you know that the site was yours and the name was not used again, finish with `--force`. The 40 minutes above are enough for `delete` too.

### `update` from a program

`update shop.example.com --php 8.3 --ssl --json`, wrapped here, `messages` and `details` shortened: nginx rejects both changes together, so the config is taken back.

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
  "command": "update",
  "ok": false,
  "result": {
    "site": "shop.example.com",
    "url": "http://shop.example.com",
    "php_version": "8.5",
    "ssl": false,
    "steps": [
      {"step": "php", "status": "undone", "code": null, "messages": []},
      {"step": "ssl", "status": "undone", "code": null, "messages": []},
      {"step": "nginx_reload", "status": "failed", "code": "nginx_config_failed", "messages": ["Nginx configuration validation failed after updating; not reloading.", "…"]}
    ],
    "wordpress": null
  },
  "error": {
    "code": "nginx_config_failed",
    "message": "Nginx configuration validation failed after updating; not reloading.",
    "details": ["…"],
    "state": "partial",
    "recovery": ["/root/.acme.sh/acme.sh --remove -d shop.example.com", "rm -r /etc/nginx/ssl/shop.example.com", "nginx -t && nginx -s reload"],
    "rollback": [{"step": "nginx_config", "ok": true, "message": null}]
  },
  "warnings": []
}
```

- **`url`, `php_version` and `ssl` are what the config on the disk says after the run**, also when `ok` is `false`, never what was asked for. All three are `null` if it cannot be read; `php_version` also if its `fastcgi_pass` lines do not agree. `ssl`: the config has e2sp's HTTPS block, as in `list`. `url` has `https` only if that block is active on port 443 with the certificate in `/etc/nginx/ssl/<site>`: if somebody disabled it, or gave it another port or certificate, `ssl` is `true` and `url` has `http`, although HTTPS may work in some way. nginx follows a moment after e2sp has ended.
- `wordpress` is `null` unless `--wp` or `--setup` was given and there is a `wp-config.php` now. With `--wp` alone: `installed` is `false` if this run added WordPress (finish it at `login_url`), `null` if it was there before: nobody asked it; `profile` is `null`, `users` is `[]`. `database` has the names e2sp uses. With `--setup`: [below](#logins-of-update---setup).
- Without any of `--php`, `--wp`, `--ssl` and `--setup` nothing is looked at, not even the name: `ok: true`, `steps: []`, everything but `site` is `null`.
- `result` is `null` when the run was refused before its first step (`state` is `unchanged`) or hit a bug (`internal_error`).

`steps` has every requested part in the order it ran (`php`, `wordpress`, `ssl`; an `ssl` that has nothing to do comes first), then `nginx_reload`, only if nginx could not be checked or reloaded, beyond what a failed step says already (first, if that failed before the steps: `ssl` is then `skipped`, but another part can be `changed` and live), `wordpress_urls`, only if `--ssl` without `--setup` met a WordPress that was there before, and `setup`, always last:

| `status` | Meaning |
| --- | --- |
| `changed` | Done, and it is there. If `nginx_reload` failed, it is on the disk, but maybe not live |
| `unchanged` | Nothing had to be changed, e.g. `--ssl` on a site that serves HTTPS, or a WordPress whose URLs e2sp leaves alone (see the warnings) |
| `undone` | It worked, but its change of the config was taken back at the end |
| `skipped` | **Wanted, but not done**; `messages`, another entry or a warning says why |
| `failed` | It did not work; `code` is an error code |

**`ok: true` can come with `skipped`**: a new certificate is a success even if e2sp cannot ask WordPress for its URLs (`wordpress_urls`, warning `wordpress_urls_unknown`), which may then still be `http`. If everything must be done: `jq -e '.ok and all(.result.steps[]; .status != "skipped")'`.

| `error.code` of `update` | Cause |
| --- | --- |
| `update_failed` | Several entries of `steps` failed: each has its code. With one, `error.code` is that code |
| `already_enabled` | `--wp`: there is a `wp-config.php`. `--ssl`: there is an HTTPS block, but it is disabled, edited (e.g. on another port), not e2sp's or does not work; the config refers to the SSL directory, which must stay then; or the WordPress URLs cannot be read |
| `leftovers_found`, `database_exists` | Certificate files that the config does not use; the database of that name exists |
| `php_undetectable` | The config has no `fastcgi_pass` e2sp can rewrite, or `--ssl` cannot tell the PHP version: `details` or `message` say what helps |
| `nginx_config_failed` | nginx rejects the result, which was taken back (`rollback`), or, with `rollback: null`, a configuration that this run did not change |
| `nginx_reload_failed` | The config is valid, but maybe not loaded. `recovery` finishes the job; while nginx is stopped, start it instead |
| `wordpress_urls_failed` | HTTPS works or was there before, but a WordPress URL was not switched to it: `details` say what to do. One of the two can be switched |
| `site_not_found`, `site_not_managed`, `site_deactivated`, `name_conflict` | Refused: no such site; its config is not e2sp's or a symlink; `activate` it first; clash with another site |
| `ssl_failed`, `wordpress_download_failed`, `wordpress_setup_failed`, `database_failed`, `filesystem_failed` | That step failed |
| `not_wordpress`, `wordpress_already_installed` | `--setup`: there is no `wp-config.php` (add `--wp`); WordPress is installed already |
| `php_unavailable`, `acme_unavailable`, `wp_cli_unavailable`, `setup_preflight_failed`, `config_invalid`, `profile_invalid`, `nginx_invalid`, `invalid_site_name`, `busy`, `lock_failed`, `usage`, `not_root`, `internal_error` | As for `spawn` |

- **`rollback`** lists what was taken back, in order, `null` if nothing was: `nginx_config` (twice if a second try was needed), `ssl_directory` and `acme_registration` of a failed `ssl`, `database` of a failed `wordpress`.
- **`recovery`** removes what this run made and nothing uses, and reloads nginx. A certificate that was taken back: first `acme.sh --remove`, or it would go on renewing it, then the SSL directory, or the next `--ssl` is refused with `leftovers_found`. After a failed step, only what `rollback` lists with `ok: false`, except `nginx_config` (a person must repair it: `recovery` is `[]` then).
- **acme.sh knew the domain before the run:** that registration is neither removed nor in `recovery`. But it now has this run's paths and reload command, until the next `--ssl` replaces them or `delete` removes it: while the SSL directory is missing, its renewals fail.
- Everything else that is `partial` needs a person, e.g. WordPress files after a failed `wordpress`, which are among the files of the site. Only a config that was restored at the second try (two `nginx_config` entries, the last `ok`) is `partial` without anything to do for nginx.
- **No complete document, or trying again:** run the same command again. What is done is `unchanged`, nginx is reloaded, and a switch of the WordPress URLs is finished. If the run was killed in the middle of a step, the repeat refuses what it finds, and a person must look: `already_enabled` or `database_exists` for `--wp` (with `wp-config.php` there, leave out the flag if the site works), `leftovers_found` or `filesystem_failed` for `--ssl` (`/etc/nginx/ssl/<site>` is left). With `--setup`: see below.

| Warning of `update` | Meaning |
| --- | --- |
| `wordpress_url_kept` | One per WordPress URL that `--ssl` left alone: another host, a custom port, or set by a constant; `message` says which |
| `wordpress_multisite` | The URLs of a multisite are never changed |
| `wordpress_urls_unknown` | The URLs cannot be read and may still be `http` |
| `https_block_inactive` | `--setup` installs, or tried to install, WordPress with an `http` address: the config has an HTTPS block, but it is commented out or edited |
| `php_cli_fallback`, `ssl_ownership_failed`, `grant_not_revoked`, `mysql_session_not_ended` | As for `spawn` |

#### Logins of `update --setup`

`wordpress` is as [after `spawn --setup`](#success), but a failed setup is not rolled back, so **the document can hold passwords although `ok` is `false`: save them first, then look at the error.** `profile` is the requested one, also if the setup did not run.

| What happened | `steps`: `setup` | `installed` | `users` (`created`) |
| --- | --- | --- | --- |
| All done | `changed` | `true` | all (`true`) |
| Another step or nginx failed, so the setup did not run | `skipped` | `false` | `[]` |
| WordPress was installed meanwhile | `failed`, `wordpress_already_installed` | `true` | `[]` |
| `wp-config.php` disappeared meanwhile | `failed`, `not_wordpress` | `wordpress` is `null` | |
| WordPress cannot be asked any more | `failed`, `setup_preflight_failed` | `null` | `[]` |
| The installation could not be started | `failed`, `wordpress_setup_failed` | `false` | `[]` |
| The installation failed or timed out | `failed`, `wordpress_setup_failed` | `null` | administrator (`null`), second user (`false`) |
| A later step failed | `failed`, `wordpress_setup_failed` | `true` | administrator (`true`); second user: `true`, `null` if creating it failed, `false` if it was not reached |

- **`created`:** `true` and `null` users exist, or may, with this password. A `false` one does not: its password is only of use for the command in `details` that creates it, if there is one.
- After a later step failed, `details` has the commands that finish the setup, one per remaining step, each after a `#` line that says what it does. They are not in `recovery`, because some read a secret from `$VALUE`: for a user the `password` in `users`, for an option the value in the profile. If `details` end with `[truncated]`, which takes dozens of custom options, stderr has all of them. `update --setup` itself is refused from then on (`wordpress_already_installed`).
- **`installed: null` after `wordpress_setup_failed`:** fix the cause and repeat `update --setup`, which generates new passwords.
  - If that answers `wordpress_already_installed`, the administrator of the **first** document is the right one, but it may be missing or lack its role: WordPress counts as installed before it has both. If the login fails or has no admin rights, run the two commands of the first `details`: `wp user create … --role=administrator` (fails if the user exists), then `wp user set-role … administrator`.
  - The other settings and the second user are missing then, too: set them by hand.
- `core install` that finds WordPress installed is `wordpress_already_installed` here, as the site stays, but `wordpress_setup_failed` in `spawn`, which takes the site back.
- The same codes with `result: null` mean that the check before the first step refused.
- **No complete document:** repeat the command without `--wp` if there is a `wp-config.php` (else `already_enabled`, and the setup is `skipped`). If the answer is `wordpress_already_installed`, the killed run had installed WordPress and its generated passwords are lost: set new ones, as `www-data`, with `wp user update <user> --skip-email --prompt=user_pass --path=/var/www/html/<site>`. `Invalid user` means that the user is missing: `wp user create <user> <email> --role=<role> --prompt=user_pass --path=…`. After exit 3, stderr has these commands ready to paste.

### Passwords

- **stdout holds secrets.** With `--setup` the document has the password of every user, exactly as it is, **also the ones set in `/etc/e2sp/config.toml`**: whoever may run e2sp with `sudo`, and every log that stores the document, gets them. They are only in the `password` fields, never on stderr, in messages or in process arguments.
- **`***` in a message or on stderr** (without `--json` too) is a password or option value that WordPress or WP-CLI printed in an error. Every one of the run is hidden, whichever step printed it, also if colour codes, control characters or other white space were printed inside it, but only from 8 bytes on, and not if it was changed otherwise, e.g. escaped or cut.
- **A generated password is nowhere else.** After exit 3, stderr has a command per user that exists, or may exist, to set a new one.
- Store the document with mode 0600, and do not print it in CI. In GitHub Actions, mask the passwords before any step can show them:

  ```bash
  jq -r '.result.wordpress.users[]?.password | gsub("%"; "%25") | "::add-mask::" + .' result.json
  ```

### Compatibility

- Decide by `ok`, `error.code` and `error.state`, never by `message`, `details` or stderr: their text can change, and is cut after 4 KiB per line and 64 KiB in total, ending with `[truncated]`.
- Every field shown here is always present; "none" or "not known" is `null` or `[]`.
- New fields, codes and values can appear at any time. Ignore unknown fields; treat an unknown error code as a failure, an unknown `state` as `partial`, and an unknown warning as information.
- A situation keeps its `error.code`: finer detail comes in new fields, new codes are for new situations.
- Read `result` even when `ok` is `false`: `activate`, `deactivate` and `update` then say what exists now, `delete` and `update` what happened to each part, and after `update --setup` it can hold the only copy of a password.
- A removal, a new meaning, or another code or exit code for the same situation raises `schema_version`. It is one number for all commands: stop on a higher one.
- `path` and `password` are exact and can hold any character, except that a `password` has no line feed, carriage return or NUL. Bytes of a `path` that are not UTF-8 appear as `U+FFFD`, so do not open such a path.

## What gets provisioned?

| Resource | Location | Notes |
| --- | --- | --- |
| Site root | `/var/www/html/<site>` | chmod `0777` for compatibility with existing workflows. Owned by `www-data:www-data`, applied recursively once every file has been written. |
| Uploads directory | `/var/www/html/<site>/wp-content/uploads` | WordPress does not ship this directory, so it is created up front (`0777`, `www-data:www-data`). WordPress sites only. |
| Nginx config | `/etc/nginx/conf.d/<site>.conf` | HTTP block is always present; HTTPS block is appended when SSL is enabled. |
| PHP-FPM socket | `/var/run/php/php<X.Y>-fpm.sock` | Referenced by every `fastcgi_pass` in the site config (HTTP and HTTPS). `X.Y` is `--php` (default `8.5`); the socket must exist before spawning. `update --php X.Y` switches it later. |
| SSL material | `/etc/nginx/ssl/<site>/` | Contains `privkey.pem` and `fullchain.pem`. Created only when SSL is requested. |
| Database | `wp_<site>` | Created through the MySQL root account and granted to the `wordpress` user with password `pleaseadvise` (see `src/constants.rs`). Dropping it (`delete`, rollback) also revokes that grant. |
| WordPress install | site DB + site root | Only with `spawn --setup` / `update --setup`: admin and non-admin user, title, URL, locale, timezone, permalinks, search-engine visibility and custom options from the [setup profile](#setup-profiles), applied by WP-CLI as `www-data`. Without it, the install wizard is left to the user. |
| WP-CLI state | `/var/cache/e2sp/wp-cli/{home,cache}` | Only with `--setup`. Shared by all sites (parent root-owned `0755`, leaves `www-data` `0700`); created on first use and kept on `delete`/rollback. |

Everything under the site root is owned by the web server user because the tool
runs as root: without that handover PHP-FPM cannot write, and WordPress falls
back to asking for FTP credentials on every upload or plugin install. Symlinked
and hard-linked entries are skipped, so a plugin linked in from a developer
checkout keeps its own ownership.

Because the site root is world-writable, e2sp never follows a symlink inside it:
if `wp-content` or `wp-content/uploads` is one, `update --wp` stops before
installing anything and names it (`… is a symbolic link; refusing to follow it`);
replace it with a real directory. The site root itself may be a symlink as long as
`/var/www/html` is owned by root and not group/world-writable.

Each provisioning phase validates nginx syntax via `nginx -t`; failures trigger an automatic rollback using the tracked step list defined in `SpawnSteps` (with `--ssl`, this includes unregistering the domain from acme.sh if the spawn registered it). If the spawn had already reloaded nginx, the rollback ends with `nginx -t` and a reload to stop serving the name; if one of the two fails (e.g. another config is broken), it says so and prints the command to run. Like after every reload, a problem the running nginx only finds while applying the config (e.g. a port already in use) shows up only in nginx's error log.

### wp-config.php defaults

`wp-config.php` is generated from the WordPress `wp-config-sample.php` shipped in
the downloaded archive: database credentials are filled in and each security key
gets a unique 64-character salt. On top of that, e2sp adds a block delimited by
`######E2SP-WP-CONFIGURATION######` holding the QA defaults, replacing any
conflicting value inherited from the sample:

| Constant | Value | Why |
| --- | --- | --- |
| `WP_DEBUG` | `true` | QA needs notices and errors surfaced. |
| `WP_DEBUG_LOG` | `true` | Writes them to `wp-content/debug.log`. |
| `WP_DEBUG_DISPLAY` | `false` | Keeps errors out of the rendered page so they cannot break the markup under test. |
| `FS_METHOD` | `direct` | Writes files with the PHP process' own credentials instead of prompting for FTP access. |

## Development

- Build the binary locally:

  ```bash
  cargo build
  ```

- Run the test suite as a normal user (never needs root; as root, tests skip their root branches instead of touching the host):

  ```bash
  cargo test
  ```

- Root-only tests (nginx, MySQL, acme.sh, WP-CLI) are `#[ignore]`d. Run them in the Docker e2e stack (below), or only on a disposable QA VM: build as your user, then run the test binaries as root with the same runner the container uses (needs `jq` here and the `mariadb` or `mysql` client; the runner spawns, exports and deletes the WordPress fixture `qa-fixture.e2sp.test` the `qa_*` tests need; pass `--db mysql` on a MySQL host):

  ```bash
  target=$(cargo metadata --no-deps --format-version 1 | jq -r .target_directory)
  bins=$(cargo test --no-run --locked --message-format=json \
    | jq -r 'select(.reason=="compiler-artifact" and .profile.test) | .executable')
  sudo docker/common/run-tests.sh --db mariadb --e2sp "$target/debug/e2sp" $bins
  ```

  Without the runner (`sudo <bin> --ignored --test-threads=1` per binary), the `qa_*` tests print `SKIPPED` (no `E2SP_TEST_SITE`/`E2SP_TEST_SITE_ROOT`; `sudo` drops them anyway); add `--skip qa_` to leave them out explicitly.

  Integration root tests each use their own `*.e2sp.test` site(s), refuse to start if any of their state exists, and remove what they created; the `db` tests use unique `wp_test_*` databases they drop; the `qa_*` tests only use the fixture. Tests that would request a certificate (`acme.sh --issue`) skip unless acme.sh is the e2e image's own (the offline fake, or the real one with a local test CA). Root tests also serialize on a per-binary lock, so any thread count is safe; one thread keeps the output readable.

- Format and lint before sending patches:

  ```bash
  cargo fmt
  cargo clippy --all-targets --all-features
  ```

Test doubles for nginx/MySQL are not provided—tests interact with the real system. When running without root the tests assert that permission errors are surfaced correctly.

To run the root-only `#[ignore]`d tests safely, use the throwaway Docker e2e stack (nginx + PHP-FPM + MariaDB or MySQL + WP-CLI in one container): see [`docker/README.md`](docker/README.md).

### Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push and pull request against `develop`, weekly on a schedule, and on demand. It never writes to the repository.

| Job | What it does |
| --- | --- |
| `Check` | `cargo fmt --all --check`, `cargo clippy --all-targets --all-features --locked -- -D warnings`, and `cargo doc --no-deps --locked` with `RUSTDOCFLAGS=-D warnings`. |
| `Test (linux-x64)`, `Test (linux-arm64)` | `cargo test --locked` as an unprivileged user; the job aborts if the runner is root, since the CLI tests assert the privilege-refusal path. `#[ignore]`d tests (root / nginx / MySQL / network / acme.sh) are compiled and listed, never executed. |
| `Test (beta, advisory)` | Same suite on the beta toolchain. Advisory—never blocks a merge. |
| `Build (x86_64-unknown-linux-gnu)`, `Build (aarch64-unknown-linux-gnu)` | `cargo build --release --locked` natively on each architecture, smoke-tests `--version` / `--help`, and uploads `e2sp-<version>-<commit>-<target>.tar.gz` (30-day retention) so QA can grab any `develop` build. |
| `Security audit (advisory)` | `cargo audit` against `Cargo.lock`. Advisory, so an advisory freshly published against a transitive dependency cannot block unrelated PRs. |
| `e2e / E2E (nginx)`, `e2e / E2E (nginx-mysql)`, `e2e / E2E (nginx-pebble)` | Reusable [`e2e.yml`](.github/workflows/e2e.yml), also run before every release. Builds the test binaries and the [Docker e2e image](docker/README.md) with MariaDB or MySQL 8.4 (GHA layer cache), then runs every `#[ignore]`d test as root, split over 3 throwaway containers at a time ([how](docker/README.md#sharded-run)); `nginx-pebble` runs only the certificate tests, with the real acme.sh against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA. A container's run is retried once, in a fresh one, only when the wordpress.org download failed with a network error. Uploads the containers' service logs on failure or after a retry. Required (part of `CI`). |
| `CI` | Aggregate gate over `Check`, `Test`, `Build` and `E2E` with a stable name—configure **this** one as the required status check in branch protection, since the matrix job names change whenever the matrix does. |

The arm64 legs use the `ubuntu-24.04-arm` runner, which is free for public repositories and unavailable in private ones.

### Releases

[`.github/workflows/release-cli.yml`](.github/workflows/release-cli.yml) owns `v*` tags and is the only workflow that writes anything:

```bash
# 1. bump `version` in Cargo.toml, refresh Cargo.lock, commit and merge to develop
# 2. tag the merged commit — the tag must be v<Cargo.toml version>
git tag -a v0.2.0 -m "e2sp 0.2.0"
git push origin v0.2.0
```

The workflow then, in order: refuses any ref that is not a tag; fails if the tag does not match the `Cargo.toml` version; re-runs fmt / clippy / tests and the [Docker e2e suite](docker/README.md#ci) on the tagged commit; builds an uncached release binary per architecture; uploads the archives plus `SHA256SUMS.txt` to a **draft** release; signs [build provenance](https://docs.github.com/en/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) for each archive; and only then publishes the release. A tag suffixed with a hyphen (`v0.2.0-rc.1`) is published as a prerelease—the rule that the tag equals `v<Cargo.toml version>` still holds, so set `version = "0.2.0-rc.1"` in `Cargo.toml` for those.

Each release archive contains the `e2sp` binary, `README.md` and `LICENSE`, and needs Ubuntu 24.04 (glibc 2.39) or newer. Consumers can verify a download with:

```bash
sha256sum -c SHA256SUMS.txt
gh attestation verify e2sp-<version>-<target>.tar.gz --repo wp-media/e2e-site-spawner
```

Because the release is assembled as a draft, any failure before the final step leaves an unpublished draft rather than a broken public release: fix the cause and re-run the workflow, or use `workflow_dispatch` against the existing tag (the entry appears once this file is on `develop`).

## Troubleshooting

- **"ELEVATED PRIVILEGES REQUIRED"** – rerun the command with `sudo` (or as root). The CLI prints the exact command to copy/paste.
- **`✗ 'acme.sh' is not usable by root`** (stderr) – install it as root from <https://github.com/acmesh-official/acme.sh> (default location `/root/.acme.sh/acme.sh` is found automatically) or omit `--ssl`. If installed elsewhere, put it on root's `PATH`, e.g. `sudo ln -sf /path/to/acme.sh /usr/local/bin/acme.sh`. `refusing to run acme.sh at /root/.acme.sh/acme.sh: /root/.acme.sh must not be group/world-writable (mode 0777)` names the offending path and the rule it breaks (see [SSL requirements](#ssl-requirements)): fix it with `sudo chown root:root` and `sudo chmod go-w` on that path.
- **`delete`: `✗ Cannot delete site '<site>': acme.sh was not found …` / `acme.sh cannot be used (refusing to run …)`, `but … registers '<site>' for renewal`** – acme.sh state for the site exists but acme.sh cannot be run, so nothing was removed (`--force` does not bypass it): install or fix acme.sh for root (or put it on root's `PATH`), or unregister the site yourself (`acme.sh --remove -d <site>`), then re-run `delete`.
- **`spawn`: `✗ Cannot create site '<site>': its SSL directory '…' already exists` / `its database '…' already exists`** – left over from an earlier site, or owned by something e2sp does not manage; nothing was changed. Look inside; if nobody needs it, remove it as the message says and retry. The check for other users of a database only reads `/var/www/html/<site>/wp-config.php`, so no hit is no proof that it is unused. `e2sp delete <site> --force` can remove more than the message names: anything left under the name (site and SSL directory, database, acme.sh registration).
- **`acme.sh --issue timed out after 900 s and was killed`** – the issuance hung (typically a stalled connection to Let's Encrypt: acme.sh's own requests have no overall time limit), so e2sp killed acme.sh and everything it started, then failed the SSL step like any other acme.sh error (`spawn` is reverted, `update --ssl` restores the config; the domain's acme.sh registration is removed if this run created it). Check the server reaches `acme-v02.api.letsencrypt.org` and re-run. The other acme.sh commands (`--info`, `--install-cert`, `--remove`, `--version`) are limited to 300 s the same way (a timed-out `--info` shows no output: it would be the domain conf, which may hold hook credentials).
- **Ctrl-C during a long step** (acme.sh, the WordPress download/extraction, a WP-CLI setup step) – each of these runs in its own process group, so e2sp first kills that whole group (including e.g. acme.sh's `curl`), then exits as interrupted. Nothing is rolled back: `e2sp delete <site>` removes what the interrupted `spawn` created. After an interrupted `update --ssl` the site keeps working over HTTP, but the next `--ssl` is refused while `/etc/nginx/ssl/<site>` exists: remove that directory (empty if the certificate was not installed yet), then re-run. The same applies to `SIGTERM` and a hangup, unless e2sp was started with that signal ignored (e.g. `SIGHUP` under `nohup`).
- **`Waiting for another e2sp run …`** / **`✗ Another e2sp run is …`** – runs [take turns](#several-runs-at-once). The text names the active one (if that pid is gone, `sudo lslocks | grep e2sp.lock` names the process). If one of its steps hangs, its time limits end it. Two cases never end by themselves:
  - Stopped (`ps -o stat= -p <pid>` starts with `T`): continue it with `fg` in its terminal, or `sudo kill -CONT <pid>`.
  - Nobody reads its output (e.g. a paused terminal or pager, or a program that does not empty the pipe): read it.

  The last resort is `sudo kill <pid>`, for a stopped run followed by `sudo kill -CONT <pid>`. That rolls nothing back: check its site afterwards.
- **`✗ Cannot use the lock file /run/e2sp.lock: …`** – nothing was changed. If something is there that is no regular file, or belongs to another user than root, remove it while no e2sp runs (`sudo rm -r /run/e2sp.lock`); e2sp makes a new file. If it comes back, find out who may write to `/run`.
- **`acme.sh did not issue a certificate` / domain verification failed** – the domain is not resolving to this server yet, or port 80 is blocked. Nothing is installed in that case, and the `spawn` is fully reverted (including the domain's acme.sh registration, if the spawn created it). Point the DNS record and re-run the same command: leftover acme.sh state from the failed attempt is detected and overwritten automatically.
- **`WP-CLI is required for --setup`** – install the phar with the commands printed by the tool (or listed under [WordPress setup requirements](#wordpress-setup-requirements---setup)), making sure it is owned by `root` with mode `0755`. `… directory /usr/local[/bin] must not be group/world-writable (mode 2775)` (e.g. a legacy Debian `root:staff` layout): the phar is fine, fix the directory with the printed `sudo chown root:root <dir> && sudo chmod go-w <dir>`.
- **`Cannot use /etc/e2sp/config.toml`** – nothing was created or changed. Every WordPress install and `--setup` reads the [config file](#setup-profiles), so a broken one blocks them (`--no-wp` spawns and other commands are unaffected). Fix what the message names: the TOML at the given line/column, a refused `wordpress.download_url` (the rule it breaks, see [WordPress download mirror](#wordpress-download-mirror)), or the file permissions (`sudo chown root:root /etc/e2sp/config.toml && sudo chmod 600 /etc/e2sp/config.toml`).
- **`Cannot load setup profile`** – nothing was created. The profile name is not defined in the config file (the message lists the available ones) or a profile name is invalid.
- **`WordPress setup preflight failed`** – nothing was created (`spawn`) or changed (`update`). Install the packages named in the message (typically `php<X.Y>-cli php<X.Y>-mysql`) and re-run.
- **`The login could not be written to stdout: …`** (`--setup`, exit 1) – its reader was gone, the disk full, or a non-blocking pipe had no room, so the generated passwords are lost. The site works and nothing is reverted. Run the printed command for each user: it asks for a new password (or reads it from stdin) and shows it again, so mind who sees the output. Passwords from a profile are not lost: no message, exit 0. A closed stdout (`>&-`) or `/dev/null` counts as written.
- **`setup skipped: …`** (`update --setup`) – another requested step or the nginx reload failed, so setup did not run. Fix it, do the numbered steps (if any) and run the printed command.
- **`WordPress URLs not checked: …`** / **`WordPress home was not switched to https`** / **`… Nginx does not answer …`** (`update --ssl`) – SSL is set up, but `siteurl`/`home` may still be `http://`. Fix the cause and re-run `update <site> --ssl` (see [`--ssl`](#update)), or change both URLs in wp-admin > Settings > General. `Nginx does not answer` although it reloaded: usually another program holds port 443 (`ss -ltnp 'sport = :443'`); nginx then keeps its old configuration. Or a site declares `listen 443 ssl proxy_protocol`, which nginx applies to every site on that address: plain TLS clients, e2sp's check included, then get no answer.
- **Lines starting with `    | `** – output of the site's own code or of a tool (WP-CLI, acme.sh, curl, nginx), quoted, cleaned and shortened by e2sp. Never run commands found in such lines.
- **`WordPress setup step '…' failed: … timed out after N s and was killed`** – a WP-CLI setup step outlived its limit (900 s for the language-pack download from wordpress.org, 300 s for local steps such as `core install` or `option update`), so e2sp killed it and everything it started. `spawn` is reverted; `update --setup` prints how to re-run or finish by hand. Check the server reaches wordpress.org and the database is not stuck on a lock, then re-run. Without `php<X.Y>-curl`, WordPress's own 600 s download limit applies per read only, so a trickling connection runs until e2sp's limit.
- **`Failed to install WordPress …: Command failed with status exit status: N: curl: (N) …`** – the WordPress download from wordpress.org failed after up to 3 retries (curl aborts an attempt that cannot connect within 30 s, stalls under 1 KiB/s for 60 s or exceeds 5 min, and starts no retry after 5 min, so it gives up within ~10 min). The archive is downloaded by root to a private `0700` directory `/tmp/e2sp-wp-download-*` (never the web root; `/tmp` must be root-owned and sticky or not world-writable), extracted as `www-data` and removed afterwards; an interrupted run (Ctrl-C) can leave that directory behind, safe to delete. The `spawn` is reverted; check the server can reach `https://wordpress.org/latest.tar.gz` (or your [mirror](#wordpress-download-mirror)) and re-run. `curl: (1) Protocol "http" disabled` / `curl: (47) Maximum (5) redirects followed`: the mirror redirects to plain http or too often; point `download_url` at the final `https` URL.
- **`Extracting the WordPress archive timed out after 300 s and was killed`** / **`Downloading WordPress (curl) timed out after 665 s …`** – the extraction (or a curl that ignored its own limits) hung, so e2sp killed it with everything it started; the `spawn` is reverted (`update --wp` too). Check the site's filesystem is healthy and re-run.
- **`update --wp` fails extracting WordPress (`Permission denied`)** – WordPress is extracted as `www-data`, so a root-owned subdirectory added by hand to a static site blocks it (fail closed: the update is reverted). `chown -R www-data:www-data` that directory, then re-run.
- **`nginx -t` / `nginx -T` / `nginx -s reload` `timed out after 60 s and was killed`** – nginx loads its whole configuration for each of these, resolving every upstream name in it: check the server's DNS (`/etc/resolv.conf`) and that its disks respond, then re-run. The running Nginx is not affected. A `spawn` is reverted (if nginx also hangs then, `✗ Nginx may still serve site …` tells what to run); `update` restores the config if `nginx -t` times out; `delete` changes nothing if one of its first checks does. After a timed-out reload (or the last `nginx -t` of `delete`), `update`, `activate`, `deactivate` and `delete` keep their change: run `sudo nginx -t && sudo systemctl reload nginx`.
- **`cannot load certificate key … bad password read`** – e2sp runs nginx without a terminal, so nginx cannot ask for the passphrase of a password-protected certificate key: set `ssl_password_file` for it.
- **Nginx validation failures** – inspect `nginx -t` output. The tool cancels the operation if validation fails before or after file changes.
- **`Internal error at …`** (exit 1) – a bug in e2sp. The command stopped where it was, without a rollback: check the site first (config, files, database, certificate), and do not simply repeat a changing command. Then report the whole line, the command and the output before it. The line names the place in the source, plus the e2sp function that led there if the place is in a library. The message is hidden if it was built at run time, because it could quote a password. Only where a repetition is harmless (e.g. `list`), `sudo RUST_BACKTRACE=1 e2sp …` adds a backtrace.
- **Database errors** – ensure the MySQL root user can create databases without a password or update `src/constants.rs` to match your environment.
- **`Lock wait timeout (error 1205 …)`** / **`No answer from the MySQL server within 120 s`** – another session held a lock (e.g. an open transaction, a running import), or the server hung. A lock-wait timeout applied nothing; after a no-answer timeout e2sp ends its session, but the statement may have taken effect, and the message says what to do. `spawn` is reverted, though a database whose `CREATE` timed out may remain; `delete` has already removed everything else. Once the lock is released (`SHOW PROCESSLIST` shows the holder), `e2sp delete <site> --force` drops a remaining database; if a timed-out `DROP` did complete, run the `REVOKE` the message prints.

## License

Distributed under the MIT License. See `LICENSE` for more information.

## Author

Sandy Figueroa: [Github](https://github.com/sandyfzu)

## Reference documentation

- [Rust Book](https://doc.rust-lang.org/book/)
- [Clap](https://docs.rs/clap/latest/clap/)
- [Internal QA LNMP guide](https://www.notion.so/wpmedia/LNMP-WordPress-site-on-Nginx-137b1ef929d14b029a940567f0605a4c)
