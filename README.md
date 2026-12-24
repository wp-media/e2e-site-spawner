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
- `--ssl` lets acme.sh put its challenge files into `/var/lib/e2sp/acme`, not into the site directory, which local users can change. e2sp creates that directory (root's, `0755`, shared by all sites) and refuses one that others could change; do not remove it. **`update --ssl` on a site of e2sp 0.1.x** first changes the challenge lines in its nginx config accordingly, and goes on only once nginx serves that directory on every address where it serves the site (port 80, asked from this host). Which addresses those are the config decides: a block that names the site or whose paths may lead into its directory. If another one serves the site's files (any local user can do that by a symlink in an open directory, e.g. that of Debian's default block), `--ssl` goes on with the warning [`challenge_not_served`](#warnings): renewals fail only if the DNS sends the CA to that address. It is refused, too, if that cannot be checked: an address of the site wants the PROXY protocol (`listen … proxy_protocol`) or limits requests to about one per second, or so many addresses do not answer that the check takes more than 60 s. A config whose challenge lines were edited is not changed: if nginx does not serve the directory, `--ssl` is refused before a certificate is requested, with the lines to add.
- A failed certificate request is recoverable: the tool inspects what acme.sh holds for the domain before issuing, overwrites leftover state from an earlier attempt (`acme.sh --issue --force`), reuses a still-valid certificate instead of re-issuing it (of two, one with an RSA and one with an ECC key, the one that this site can renew; after `delete` or a rollback, acme.sh no longer tracks it: its registration is restored when it names the same domain and either the site directory or `/var/lib/e2sp/acme` as webroot, otherwise the certificate is re-issued so renewals keep working), and refuses to install anything until acme.sh has actually produced a certificate. Just fix the DNS and run the command again.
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

#### Once per server: `migrate-acme`

Sites that got HTTPS from e2sp 0.1.x or an early 0.2.0 have a security hole: at every certificate renewal, root writes a file into the site directory, and any local user, or PHP of the site, can redirect that write to files of root. **Installing the new version does not close it for sites that are there already.** So after the installation, once on every server:

1. Run `sudo e2sp migrate-acme`. It asks for no certificate, takes a few seconds per site, and renewals work all the time.
2. Read the output. Each site has a line:
   - `✓ …`: in order. Nothing is left to do for it.
   - `✗ …`: **still exposed, or its renewals are not certain.** The lines below say why and what to do, e.g. which lines to add to a config that was edited by hand, or that a deactivated site must be activated first.
   - `⚠ …`: something that e2sp leaves alone, e.g. a certificate for a domain that is none of its sites. Read it once; it does not change the exit code.
3. Do what the `✗` lines say and run the command again, **until its exit code is 0** (`echo $?`). A repeat is harmless: sites in order are only checked.

- **Until then the sites with `✗` stay as exposed as before.** They go on working, and so do their renewals. `update <site> --ssl` and `activate` name the command as long as such a site needs it.
- **No way back to an older e2sp afterwards.** Do not install one on this server again: it does not know the new directory. It writes nginx configs without it, and can combine one with an acme.sh record that already names it. That site's certificate is then not renewed, and nobody notices until it expires. If it has happened, install this version again and run `sudo e2sp migrate-acme`, which repairs it. The same helps after you restored an old nginx config from a backup.

Details: [`migrate-acme`](#migrate-acme). For scripts: [`migrate-acme --json`](#migrate-acme---json).

#### What changed since 0.1.2

Sites made by 0.1.2 work on without a change (with HTTPS they need [`migrate-acme`](#once-per-server-migrate-acme) to be safe), unless their name has uppercase letters (below). Messages have changed: scripts should use [`--json`](#use-from-scripts-and-agents). Without it, this is different:

| Situation | 0.1.2 | Now |
| --- | --- | --- |
| `activate` of a site that does not exist | exit 0 | exit 1 |
| `activate`, `deactivate` or `update` that leaves the nginx config as it is (nothing to change, or only `--wp`) while nginx is stopped | exit 0 | exit 1: they reload nginx too. `--wp` has added WordPress all the same |
| `delete` that could not remove a part (e.g. MySQL is down) | exit 0 | exit 1 |
| `update` without any flag, but nginx rejects its configuration, or the site does not exist, is deactivated or not e2sp's | exit 0 | exit 1 |
| `update --ssl` of a site that serves HTTPS | exit 1 | exit 0, nothing to do |
| `update --ssl` of an installed WordPress | its URLs stay `http` | switches them to `https` |
| `delete`, `activate`, `deactivate` of a site whose config is not e2sp's | done | refused, exit 1 |
| `delete` of a name without e2sp config, but with files or a database | removed | refused, exit 1, unless `--force` |
| `delete` while another nginx config uses the site's files, or acme.sh has the domain but is missing | removed | refused, exit 1 |
| `delete` of a name whose database belongs to another site (`a.b.com`, `a-b.com`) | database dropped | database kept |
| `delete` of a deactivated site, or after a killed run | leaves the `.conf.deactivated`, or the temporary `conf.d/.<site>.conf.*.tmp` | removes them |
| `delete` of a WordPress site | leaves the MySQL grant | revokes it |
| `activate`, `deactivate` that nginx rejects, or whose new config name exists | stays renamed; the other file is overwritten | undone; refused. Exit 1 |
| `spawn` with an existing database or SSL directory, or without MySQL | fails on the way, rolled back | refused before any change |
| `spawn` of a WordPress site, or `update --wp`, if another site has the same database name (`a.b.com`, `a-b.com`), even one without a database or not e2sp's | done | refused, exit 1 |
| `spawn` of a name that has only a `.conf.deactivated` | created | refused, exit 1 |
| Name with uppercase letters | kept | lowercased; a site that has such a name is refused by every command: rename or remove it by hand |
| Two runs at once | overlap | the second [waits](#several-runs-at-once), up to 2470 s |
| `--ssl` that fails | acme.sh goes on renewing the domain | the domain is unregistered |
| nginx hangs | e2sp hangs | exit 1 after 60 s |
| Output that nobody reads (`\| head`) | stops the run, exit 101 | the run goes on |
| `list` | leaves out symlinked configs and `server{` without a space; exit 0 if `conf.d` is no directory | lists both; exit 1 |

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
| `delete <site> [--force] [--json]` | Removes nginx configs (`.conf` and/or `.conf.deactivated`), site files, SSL certificates, and the MySQL database. Refuses sites not managed by e2sp; `--force` only cleans leftovers of a site with no e2sp config. `--json`: [for programs](#delete---json). |
| `deactivate <site> [--json]` | Renames the nginx config to `.conf.deactivated` to take the site offline without deleting assets. Refuses sites not managed by e2sp. `--json`: [for programs](#activate---json-and-deactivate---json). |
| `activate <site> [--json]` | Reverts the `.deactivated` config back to `.conf` and reloads nginx. Refuses sites not managed by e2sp. `--json`: [for programs](#activate---json-and-deactivate---json). |
| `update <site> [--wp] [--ssl] [--php X.Y] [--setup [--profile NAME]] [--json]` | Switches an existing site's PHP-FPM version, adds WordPress to a static site and/or enables SSL on an HTTP-only deployment (an installed WordPress is switched to `https` URLs). `--php` has no default (omitted = keep the current version). `--setup` then finishes a not-yet-installed WordPress (no wizard), with values from a [setup profile](#setup-profiles). `--json`: [for programs](#update---json), with `--setup` including the passwords. |
| `migrate-acme [<site>] [--json]` | Has acme.sh put the challenge files for renewals outside the site directory, for sites that got HTTPS from an older e2sp: one, or all that e2sp manages. Run it [once per server after the upgrade](#once-per-server-migrate-acme). `--json`: [for programs](#migrate-acme---json). |
| `list [--json]` | Displays all configured sites with their status, features, and management information. `--json`: [for programs](#list---json). |

Every command but `list` also takes `--wait <SECONDS>`, see [Several runs at once](#several-runs-at-once).

Use `e2sp <command> --help` for command-specific usage text and examples.

### Several runs at once

Runs that change something take turns, whatever site they are for. A run that finds another one active says so once on stderr, `Waiting for another e2sp run (pid 1234, spawn shop.example.com, running for 95 s)...`, and starts when that one has ended, its rollback included. `list` never waits.

- `--wait <SECONDS>` (0 to 86400, default 2470) limits the wait; `0` does not wait. Then: `✗ Another e2sp run is …` (`busy`), exit 1, nothing changed, safe to repeat. The default covers a run whose longest step hangs and whose whole rollback hangs too.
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

  Until WordPress is installed, [the site is closed](#closed-until-installed), so nobody else can install it. Before creating anything it checks the profile, the site name (database name length), WP-CLI, the PHP CLI's `mysqli` extension and the timezone; any failure exits 1 with nothing created (except the shared WP-CLI state directory). A setup step that fails after the site was created reverts the whole spawn. On success it prints:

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
| `permalink_structure` | string | `/%postname%/` | `""` leaves them to WordPress: `/%year%/%monthnum%/%day%/%postname%/` if this host can reach the site by its name, else plain links; otherwise starts with `/`, no whitespace, ≤200 |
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

Destroys everything created by `spawn`, including SSL directories and databases, then reloads nginx. This command is destructive and cannot be undone. It removes the site's nginx config whether it is active (`.conf`) or deactivated (`.conf.deactivated`), and temporary copies of it that a killed run left (`.<site>.conf.*.tmp`).

Like `deactivate`, `activate` and `update`, it only acts on sites managed by e2sp: if `<site>.conf` or `<site>.conf.deactivated` exists without e2sp's marker comment (a hand-written config) or cannot be read, it exits 1 with `✗ Site '<site>' is not managed by e2sp. Cannot delete.` and changes nothing (files, SSL, acme.sh and database included). A symlinked config counts as unmanaged (e2sp never creates one).

When neither config exists, e2sp cannot tell whose the name's remaining resources are (e.g. a site served by a differently named config). If nothing exists (site dir, SSL dir, database `wp_<site>`, acme.sh registration) it reloads nginx, which may still serve the site from memory after an interrupted `delete`, prints `✓ Site '<site>' does not exist; nothing to delete.` and exits 0 (1 if nginx cannot be reloaded, e.g. because it is stopped); a database that belongs to another site is only noted (`Note: database … is used by site …`), and a grant that an interrupted `delete` left on the name of the missing database is revoked, unless another site may use that name. On a host without acme.sh (it is only needed for `--ssl`), nothing counts as registered with it, unless `/root/.acme.sh/<site>[_ecc]/<site>.conf` exists (see below). Otherwise it exits 1 with `✗ Site '<site>' does not exist (no e2sp Nginx config), but leftovers were found:`, one line per leftover (a check that could not run, e.g. MySQL down, is listed as `(could not check: …)`), and changes nothing. `e2sp delete <site> --force` removes those leftovers anyway; it never removes or overrides a config not managed by e2sp, nor a database used by another site, nor a config differing only in letter case.

Before removing anything, `delete` (with or without `--force`) refuses when another config uses the site directory or `/etc/nginx/ssl/<site>`: anything nginx loads (`nginx -T`: `conf.d`, `sites-enabled`, `include`d files; paths relative to `/etc/nginx` such as `ssl/<site>/…`, spellings like `./ssl/<site>` or `/etc/nginx//ssl/<site>`, paths through symlinks and configs that are symlinks into the directory count) plus deactivated `conf.d` configs. Removing them would break that config. Not detected: paths built from variables, bind mounts, symlinks whose name is not UTF-8, and a file that only a deactivated config `include`s. It exits 1 with `✗ Cannot delete site '<site>': another Nginx config uses its files:` plus one `- <dir> is used by <file>` line each and changes nothing. If `nginx -T` fails or a config cannot be read, it refuses too (`… cannot check whether another Nginx config uses its files:`). A symlink at either path is removed as a link, never followed.

It also refuses up front, `--force` included, when the site's acme.sh registration (`/root/.acme.sh/<site>[_ecc]/<site>.conf`) exists but acme.sh is missing, untrusted (only an unsafe `/root/.acme.sh/acme.sh`), cannot be started (e.g. `Exec format error`) or does not answer within 300 s: removing the site would leave a renewal behind that e2sp cannot stop. It exits 1 with `✗ Cannot delete site '<site>': …` naming the cause and the conf, and changes nothing; install or fix acme.sh for root, or run the printed `acme.sh --remove` command, then re-run `delete`. Without that conf, an untrusted, unstartable or hung acme.sh only prints a `⚠ … treating it as not registered` warning naming the cause, so sites without SSL can still be deleted. This refusal comes after the unmanaged-config, letter-case and files-in-use refusals, and before `--force` announces any removal; on the no-config path acme.sh is queried earlier (the leftovers list needs the answer), so its `⚠` warning may print before those refusals.

`delete` keeps going when a step fails (e.g. MySQL is down) so it cleans as much as it can, but then exits 1 with `✗ Site '<site>' was only partially deleted: …`; re-run it (with `--force` once the config is gone). If `nginx -t` fails after the removals, nginx is not reloaded and it exits 1 with `✗ Nginx configuration is invalid after deleting site '<site>'; Nginx was not reloaded.` (`could not be checked` instead of `is invalid` if `nginx -t` could not finish; plus the partial-delete line when a step also failed).

#### `deactivate` / `activate`

Toggle site availability by renaming the nginx configuration (`example.conf` ↔ `example.conf.deactivated`). Site files, SSL assets, and databases remain untouched. A site already in that state prints `Nothing to deactivate/activate …` and exits 0. So does `deactivate` of a site that does not exist; `activate` of one exits 1. Before that answer nginx is checked and reloaded too, as an earlier run may have been interrupted before its reload; if that fails (e.g. nginx is stopped), the exit code is 1. Both exit 1 without renaming when the config is not managed by e2sp (a symlink included), or when the other name already exists (the rename is atomic and never overwrites it).

nginx must accept the configuration after the rename (`nginx -t`): if not, e.g. because another config uses a zone that this one defines, the rename is undone and the exit code is 1. If only the reload fails, the rename stays (exit 1): start nginx if it is stopped, else reload it.

**Killed between the rename and its undo** (`kill -9`, Ctrl-C), such a rename leaves a configuration that nginx rejects, and every e2sp command but `list` then refuses with `nginx_invalid`. Rename the file back by hand, here after a `deactivate`: `sudo mv -nT /etc/nginx/conf.d/<site>.conf.deactivated /etc/nginx/conf.d/<site>.conf`, then check with `sudo nginx -t`.

`activate` warns (exit 0) if acme.sh writes the site's challenge files into an open directory, or if the config does not prove that its renewals work: [`migrate-acme <site>`](#migrate-acme) checks and repairs that. It knows this from acme.sh's records in `/root/.acme.sh` (or the certificate home saved in `account.conf` there) and does not run acme.sh. nginx is not asked, so a config with a line that e2sp cannot judge, e.g. an `include` of your own, gets this warning every time: if `migrate-acme <site>` exits 0, ignore it.

#### `update`

Extends an existing site in-place. Only active sites managed by e2sp: a hand-written config exits 1 (`not managed by e2sp`), a deactivated site exits 1 asking to `e2sp activate <site>` first. Without any option only this is checked. Options:

- `--wp` – installs WordPress into an existing static site after ensuring no previous installation or database exists. Downloads from wordpress.org or the [mirror](#wordpress-download-mirror); the config file is checked before any step.
- `--php X.Y` – rewrites every `fastcgi_pass` socket in the site's config to `/var/run/php/phpX.Y-fpm.sock` (atomic write, symlinks refused), validates nginx, and restores the original file on failure. Changes nothing if the site already uses `X.Y`, but nginx is reloaded (see below). Refuses hand-edited configs whose `fastcgi_pass` is not a managed socket (e.g. `127.0.0.1:9000`). Exits 1 before changing anything if the socket is missing.
- `--setup` – finishes the WordPress install with WP-CLI, like `spawn --setup` (same requirements, `default` [profile](#setup-profiles) and login summary). Counts as an update on its own (`update <site> --setup` for a site created without it), or combine it with `--wp` for a static site. Before any step runs it checks the profile, WP-CLI, the PHP CLI (the `--php` target, else the site's detected version; an undetectable version exits 1) and, without `--wp`, that the site has a `wp-config.php` (`✗ not a WordPress site (use --wp --setup)`) and is not installed yet (installed sites are refused, never overwritten). With `--wp` on a site that already has a `wp-config.php`, an installed WordPress is refused the same way, before any step. It runs last, only if every other requested step succeeded and nginx was validated and reloaded; otherwise `--wp` is skipped, too, and it prints `✗ setup skipped: …` plus the command to re-run and the update exits 1. That command can succeed as printed: it repeats the flags whose change did not stick (e.g. `--ssl --setup`, so the site URL stays right) plus `--profile NAME` when not `default`; it never repeats a flag whose feature already exists (`--ssl` on a site with an HTTPS block, `--wp` with a `wp-config.php`: a note says so). When something must be done first it lists numbered steps: after a failed reload, reload nginx (the changes are on disk, so they are not repeated, but for `--ssl`, which still has to check the renewals); after the pre-update config was restored, remove the certificates the restore kept (`sudo rm -r /etc/nginx/ssl/<site>`, `--ssl` refuses while they exist); if that restore failed, repair the config first. Preflight refusals end with `Nothing was changed.`. The site URL is `https://<site>` if e2sp's HTTPS block was active before or `--ssl` succeeded in this run, else `http://<site>`; when the block is there but commented out, edited or using another certificate, a `⚠` says so and how to get `https`. Nothing is reverted on failure:
  - `core install` failed → fix the cause and re-run `update <site> --setup` (plus `--profile NAME` when not `default`, as printed; the `php<X.Y>-cli php<X.Y>-mysql` hint is printed for this step, or when WP-CLI's error names PHP or `mysqli`). A site whose WordPress was added with `--setup` is [closed](#closed-until-installed) until then, and the re-run completes whatever is there, with new passwords. On one that was made without `--setup`, unless WP-CLI could not even be started, WordPress may be installed all the same, so the administrator's login is printed: save it. If the re-run is refused because WordPress is installed, that login is the right one, but the administrator or its role may be missing: the three printed commands fix that.
  - `core install` interrupted before WordPress had its address, or by a setup with another administrator → `--setup` is refused with `WordPress is only half installed`: in the first case WordPress would refuse its own installer, in the second the site would get two administrators. The message says how to go on: in the first case with the command that empties the database (`wp db reset`), unless another site may use it, in the second with the `admin_user` that a profile needs. If it says that a person must look first, do that before you run it: it deletes everything in the database.
  - a later step failed → WordPress **is** installed, so a re-run is refused. The tool prints the login of each user that exists (a generated password is not shown again: save it) and the exact sandboxed `wp` command for each step that did not complete (run them as root from `/`; a failed timezone read-back is listed from its write). Public values (timezone, `blog_public`) are piped in literally; custom option values are shown reading `$VALUE` (set it to the profile's value) and are never printed. The command that creates the second user reads its password from `$VALUE` the same way: the profile's `non_admin_password`, or a new one of your choice. If creating it is what failed, the user may exist without its role: its password and the command that sets the role are printed too.
- `--ssl` – refuses a site whose config already has an HTTPS block on any port (unless it is e2sp's and live, see below) or refers to `/etc/nginx/ssl/<site>` (comments count), or whose `/etc/nginx/ssl/<site>` exists (the message says whether another nginx config uses it; only if none does, it has the command that removes it). Otherwise it generates certificates, backs up the nginx config, appends the HTTPS block, validates nginx, and reverts on failure (restoring the config and removing the new SSL directory; new challenge lines stay if acme.sh still has the domain). The HTTPS block uses the site's current PHP version (or the `--php` target), so both blocks always match; if the version cannot be detected, `--ssl` exits 1 before issuing a certificate or changing anything (fail closed): pass `--php X.Y` when the `fastcgi_pass` lines name different versions, or fix them by hand when they are missing or not a managed socket (e.g. `127.0.0.1:9000`). Like `--php` (but not `--wp`, which never writes the nginx config), it also refuses a site config that is a symlink or not a regular file, since a failed change could not be rolled back through it. That revert also unregisters the domain from acme.sh (`acme.sh --remove`, so it stops renewing it) when this run registered it; a registration that existed before is kept (acme.sh still tracks it: re-run `update --ssl` to reuse it, or `e2sp delete` / the printed `acme.sh --remove` command to stop renewals). acme.sh's certificate files are kept either way.
  - **Site already on HTTPS**: when e2sp's HTTPS block is active in the config and nginx answers a local TLS handshake with the installed, unexpired certificate, `--ssl` is a no-op (exit 0, `✓ SSL is already enabled …; nothing to change`), also combined with other flags, which then run normally. A block that is commented out, edited beyond recognition (e.g. a certificate other than `/etc/nginx/ssl/<site>/fullchain.pem`) or not live is refused with the cause (exit 1). nginx is reloaded before that is decided, so a repeat also finishes an `--ssl` that was killed before its reload, or before it had moved the challenge files of the renewals out of the site (not on a site whose challenge lines are those of e2sp 0.1.x or edited: that is for [`migrate-acme`](#migrate-acme), which a `⚠` names if acme.sh still writes into the site or renewals would fail). An expired certificate counts as not live: the message shows the `acme.sh --renew` command for each registration of the site. Use it as printed: a certificate with an ECC key (in `/root/.acme.sh/<site>_ecc`, the default of acme.sh 3.0.7 and later) needs `--ecc`, one with an RSA key (in `/root/.acme.sh/<site>`) must not have it. Without `--ecc`, acme.sh looks into `/root/.acme.sh/<site>` if that exists, even if it is empty, and then renews nothing.
  - **Installed WordPress**: once nginx really serves HTTPS (checked the same way), e2sp switches `siteurl` and `home` from `http://<site>[:80][/path]` to `https://<site>[/path]` with WP-CLI, then reads them back (`✓ WordPress home: http://… -> https://…`). Links stored in posts, widgets or other options are **not** rewritten (use `wp search-replace` for those). A not-yet-installed WordPress and static sites have nothing to switch; with `--setup`, setup writes the `https` URL itself.
  - Left unchanged, with a `⚠` naming the reason: a URL on another host or a custom port; a URL set by `WP_HOME`/`WP_SITEURL` (the option would be ignored: the message names the constant, plus the `define()` to set when the current value shows it); a multisite; a site whose URLs cannot be read (no usable WP-CLI or `php<X.Y>-cli`/`-mysql`, broken site or database). None of these fails a new `--ssl`; WP-CLI is **not** required for it.
  - If HTTPS is not live, or a URL could not be switched, the update exits 1 with the cause per option and how to finish; SSL stays enabled and the other URL is still switched.
  - Re-running `update <site> --ssl` finishes an incomplete switch (exit 0): no new certificate, only an nginx reload and what is still on `http://`. While the URLs cannot be read it exits 1, since something may be left to do.
  - Behind a proxy or CDN that ends TLS and reaches this server over plain http, WordPress needs `X-Forwarded-Proto` handling (e.g. in `wp-config.php`), or `https` URLs can cause a redirect loop in wp-admin.
- `--profile NAME` – uses profile `NAME` from [`/etc/e2sp/config.toml`](#setup-profiles) instead of `default`, exactly as on `spawn` (loaded before any step; requires `--setup`, exit 2 otherwise; invalid names exit 2), e.g. `sudo e2sp update example.com --wp --setup --profile qa`.
- `--json` – for programs: one JSON document on stdout, everything else on stderr, see [`update --json`](#update---json). With `--setup` it holds the logins; the summary is not printed.

Steps run in the order `--php` → `--ssl` → `--wp` (→ `--setup`, see above), each even if another failed, with two exceptions, which are skipped and count as failed: `--ssl` when `--php` failed, because its HTTPS block would not match the HTTP block, and `--wp` with `--setup` when anything failed before. A WordPress that nobody has installed belongs to whoever opens it first, so with `--setup` it is only added when it can be installed at once, and it is [closed](#closed-until-installed) until then. Before `--wp`, if a successful step changed the nginx config, the combined result is validated and nginx is reloaded so the change takes effect; if that final validation fails, the config is restored to its pre-update state (only new lines for ACME challenges stay, as acme.sh may need them to renew). If no step changed it, nginx is reloaded all the same, without a word and also if a step failed: an earlier run may have been killed before its own reload. If nginx cannot be checked or reloaded then (e.g. it is stopped), the update exits 1. If a step's own rollback fails, the update restores the pre-update config (which also undoes earlier successful nginx changes, such as a `--php` switch in the same run), does not reload nginx, and keeps any certificates the successful steps created; the exit status is `1`. After `--php` with `--ssl`, nginx may then still run the new PHP version, because acme.sh reloads it when installing the certificate: the output says so and prints the command that makes nginx load the restored config. The command exits with status `1` if any requested step (including `--setup`), the validation, the reload, or a needed switch of the WordPress URLs to https failed.

#### Closed until installed

Nginx serves a site while e2sp adds WordPress, and whoever opens a new WordPress first becomes its administrator (`install.php`), or makes it use a database of his own (`setup-config.php`). So `spawn --setup` and `update --wp --setup` put a `wp-config.php` in place before any other file of WordPress that answers every visitor with `503 Service Unavailable` (`Retry-After: 30`), and open the site as soon as WordPress is installed. Static files are served all the time; WP-CLI works.

- **A run that is killed or fails before that leaves the site closed**, never open (a failed `spawn` removes it). Finish it with `sudo e2sp update <site> --setup`; if that says `not a WordPress site`, with `--wp --setup`. It also completes an installation that was interrupted halfway, with new passwords, if the profile has the same `admin_user` as the interrupted one. What `WordPress is only half installed` and an existing database report needs something else first; the message says what, with the command:
  - The database has the administrator of another profile: use that profile, or one with the same `admin_user`.
  - It has more users, or there is a trace that somebody has used the account (a session, an application password, a requested new password; who has logged out again leaves none): a person must look. The way out is `e2sp delete` and a new site.
  - `Database '…' already exists`: probably e2sp was killed right after creating it. If it is empty and no other `wp-config.php` names it, the message has the statement that drops it; else a person must look.
- **A new site with the name of a deleted one:** PHP may still run the old site's `wp-config.php` from OPcache, which lets everybody in. So before anything of WordPress is there, e2sp asks every running PHP-FPM for the new file and waits up to 65 s for it (`opcache.revalidate_freq` is 2 s by default). **Every** version is asked, also one the new site does not use: an upload to the deleted site that is still going on ends there. If one does not follow, e.g. with `opcache.validate_timestamps=0`, it stops with `PHP-FPM X.Y does not run the wp-config.php that keeps the site closed` (`php_unavailable`): restart that PHP-FPM as the message says and run the same command again. If the message says that PHP-FPM `cannot open the file` (`chroot` or `open_basedir` in its pool), a restart does not help: let it read the site's directory, or stop it if no site uses it. If `PHP-FPM X.Y still answers for the site with 503` is printed after a setup, a restart helps, too. Not certain if the old `wp-config.php` was a symlink to a file that is still there: restart PHP-FPM first then.
- No file named `wp-config.php` in the archive of a [mirror](#wordpress-download-mirror) is unpacked, at whatever depth (wordpress.org has none).
- To open it without e2sp, delete the lines from `/* e2sp: closed until WordPress is installed (begin) */` to `(end) */` in its `wp-config.php`. If WordPress is not installed yet, it then belongs to the next visitor.
- **Without `--setup` the site is open from the start:** the first visitor installs it, so do that at once. A later `update <site> --setup` does not close it before: if somebody was faster, it refuses (`WordPress is already installed`), or its installation fails: look at the users then.

#### `migrate-acme`

acme.sh runs as root, and for a site that got HTTPS from e2sp 0.1.x or an early 0.2.0 it writes the challenge file of every renewal into the site directory. Local users and the site's PHP can redirect that, e.g. to make a root-only file readable for everybody. `sudo e2sp migrate-acme` moves these files to `/var/lib/e2sp/acme`, for every site that e2sp manages, in order of their names; `sudo e2sp migrate-acme <site>` for one. No certificate is requested. **Until it has run for a site, that site stays exposed.**

For each site: the challenge lines in its nginx config are replaced, nginx must accept and load it, every name of the certificate must be served from the new directory, on every address where nginx serves the site ([as for `--ssl`](#ssl-requirements)), and only then acme.sh's record is changed. So renewals work at every moment, also after `kill -9`; a repeat finishes the site. If a step fails, the config is taken back.

- One line per site: `✓ … acme.sh renews the certificate through '/var/lib/e2sp/acme' now`, `✓ … nothing to change` (also for a site without a certificate, or whose acme.sh record names a DNS API or a directory outside `/var/www`) or `✗ …` with the cause. A failure does not stop the others. Exit 0 only if no site failed or was skipped.
- **Edited config:** never changed. If nginx does not serve the new directory with it, the lines to add are printed; add them and run the command again. An HTTPS block written by hand without these lines is a warning even if the site is moved: once port 80 redirects to it, renewals fail.
- **Deactivated site:** nginx cannot be asked about it, so it moves only if its config proves that renewals will work: every `server` block in it has the challenge lines and every name of the certificate, no other file is included, no redirect leads elsewhere, every other line of the block is known to do no harm, and no other nginx config uses the site directory or answers for the site. Harmful is e.g. `deny`, `auth_basic` or `limit_req` for the whole block, also if `location /` lifts it, as the challenge lines would inherit it; an `if` that looks for a file; or a directive that e2sp does not know. The same goes for such a rule for all sites (in `nginx.conf`) that a location of the site lifts. Else the site stays as it is (✗, with the line or the reason), and acme.sh still writes into its directory: activate it, then run the command again.
- **Certificate that is also for another site of e2sp:** it moves once that site has moved. The message says so; run the command again.
- **Another directory below `/var/www`** in the record of a site, e.g. `/var/www/html` itself: just as open to local users, but e2sp does not know what it is for. The site is a failure, with the line to set in acme.sh's record.
- **At the end** acme.sh's records are read once more. If acme.sh renewed a site at the same moment and wrote its old record back, the site is a failure: run the command again. Without `<site>`, a warning also names every other domain for which acme.sh writes below `/var/www`, e.g. that of a hand-written config; e2sp leaves it as it is, and the exit code does not change.
- **`Nginx is not seen to have loaded its configuration`:** its error log says why, e.g. a port that another program uses. `nginx -t` and `systemctl reload nginx` do not notice that.
- It begins with no further site 20 minutes after its start; those are `skipped`. Run it again.
- **`--json`** – for programs: one JSON document on stdout, everything else on stderr, see [`migrate-acme --json`](#migrate-acme---json).
- **If you add an HTTPS block by hand later** and redirect port 80 to it, give it the challenge lines, too (the command prints them for a config that lacks them): without them renewals fail, and only this command notices.
- **A file with a long random name in `/var/lib/e2sp/acme/.well-known/acme-challenge/`** is what an acme.sh or e2sp that was killed has left: tiny, public by design and harmless. Nothing removes it; you may, while neither runs. Do not remove the directories.
- Safe to repeat at any time, e.g. after an old config was restored from a backup, whose renewals would fail: it repairs that.

#### `list`

Provides a comprehensive inventory of all configured sites on the server. The command scans `/etc/nginx/conf.d/` for configuration files and displays:

- **Site name** – The domain name extracted from the config filename
- **Features** – Indicates if SSL and/or WordPress are enabled, and the PHP-FPM version (color-coded)
- **Status** – Shows if the site is active or deactivated
- **Management** – Identifies sites managed by e2sp vs. external configurations

Output format (`<features>` is a comma-separated list in the order `ssl` (only when HTTPS is configured), `wp` (only when there is a `wp-config.php` that does more than [keep the site closed](#closed-until-installed)), `php X.Y` (`php ?` if it cannot be detected)):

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

## Use from scripts and agents

Every command takes `--json`. What holds for all of them comes first, then what is special about [`list`](#list---json), [`spawn`](#spawn---json), [`activate` and `deactivate`](#activate---json-and-deactivate---json), [`delete`](#delete---json), [`update`](#update---json) and [`migrate-acme`](#migrate-acme---json). The examples need `jq`.

### Calling it

<!-- example: call -->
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
- **Nothing asks for input**; `sudo -n` fails instead of asking for a password. `--help` and `--version` print text and exit 0.
- **Parallel calls are safe**: [runs take turns](#several-runs-at-once), also with one you gave up on, and `--wait <SECONDS>` limits how long yours waits (then `busy`). Only callers that use the same name must agree on who has it: the lock orders their runs, it does not reserve the name between two runs.
- **Killing a run rolls nothing back.** It normally takes seconds to minutes. If you need a timeout, allow at least 42 minutes (the longest step, 900 s, a rollback in which everything hangs, 1320 s, the checks of nginx and PHP, 160 s, and what runs normally take 41; an `update` in which several steps hang takes longer) **plus `--wait`**: 84 minutes by default, 47 with `--wait 300`. Send SIGTERM to `sudo`, which passes it on (`timeout` or Python's `Popen.terminate()` do). SIGKILL (`timeout -s KILL`, `Popen.kill()`, Python's `subprocess.run(timeout=…)`) ends only `sudo`: **e2sp runs on**. The next e2sp command waits for it; before you touch the site in another way, wait until `pgrep -x e2sp` finds nothing.

### The document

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

Every field shown in this guide is always present; "none" or "not known" is `null` or `[]`.

| Field | Meaning |
| --- | --- |
| `command` | `null` if the command line is wrong |
| `ok` | `true` exactly when the exit code is 0 |
| `result` | What exists now, or what happened to each part, by command. **Read it even when `ok` is `false`**: after `update --setup` it can hold the only copy of a password. `null` if the run was refused (`state` is `unchanged`) or hit a bug (`internal_error`), and whenever `spawn` or `list` failed |
| `error` | `null` exactly when `ok` is `true`, see [Errors](#errors) |
| `warnings` | What the run went on without, also when it failed, see [Warnings](#warnings) |

The site is called `site` in every `result` but that of `list`, where it is `name`.

**nginx applies a new configuration a moment after e2sp ends.** After a change, `ok: true` means that `nginx -t` and the reload command worked, not that the running nginx took it over: what neither can see, e.g. a `listen` port held by another program, is only in nginx's error log.

### Exit codes and lost documents

| Exit code | Meaning | stdout |
| --- | --- | --- |
| 0 | Done | document, `ok: true` |
| 1 | Refused or failed | document, `ok: false` |
| 1 | Nothing ran: `sudo` refused or did not find e2sp, or stdout cannot be used; stderr says which | empty |
| 2 | The command line is wrong | document, code `usage`; empty from an e2sp without `--json` |
| 3 | The document could not be written (reader gone, disk full), whatever the run did. stderr says so, and what is left to do | empty or cut |
| other, or a signal | e2sp or `sudo` was killed | empty or cut |

**No complete document, and neither exit 1 nor 2: the outcome is unknown.** Look at the log and `list --json`, then:

- **`activate`, `deactivate`, `delete`, `update`, `migrate-acme`: run the same command again**, for `delete` only if nobody can have used the name since. It finishes the job, nginx's reload included, or says what is wrong: see [`delete`](#delete---json) and [`update`](#update---json) for what a repeat can answer.
- **`spawn`:** the site may exist, half or complete; a repeat is then refused with `site_exists`. Clean up automatically only if the name was free before the run: `list --json` had neither the site nor a warning about its config, and `/var/www/html/<site>` and `/etc/nginx/ssl/<site>` did not exist, and if nobody else can have used it since (your run may have been killed while it waited for theirs). Then `sudo -n e2sp delete <site>` removes what the run created (and an older acme.sh registration of the name). It never asks. Do not add `--force`: if `delete` refuses, a person must look. Only the WordPress download stays: a killed `spawn` can leave a root-only `/tmp/e2sp-wp-download-*` (the archive alone is about 40 MB); remove such directories while no e2sp runs.

### Errors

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
| `unchanged` | This run changed nothing. | Fix the cause, run again. Only [`wordpress_incomplete`](#update---json) and [`migration_incomplete`](#migrate-acme---json) can have commands in `recovery` here: they fix the cause. |
| `rolled_back` | It changed something and undid all of it. | Fix the cause, run again. |
| `partial` | Something remains (wanted or not), or e2sp cannot prove otherwise. | Run the commands in `recovery` **at once, as root, in this order**. If it is `[]`, a person must look: `message`, `details` and the log say what remains. Only an `update` is often `partial` just because one part worked and another did not: see [repeating it](#repeating-an-update). Likewise [`migrate-acme`](#migrate-acme---json), once it has moved a site. |

<!-- example: recover -->
```bash
set -o pipefail   # jq -e fails if there is no command
jq -er '.error.recovery[]' result.json | while IFS= read -r command; do
  sudo -n sh -c "$command" </dev/null || { echo "failed: $command" >&2; exit 1; }
done || { echo "not cleaned up, a person must look" >&2; exit 1; }
```

- **`recovery` is for now only: never run it later from a stored document.** By then the same path or database can belong to a new site, or hold data. It finishes or undoes only what this run touched (after `wordpress_incomplete`: what an interrupted run before it left). After a `spawn` it removes what that run created, e.g. `rm -r /etc/nginx/ssl/shop.example.com` (never a site directory that others than root can replace, as in an open `/var/www/html`: a person must look): if all commands work, nothing is left and you can `spawn` again. If one fails (e.g. MySQL is down), fix the cause and go on with that command, but only while nobody has used the name again. `nginx -t && nginx -s reload` fails while nginx is stopped: starting nginx is enough then.
- **`rollback`** lists what was taken back, in order; `null` if nothing was. `step` is `nginx_config`, `site_directory`, `ssl_directory`, `acme_registration`, `database` or `nginx_reload`.
- **A `message` that ends with a colon** goes on in `details`.
- **Retry automatically** only after `busy`, `wordpress_download_failed` and `database_failed`, a few times with a pause, and never while the state is `partial` (except [an `update`](#repeating-an-update)); once after `wordpress_incomplete`, if its `recovery` worked; and once after `migration_incomplete`, if it has a `recovery`, which is the retry. Do not loop on `ssl_failed`: Let's Encrypt limits failed attempts.
- **Five harmless leftovers never count as a change**, so `unchanged` and `rolled_back` are said in spite of them: the shared WP-CLI state directory, which `--setup` creates on first use; the directory for challenge files, `/var/lib/e2sp/acme`, which `--ssl` creates on first use, and the public file in its `.well-known/acme-challenge/` after an acme.sh that was killed at its time limit; an acme.sh registration that existed before, with updated settings (install paths, reload command) and, after `update --ssl` on a site of e2sp 0.1.x, the new challenge lines in the nginx config that its renewals may need; its challenge directory, if an `update --ssl` on a site with HTTPS has moved that from the site to `/var/lib/e2sp/acme` (wanted) before another part failed; and what acme.sh keeps under `/root/.acme.sh` when a failed `--ssl` has unregistered the domain: `<site>_ecc/` (key, certificates, `<site>.conf.removed`; no renewals), which a later `--ssl` reuses or replaces, and its account at the CA.

`error.code` names the step or check that failed. Two rules where several can fail: a failed removal in `delete` is always `delete_incomplete`; one failed entry in the `steps` of `update` gives its own code, several give `update_failed`. The causes are in [`steps`](#steps-of-delete-and-update). `migrate-acme` always ends with `migration_incomplete` if a site is not in order, also with one site; the causes are in `result.sites`. A time limit has no code of its own: `message` says so.

| `error.code` | From | Cause |
| --- | --- | --- |
| `usage`, `not_root` | all | Wrong command line; not started as root |
| `internal_error` | all | A bug in e2sp. `partial`, except for `list` |
| `filesystem_failed` | all | A file or directory is missing, or cannot be read, created or changed; also if WordPress cannot be downloaded to `/tmp` (full) or unpacked into the site directory (no permission, disk full) |
| `busy` | all but `list` | Another e2sp run was active for all of `--wait`; `message` names it |
| `lock_failed` | all but `list` | `/run/e2sp.lock` cannot be used, e.g. it is a symlink or belongs to another user, or `/run` is missing |
| `nginx_invalid` | all but `list` | nginx rejected its configuration before any change |
| `nginx_config_failed` | all but `list` | nginx rejects the configuration after the change, or could not check it |
| `nginx_reload_failed` | all but `list` | The configuration is valid, but maybe not loaded |
| `invalid_site_name` | all but `list` | No valid domain name, or too long for a database name |
| `name_conflict` | all but `list` | Another site's name differs only in letter case, or (`spawn`, `update --wp`) has the same database name |
| `site_exists` | `spawn` | The name has an active config |
| `site_deactivated` | `spawn`, `update`, `migrate-acme` | The site is deactivated, by e2sp: `activate` serves it again. `migrate-acme`: of a site whose config does not prove that its renewals would work |
| `site_not_found` | `activate`, `update`, `migrate-acme` | The name has no config, even if its site directory exists |
| `site_not_managed` | all but `list` | The config is not e2sp's, or a symlink. `spawn`: that is so for a `.conf.deactivated` (an active config is `site_exists`) |
| `target_exists` | `activate`, `deactivate` | Both config names exist |
| `leftovers_found` | `spawn`, `update --ssl`, `delete` | Something of the name is there already. `spawn`: the site directory, without a config. `--ssl`: the SSL directory, which no nginx config uses. `delete`: the things that `details` lists, without an e2sp config |
| `database_exists` | `spawn`, `update --wp` | The database of that name exists already |
| `files_in_use` | `delete`, `spawn --ssl`, `update --ssl` | Another nginx config uses the site's files (`--ssl`: the SSL directory, which is there already), or that cannot be checked. Do not remove them |
| `config_invalid`, `profile_invalid` | `spawn`, `update` | `/etc/e2sp/config.toml` is unusable; the requested profile is missing or one of its values is |
| `acme_unavailable` | `--ssl`, `delete`, `migrate-acme` | No acme.sh that root can use. `delete`: acme.sh has the domain, but cannot be run to remove it |
| `challenge_not_served` | `update --ssl`, `migrate-acme` | nginx does not serve `/var/lib/e2sp/acme` for the site (or that cannot be checked), so no certificate was requested, or, for `migrate-acme`, the site was not moved. The config is as before; `details` (`messages`) has the lines to add |
| `php_unavailable`, `php_undetectable` | `spawn`, `update`; `update` | That PHP-FPM version does not run, or, with `--setup`, one still runs an old `wp-config.php` ([restart it](#closed-until-installed)) or cannot open the new one; the config has no `fastcgi_pass` e2sp can rewrite, or `--ssl` or `--setup` cannot tell the PHP version (`details` or `message` say what helps) |
| `wp_cli_unavailable`, `setup_preflight_failed` | `--setup` | WP-CLI is missing or unsafe; it, or PHP for it, does not work, or `update` cannot tell whether WordPress is installed |
| `not_wordpress`, `wordpress_already_installed` | `update --setup` | There is no `wp-config.php` (add `--wp`); WordPress is installed already |
| `already_enabled`, `https_not_working`, `wordpress_incomplete`, `wordpress_urls_failed` | `update` | See [`update`](#update---json) |
| `update_failed` | `update` | Several parts failed, each with its code in `steps` |
| `ssl_failed`, `wordpress_setup_failed`, `database_failed` | `spawn`, `update` | That step failed |
| `wordpress_download_failed` | `spawn`, `update --wp` | WordPress could not be downloaded, or the archive is damaged; also if `curl`, `tar` or `runuser` is missing, where a retry does not help |
| `challenge_dir_exposed` | `migrate-acme` | Of a site: acme.sh writes into another directory below `/var/www` (`messages` say what to do), or it has written the site directory into its record again (`recovery` repeats the command) |
| `migration_incomplete` | `migrate-acme` | A site failed or was skipped: [`result.sites`](#migrate-acme---json) says which and why |
| `delete_incomplete` | `delete` | At least one part is left |

### Warnings

`code`, `path` (the file or directory concerned, else `null`) and `message`:

| `warnings[].code` | From | Meaning |
| --- | --- | --- |
| `config_unreadable` | `list` | The file cannot be read (or is not UTF-8): `sites` may lack a site |
| `config_name_invalid` | `list` | Its name is not a valid site name (e.g. `default.conf`), but it has a `server` block, or is a symlink: nginx may serve a site that `sites` lacks |
| `config_not_a_site` | `list` | It has no `server` block, e.g. global settings. Harmless |
| `conf_dir_missing` | `list` | `/etc/nginx/conf.d` does not exist; `sites` is empty |
| `files_not_handed_over` | `spawn`, `update --wp` | Files in the site belong to root or another user than `www-data` and are closed to others, e.g. a dump or an upload with mode `0600`. They stay so: somebody may have moved them there. `message` names them and says what to do |
| `index_not_created` | `spawn` | The static site works but has no page yet |
| `php_cli_fallback` | `spawn`, `update` | WP-CLI runs with another PHP version than the site |
| `ssl_ownership_failed` | `spawn`, `update` | The certificate directory belongs to root alone. Harmless |
| `grant_not_revoked` | `spawn`, `update`, `delete` | The database is gone, but the MySQL user keeps its grant on the name; `message` has the statement |
| `mysql_session_not_ended` | `spawn`, `update`, `delete` | A MySQL statement that e2sp gave up on may still take effect |
| `challenge_dir_exposed` | `spawn --ssl`, `update --ssl`, `activate`, `migrate-acme` | acme.sh still writes the challenge files of a certificate into the site directory or another one below `/var/www`, where **local users can redirect what root writes**. `message` has the command that ends it or, where a person must change the record, says what to do: [`migrate-acme`](#migrate-acme). From `migrate-acme` itself: the domain is no site of e2sp, so a person must decide; or a record could not be read (one warning for each), so nobody knows. `path` is acme.sh's record of the domain, or the directory of all records if that cannot be read; `null` if acme.sh did not answer |
| `challenge_not_served` | `spawn --ssl`, `update --ssl`, `activate`, `migrate-acme` | **The renewal of the certificate may fail**: on some address nginx does not serve the challenge files for the site, or e2sp could not check it, or the certificate that acme.sh had is from somebody else's setup: with another webroot, or with none at all (`Le_Webroot` missing or empty), where every renewal fails; or it is also for a name that nginx cannot be asked for, e.g. `*.example.com`; or the nginx config has not the lines for it, or another line of which e2sp cannot tell whether it stands in the way (`activate`, `update --ssl`; `migrate-acme`: an HTTPS block written by hand, or a second config of the site). `message` says which; `path` as above, or the nginx config |
| `acme_unusable` | `delete` | acme.sh cannot be asked, but nothing on the disk says that it knows the domain |
| `wordpress_url_kept` | `update --ssl` | One per WordPress URL that was left alone: another host, a custom port, or set by a constant; `message` says which |
| `wordpress_multisite` | `update --ssl` | The URLs of a multisite are never changed |
| `wordpress_urls_unknown` | `update --ssl` | The certificate is new, or HTTPS does not work yet, and the URLs cannot be read: they may still be `http` |
| `https_block_inactive` | `update --setup` | WordPress was installed, or was to be, with an `http` address: the config has an HTTPS block, but it is commented out or edited |

### Steps of `delete` and `update`

`result.steps` has what became of each part, in the order it ran, also when `ok` is `false`: `step`, `status`, `code` (an error code if it `failed`, the reason if it was `kept`, else `null`) and `messages`.

| `status` | From | Meaning |
| --- | --- | --- |
| `removed` | `delete` | It was there and is gone |
| `absent` | `delete` | It was not there |
| `kept` | `delete` | Left alone on purpose, so no failure: it is, or may be, still there |
| `changed` | `update` | Done, and it is there. If `nginx_reload` failed, it is on the disk, but maybe not live |
| `unchanged` | `update` | Nothing had to be changed, e.g. `--ssl` on a site that has HTTPS, or a WordPress whose URLs e2sp leaves alone (see the warnings) |
| `undone` | `update` | It worked, but its change of the config was taken back at the end |
| `skipped` | `update` | **Wanted, but not done**, never "nothing to do"; `messages`, another entry or a warning says why |
| `failed` | both | It did not work |

**`ok: true` can come with `kept` and `skipped`.** If nothing may be left, or everything must be done, check for them:

<!-- example: complete -->
```bash
jq -e '.ok and all(.result.steps[]?; .status != "kept" and .status != "skipped")' result.json >/dev/null ||
  echo "not everything is done" >&2
```

`nginx_reload` is only listed if nginx could not be checked or reloaded.

### Passwords

- **stdout holds secrets.** With `--setup` the document has the password of every user, exactly as it is, **also the ones set in `/etc/e2sp/config.toml`**: whoever may run e2sp with `sudo`, and every log that stores the document, gets them. They are only in the `password` fields, never on stderr, in messages or in process arguments.
- **A generated password is nowhere else.** After exit 3, stderr has a command per user that exists, or may exist, to set a new one.
- **Store the document with mode 0600** (`umask 077`), and do not print or log it. In GitHub Actions, mask the passwords before any step can show them:

  <!-- example: mask -->
  ```bash
  jq -r '.result.wordpress.users[]?.password | gsub("%"; "%25") | "::add-mask::" + .' result.json
  ```

- **`***` in a message or on stderr** (without `--json` too) is a password or option value that WordPress or WP-CLI printed in an error. Every one of the run is hidden, whichever step printed it, also if colour codes or control characters were printed inside it, or if white space that is part of it was printed as other white space (e.g. a line break for a space). It is not recognized if it is shorter than 8 bytes, or changed otherwise: escaped, cut, or broken by white space it does not have.

### Compatibility

- Decide by `ok`, `error.code` and `error.state`, never by `message`, `details`, `messages` or stderr: their text can change, and is cut after 4 KiB per line and 64 KiB in total, ending with `[truncated]`.
- New fields, codes and values can appear at any time. Ignore unknown fields; treat an unknown error code as a failure, an unknown `state` as `partial`, an unknown reason of `kept` as "still there, a person decides", and an unknown warning as information.
- A situation keeps its `error.code`: finer detail comes in new fields, new codes are for new situations.
- A removal, a new meaning, or another code or exit code for the same situation raises `schema_version`. It is one number for all commands: stop on a higher one.
- `path` and `password` are exact and can hold any character, except that a `password` has no line feed, carriage return or NUL. Bytes of a `path` that are not UTF-8 appear as `U+FFFD`, so do not open such a path.

### `list --json`

<!-- example: list -->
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

- Sorted by name, which can appear twice (active, then deactivated). Every `*.conf` and `*.conf.deactivated` file that is no site has a warning; directories and special files of such a name have none.
- `null` in a site: not inspected (unmanaged), or it cannot be determined. `has_wordpress`: `wp-config.php` exists; WordPress may still need its wizard.

### `spawn --json`

[Success](#the-document) and [failure](#errors) are shown above.

- **Poll `url` for a few seconds before you use it**: a new site can refuse the connection or answer 404 at first.
- `--no-wp`: `wordpress` is `null`. Without `--setup`: `installed` is `false`, `profile` is `null`, `users` is `[]`, and `login_url` leads to the install wizard.
- `users`: select by `role`, not by position. A [profile](#setup-profiles) can change both users, set their passwords (`password_source` is then `profile`) or leave out the second one.
- `installed` and `created` can be `null` (unknown), so far only in [`update`](#logins-of-update---setup).

### `activate --json` and `deactivate --json`

`result` of a `deactivate`: `{"site": "shop.example.com", "exists": true, "active": false, "changed": true}`

- `exists`: `<site>.conf` or `<site>.conf.deactivated` exists, whatever it is; `list` leaves out what is no site config, e.g. a directory of that name. `deactivate` of an unknown site is no error: `ok: true`, `exists: false`, `active: null`. `activate` of one is `site_not_found`.
- `active`: the `.conf` name exists now.
- `changed`: this run renamed the config, and that was not undone. `false` with `ok: true`: it had the wanted name already, and nginx was reloaded all the same.

| `error.code` | `state` | What happened, and what to do |
| --- | --- | --- |
| `filesystem_failed` | `unchanged`, `partial` | The rename failed; `result` says what exists now (`null` if a directory e2sp needs is missing). `partial`, `recovery: []`: both names exist, a person must compare them |
| `nginx_reload_failed` | `partial` | The config has the wanted name (`changed`: since this run) and is valid. `recovery` finishes the job |
| `nginx_config_failed` | `rolled_back` | The rename is undone. Fix the cause (`details`), then run the command again |
| `nginx_config_failed`, `rollback` set | `partial` | The undo failed too. `recovery` finishes it; if it is `[]`, something else changed the files, and a person must look |
| `nginx_config_failed`, `rollback: null` | `partial` | There was nothing to rename, but nginx may still run an older state. Fix the cause, then run the command again |

### `delete --json`

`steps` shortened:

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

- There is no rollback: what is removed stays removed. The entries of `steps` are named as in `rollback`; `nginx_config` appears once per file: the active and the deactivated config, and temporary ones that a killed run left.
- **It goes by the name alone:** a site created under this name in the meantime is deleted like the old one, with or without `--force`. So never repeat a `delete`, or run its `recovery`, after someone may have used the name again.
- **Repeating it is safe while the name is unused.** A site that does not exist is a success: `ok: true`, `existed: false`, and nginx is reloaded. `steps` then holds only what is still there (a `kept` database, a failed `nginx_reload`) and what a killed run had left behind: an `absent` `nginx_config` whose temporary files were removed, an `absent` database whose grant was revoked. `messages` says so.
- **Never add `--force` yourself.** `leftovers_found` means things that may belong to someone else: a person decides. The `--force` in `recovery` only finishes the run that printed it. One exception: if a run was killed and its repeat answers `leftovers_found`, finish with `--force`, but only if you know that the site was yours and the name was not used again.
- **`kept`** has one reason so far, `used_by_other_site`: the database name belongs to another site too. Later versions may keep more; a repeat after a successful `delete` then finds what was kept and answers `leftovers_found`, exit 1, instead of `existed: false`. Nothing is lost then; a person decides.

| `error.code` | What happened | `recovery` |
| --- | --- | --- |
| `delete_incomplete` | At least one part is left | The command that removes the rest. `[]` if a repeat would be refused: nginx rejects its configuration, another site's name differs only in letter case, or the site directory may be [somebody else's](#what-gets-provisioned) (`details` say so). A person must look first |
| `nginx_config_failed` | Everything is removed (or was not there: `existed: false`), but nginx was not reloaded | `[]`: a person must repair its configuration |
| `nginx_reload_failed` | The same; nginx may still serve the site | The reload |

### `update --json`

`update shop.example.com --php 8.3 --ssl --json`, `messages` and `details` shortened: nginx rejects both changes together, so the config is taken back.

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
    "recovery": ["/root/.acme.sh/acme.sh --remove -d shop.example.com --ecc", "rm -r /etc/nginx/ssl/shop.example.com", "nginx -t && nginx -s reload"],
    "rollback": [{"step": "nginx_config", "ok": true, "message": null}]
  },
  "warnings": []
}
```

- **`url`, `php_version` and `ssl` are what the config on the disk says after the run**, never what was asked for. All three are `null` if it cannot be read; `php_version` also if its `fastcgi_pass` lines do not agree. `ssl`: the config has e2sp's HTTPS block, as in `list`. `url` has `https` only if that block is active on port 443 with the certificate in `/etc/nginx/ssl/<site>`: if somebody disabled it, or gave it another port or certificate, `ssl` is `true` and `url` has `http`, although HTTPS may work in some way.
- `wordpress` is `null` unless `--wp` or `--setup` was given and there is a `wp-config.php` now. With `--wp` alone: `installed` is `false` if this run added WordPress (finish it at `login_url`), `null` if it was there before: nobody asked it; `profile` is `null`, `users` is `[]`. `database` has the names e2sp uses. With `--setup`: [below](#logins-of-update---setup).
- Without any of `--php`, `--wp`, `--ssl` and `--setup` only the name, nginx's configuration and the site are checked, with the usual codes: `ok: true`, `steps: []`, everything but `site` is `null`.
- **`steps`:** `php`, `ssl` and `wordpress`, if requested (`wordpress` is `skipped` if `--setup` was given and a part before it failed; an `ssl` that has nothing to do comes first); a failed `nginx_reload`, before `wordpress`, unless a failed step says the same already (it comes first if nginx failed before the steps: `ssl` is then `skipped`, but another part can be `changed` and live); `wordpress_urls`, only if `--ssl` without `--setup` met a WordPress that was there before; and `setup`, always last.
- **A new certificate is a success even if e2sp cannot ask WordPress for its URLs**, which may then still be `http`: `wordpress_urls` is `skipped`, with the warning `wordpress_urls_unknown`.

| `error.code` | Cause |
| --- | --- |
| `already_enabled` | `--wp`: there is a `wp-config.php`. `--ssl`: the config has TLS that e2sp did not write or does not recognise any more (e.g. another port or certificate), or only a mention of the SSL directory. Whether HTTPS works was not checked |
| `https_not_working` | HTTPS is set up, but its block (or only its `listen`) is commented out, or nginx does not serve the site with a valid certificate (an expired one included), or openssl cannot tell. **Never take it for done**; `details` say what to do. It is on `ssl`, or, if WordPress was to be switched to `https`, on `wordpress_urls`: `ssl` is then `changed` or `unchanged` all the same |
| `wordpress_urls_failed` | HTTPS works, but a WordPress URL was not switched to it (one of the two can be), or the URLs cannot be read: `details` say what to do |
| `wordpress_incomplete` | `--setup`: WordPress refuses its own installer, because an installation was interrupted before the site had its address, or the database is damaged. With `recovery`: the database holds only tables of WordPress itself, all empty, and no other site may use it. The commands delete them, then the same update works. `recovery: []`: there are users that this setup would not have made (another profile, or somebody else was in), or data, or something else (another table, a view, routine, event or trigger), or that cannot be ruled out. A person must look (`details` say why); never reset it automatically |
| `nginx_config_failed` | nginx rejects the result, which was taken back (`rollback`), or, with `rollback: null`, a configuration that this run did not change |

- **`rollback`** has `nginx_config` (twice if a second try was needed), `nginx_reload` (after the challenge lines were taken back), `ssl_directory` and `acme_registration` of a failed `ssl`, and `database` of a failed `wordpress`.
- **`recovery`** removes what this run made and nothing uses, and reloads nginx. A certificate that was taken back: first `acme.sh --remove`, or it would go on renewing it, then the SSL directory, or the next `--ssl` is refused with `leftovers_found`. After a failed step, only what `rollback` lists with `ok: false`, except `nginx_config` (a person must repair it: `recovery` is `[]` then). If only the last reload failed after `ssl` was `changed`, `e2sp update <site> --ssl` follows it: that finishes the renewals and the `https` URLs of WordPress.
- **`partial` with `recovery: []`** mostly means that something wanted is there, e.g. a new PHP version next to a failed `ssl`. The WordPress files of a failed `wordpress` stay too, among the files of the site; a repeat writes over them. Only a config that could not be restored needs a person before anything else.
- **acme.sh knew the domain before the run:** that registration is neither removed nor in `recovery`. But it now has this run's paths and reload command, until the next `--ssl` replaces them or `delete` removes it: while the SSL directory is missing, its renewals fail.

#### Repeating an `update`

One rule, after a failure and after a run without a complete document, whatever `state` is:

1. Save the logins in `result.wordpress.users`, if there are any: a repeat does not have them.
2. Run `recovery`, if there is any, at once.
3. Fix the cause (`message`, `details`). A person must do it if the last `nginx_config` in `rollback` has `ok: false` (the site's config is broken), or after `wordpress_incomplete` without `recovery`.
4. Run the same command again, without the flags that are done and would be refused (after a run without a complete document: with all of them):

   <!-- example: done-flags -->
   ```bash
   jq -r '(.result.steps[]? | select(.step == "wordpress" and (.status == "changed" or .code == "already_enabled")) | "--wp"),
     (select(.result.wordpress.installed == true or .error.code == "wordpress_already_installed") | "--setup")' result.json
   ```

   `--php` and `--ssl` can stay: what is done is `unchanged`, nginx is reloaded, and a switch of the WordPress URLs is finished. If no flag is left, there is nothing to repeat. If `--setup` is left out because a run of yours installed WordPress, but did not finish, [finish it by hand](#finishing-a-setup-by-hand), with the passwords of step 1 if there are any. **Never do that if WordPress may have been installed before your first run**: `wordpress_already_installed` then only means that there is nothing to do.

- **If the repeat fails in the same way, a person must look**; do not loop. That is so for what a run killed in the middle of a step has left: `database_exists` for `--wp` (`details` have the statement that drops it, if it is empty and no other site seems to use it), `leftovers_found` for `--ssl` (`/etc/nginx/ssl/<site>` is there; `details` have the command that removes it).
- **`already_enabled` for `--wp`** only means that there is a `wp-config.php`; if a run with `--setup` was killed, the site is [closed](#closed-until-installed) until a repeat without `--wp` has finished. After a killed run the uploads directory may be missing and files may belong to root: check that before you go on without the flag.

#### Logins of `update --setup`

`wordpress` is as [after `spawn --setup`](#the-document), but a failed setup is not rolled back, so **the document can hold passwords although `ok` is `false`: save them first, then look at the error.** `profile` is the requested one, also if the setup did not run.

| What happened | `steps`: `setup` | `installed` | `users` (`created`) |
| --- | --- | --- | --- |
| All done | `changed` | `true` | all (`true`) |
| Another step or nginx failed, so the setup did not run | `skipped` | `false`; `null` if an earlier setup was interrupted halfway | `[]` |
| WordPress was installed meanwhile | `failed`, `wordpress_already_installed` | `true` | `[]` |
| `wp-config.php` disappeared meanwhile | `failed`, `not_wordpress` | `wordpress` is `null` | |
| WordPress cannot be asked any more | `failed`, `setup_preflight_failed` | `null` | `[]` |
| PHP does not run what keeps the site [closed](#closed-until-installed) | `failed`, `php_unavailable` | `null` | `[]` |
| The tables of an interrupted installation have appeared meanwhile, or users of somebody else | `failed`, `wordpress_incomplete` | `null` | `[]` |
| The installation could not be started | `failed`, `wordpress_setup_failed` | `false`; `null` as above | `[]` |
| The installation failed or timed out | `failed`, `wordpress_setup_failed` | `null` | administrator (`null`), second user (`false`) |
| A later step failed | `failed`, `wordpress_setup_failed` | `true` | administrator (`true`); second user: `true`, `null` if creating it failed, `false` if it was not reached |

- **`created`:** `true` and `null` users exist, or may, with this password. A `false` one does not: its password is for creating it.
- After a later step failed, `details` has the commands that finish the setup, one per remaining step, each after a `#` line that says what it does. They are not in `recovery`, because some read a secret from `$VALUE`: for a user the `password` in `users`, for an option the value in the profile. If `details` end with `[truncated]`, which takes dozens of custom options, stderr has all of them. A tool can [set everything](#finishing-a-setup-by-hand) with the passwords in `users` instead. `update --setup` itself is refused from then on (`wordpress_already_installed`).
- **`installed: null` after `wordpress_setup_failed`:** nobody knows whether WordPress is installed. Fix the cause and repeat `update --setup`, which generates new passwords. If the site is [closed](#closed-until-installed) (`details` say so), that completes it, and the passwords of this document are void. On a site that was made without `--setup`, it can answer `wordpress_already_installed`: then the site has at most the administrator of the **first** document, maybe without its role, and no settings: [finish it](#finishing-a-setup-by-hand) with the passwords of that document. Its `details` have the commands for the administrator alone: `wp role reset --all`, `wp user create …` (fails if the user exists), `wp user set-role … administrator`.
- `core install` that finds WordPress installed is `wordpress_already_installed` here, as the site stays, but `wordpress_setup_failed` in `spawn`, which takes the site back.
- The same codes with `result: null` mean that the check before the first step refused.
- **No complete document:** [repeat the command](#repeating-an-update). If it answers `wordpress_already_installed`, the killed run had installed WordPress, but nobody knows how far it got, and its generated passwords are lost: [finish by hand](#finishing-a-setup-by-hand) with new ones. After exit 3 only the passwords are lost: stderr has commands, ready to paste, that set new ones.

#### Finishing a setup by hand

For a site that counts as installed and is open, but whose setup was killed or stopped somewhere (a [closed](#closed-until-installed) one needs only `update --setup`). **A login that works does not prove that the setup is complete:** the administrator may be a `subscriber` or have no role, WordPress may even lack the roles themselves, the second user may be missing, and so may the time zone, the permalinks and `blog_public`, without which search engines may index the site. This sets all of it, with the passwords you give it, and can be repeated. **Only for a site that nobody has used yet:** it also resets the standard roles, which plugins can have changed.

<!-- example: finish-setup -->
```bash
# site, admin_password and second_password are set; php8.5: the PHP version of the site
site_wp() {
  (cd / && sudo -n runuser -u www-data -- env -i PATH=/usr/bin:/bin HOME=/var/cache/e2sp/wp-cli/home \
    /usr/bin/php8.5 /usr/local/bin/wp --skip-packages --path="/var/www/html/$site" "$@" >/dev/null)
}
set_user() {   # login, email, role, password
  if site_wp user get "$1" 2>/dev/null; then
    printf '%s\n' "$4" | site_wp user update "$1" --skip-email --prompt=user_pass
  else
    printf '%s\n' "$4" | site_wp user create "$1" "$2" --role="$3" --prompt=user_pass
  fi && site_wp user set-role "$1" "$3"
}
site_wp role reset --all &&
  set_user test "admin@$site" administrator "$admin_password" &&
  set_user non-admin "non-admin@$site" contributor "$second_password" &&
  site_wp option update timezone_string UTC &&
  site_wp rewrite structure '/%postname%/' &&
  site_wp option update blog_public 0
```

These are the values of the built-in profile. With [your own](#setup-profiles), use its users, time zone, permalinks and `blog_public`, and set what else it has: the language (`site_wp language core install <locale> --activate`) and each option (`site_wp option update <name> <value>`). stdout is dropped because WP-CLI prints the passwords there.

### `migrate-acme --json`

After the [upgrade](#once-per-server-migrate-acme), for a script that may run at any time: it repeats the run if that is all it takes, and else says what a person must do.

<!-- example: migrate -->
```bash
run() { sudo -n e2sp migrate-acme --json >result.json 2>e2sp.log; }
if ! run && jq -e '.error.recovery[0]' result.json >/dev/null 2>&1; then
  run || true
fi
jq -e . result.json >/dev/null 2>&1 || { echo "no result, see e2sp.log" >&2; exit 1; }
jq -r '.result.sites[]? | select(.status == "failed" or .status == "skipped") | "\(.site): \(.code // .status)", .messages[]' result.json >&2
jq -r '.warnings[] | "\(.code): \(.message)"' result.json >&2
jq -e .ok result.json >/dev/null || { jq -r '"not done: \(.error.code)"' result.json >&2; exit 1; }
```

`messages` shortened:

```json
{
  "schema_version": 1,
  "e2sp_version": "0.2.0",
  "command": "migrate-acme",
  "ok": false,
  "result": {
    "sites": [
      {"site": "blog.example.com", "status": "failed", "code": "challenge_not_served", "state": "unchanged", "messages": ["Site 'blog.example.com': Nginx does not serve ACME challenges for 'blog.example.com' from '/var/lib/e2sp/acme': …", "The site's Nginx config was edited, so e2sp does not change it.", "…"]},
      {"site": "old.example.com", "status": "unchanged", "code": null, "state": null, "messages": []},
      {"site": "shop.example.com", "status": "changed", "code": null, "state": null, "messages": []},
      {"site": "www.example.com", "status": "skipped", "code": null, "state": null, "messages": ["No time left: run the command again."]}
    ]
  },
  "error": {
    "code": "migration_incomplete",
    "message": "Not in order: blog.example.com. The cause is given for each site: solve it, then run this again.",
    "details": ["Not begun, as there was no time left: www.example.com. Run this again."],
    "state": "partial",
    "recovery": ["e2sp migrate-acme"],
    "rollback": null
  },
  "warnings": []
}
```

- **Exit 0 (`ok: true`): every site of e2sp is in order.** It can come with warnings, e.g. a domain that is no site of e2sp but writes below `/var/www`: show them to a person.
- `sites` is sorted by name, and empty if e2sp manages none. With a name it has that site only.

  | `status` | Meaning |
  | --- | --- |
  | `changed` | In order since this run |
  | `unchanged` | In order before, also a site without a certificate |
  | `failed` | **Not in order.** `code` says why, `messages` say what to do |
  | `skipped` | Not looked at, as the run had no time left (20 minutes) |

- `code` and `state` are `null` unless the site `failed`. `state` is about this site: `unchanged` and `rolled_back`: it is as before this run, and renews as before. `partial`: some of the change stays, on purpose (`messages`: the config keeps the new lines, and renewals work), or acme.sh has written its old record back (`challenge_dir_exposed`; `recovery` repeats the run), or it could not be undone. Without `recovery` a person must look.
- `error.state` is about all sites together, so it is `partial` as soon as one was moved. That is wanted, and there is nothing to undo. `rollback` is always `null`: see `state` of each site.
- `error.recovery` is the same command, or empty. It is there if a repeat brings at least one more site in order without a person: one that was `skipped`, whose record acme.sh had written back, or whose certificate is also for a site that was moved only after it. Its exit code tells whether all are in order then. Repeat once: if the same sites are not in order again, `skipped` ones included, a person must look. With `<site>` it never names another site: if the certificate is also for one that has not been moved, it is empty, and `messages` have the commands. Empty: a person must do something for each site that `failed`.
- `result` is `null` if no site was begun (`state` is `unchanged`): `nginx_reload_failed`, for example, if nginx does not take over the configuration that is on the disk now.

## What gets provisioned?

| Resource | Location | Notes |
| --- | --- | --- |
| Site root | `/var/www/html/<site>` | chmod `0777` for compatibility with existing workflows. Owned by `www-data:www-data`, applied recursively once every file has been written. |
| Uploads directory | `/var/www/html/<site>/wp-content/uploads` | WordPress does not ship this directory, so it is created up front (`0777`, `www-data:www-data`). WordPress sites only. |
| Nginx config | `/etc/nginx/conf.d/<site>.conf` | HTTP block is always present; HTTPS block is appended when SSL is enabled. Both serve ACME challenges from `/var/lib/e2sp/acme`, or else from the site root, which older acme.sh registrations use ([`migrate-acme`](#migrate-acme) moves those). |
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
replace it with a real directory.

`/var/www` and `/var/www/html` may be open to all as well; e2sp then expects that
anybody can replace or rename what is in them:

- A symlink on the way to a site (`/var/www`, `/var/www/html`, the site root) is
  followed only if it and every directory above it can be changed by root alone:
  owned by root, not group/world-writable. Any other one above the site stops `spawn`,
  `update` and `delete` before they change anything; at the site root, `update --wp`
  refuses it and `delete` removes only the link. Use a real directory there; a bind
  mount works too.
- What is closed to others (a file they cannot read, a directory they cannot read or
  enter) and belongs to root or another user than `www-data` is not handed over to the
  web server, as somebody may have moved it into the site: a warning names it. That
  includes your own uploads with mode `0600`: `chmod o+r` them, without `sudo`.
- As a site root in a directory that others can write to, `update --wp` refuses it
  before it installs anything, and `delete` leaves it alone but removes the rest of
  the site.
- Do not keep a directory there that others may read but must not change or lose:
  renamed to the name of a site it counts as that site, and `delete` removes it with
  everything in it, private files too.
- e2sp prints no command for root that changes such an open path (`rm -r`, `chown -R`): it
  would act on whatever somebody has put there. Be as careful with your own.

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

With `--setup` it first has some lines at the top that [keep the site closed](#closed-until-installed); e2sp removes them once WordPress is installed.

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
| `e2e / E2E (nginx)`, `e2e / E2E (nginx-mysql)`, `e2e / E2E (nginx-pebble)` | Reusable [`e2e.yml`](.github/workflows/e2e.yml), also run before every release. Builds the test binaries and the [Docker e2e image](docker/README.md) with MariaDB or MySQL 8.4 (GHA layer cache), then runs every `#[ignore]`d test as root, split over 4 throwaway containers at a time ([how](docker/README.md#sharded-run)); `nginx-pebble` runs only the certificate tests, with the real acme.sh against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA. A container's run is retried once, in a fresh one, only when the wordpress.org download failed with a network error. Uploads the containers' service logs on failure or after a retry. Required (part of `CI`). |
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
- **`delete`: `✗ Cannot delete site '<site>': acme.sh was not found …` / `acme.sh cannot be used (refusing to run …)`, `but … registers '<site>' for renewal`** – acme.sh state for the site exists but acme.sh cannot be run, so nothing was removed (`--force` does not bypass it): install or fix acme.sh for root (or put it on root's `PATH`), or unregister the site yourself (the message has the command), then re-run `delete`.
- **`spawn`: `✗ Cannot create site '<site>': its SSL directory '…' already exists` / `its database '…' already exists`** – left over from an earlier site, or owned by something e2sp does not manage; nothing was changed. Look inside; if nobody needs it, remove it as the message says and retry. The check for other users of a database only reads `/var/www/html/<site>/wp-config.php`, so no hit is no proof that it is unused. `e2sp delete <site> --force` can remove more than the message names: anything left under the name (site and SSL directory, database, acme.sh registration).
- **A new site answers `503 Service Unavailable`** – a `--setup` is running, or one was killed or failed: `sudo e2sp update <site> --setup` finishes it, see [Closed until installed](#closed-until-installed).
- **`acme.sh --issue timed out after 900 s and was killed`** – the issuance hung (typically a stalled connection to Let's Encrypt: acme.sh's own requests have no overall time limit), so e2sp killed acme.sh and everything it started, then failed the SSL step like any other acme.sh error (`spawn` is reverted, `update --ssl` restores the config; the domain's acme.sh registration is removed if this run created it). Check the server reaches `acme-v02.api.letsencrypt.org` and re-run. The other acme.sh commands (`--info`, `--install-cert`, `--remove`, `--version`) are limited to 300 s the same way (a timed-out `--info` shows no output: it would be the domain conf, which may hold hook credentials).
- **Ctrl-C during a long step** (acme.sh, the WordPress download/extraction, a WP-CLI setup step) – each of these runs in its own process group, so e2sp first kills that whole group (including e.g. acme.sh's `curl`), then exits as interrupted. Nothing is rolled back: `e2sp delete <site>` removes what the interrupted `spawn` created. After an interrupted `update --ssl` the site keeps working over HTTP, but the next `--ssl` is refused while `/etc/nginx/ssl/<site>` exists: remove that directory as the message says, then re-run. In rare cases a new `.well-known/acme-challenge` with one file of 43 random characters stays in the site directory (it belongs to `www-data` and does no harm). The same applies to `SIGTERM` and a hangup, unless e2sp was started with that signal ignored (e.g. `SIGHUP` under `nohup`).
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
- **`Failed to install WordPress …: Command failed with status exit status: N: curl: (N) …`** – the WordPress download from wordpress.org failed after up to 3 retries (curl aborts an attempt that cannot connect within 30 s, stalls under 1 KiB/s for 60 s or exceeds 5 min, and starts no retry after 5 min, so it gives up within ~10 min). The archive is downloaded by root to a private `0700` directory `/tmp/e2sp-wp-download-*` (never the web root; `/tmp` must be root-owned and sticky or not world-writable), extracted as `www-data` and removed afterwards; an interrupted run (Ctrl-C) can leave that directory behind, safe to delete. The `spawn` is reverted; check the server can reach `https://wordpress.org/latest.tar.gz` (or your [mirror](#wordpress-download-mirror)) and re-run. `curl: (1) Protocol "http" disabled` / `curl: (47) Maximum (5) redirects followed`: the mirror redirects to plain http or too often; point `download_url` at the final `https` URL. `curl: (23)`: the archive could not be written, usually because `/tmp` is full.
- **`Extracting the WordPress archive timed out after 300 s and was killed`** / **`Downloading WordPress (curl) timed out after 665 s …`** – the extraction (or a curl that ignored its own limits) hung, so e2sp killed it with everything it started; the `spawn` is reverted (`update --wp` too). Check the site's filesystem is healthy and re-run.
- **`update --wp` fails extracting WordPress (`Permission denied`)** – WordPress is extracted as `www-data`, so a root-owned subdirectory added by hand to a static site blocks it (fail closed: the update is reverted). Move it aside as that user, who owns the site (`sudo -u www-data mv <directory> <directory>.old`), re-run, then copy what you need back as `www-data`. Not `sudo chown -R`: it goes by path, and others may replace the directory.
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
