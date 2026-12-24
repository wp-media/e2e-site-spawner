//! Command-line argument parsing and CLI structure definition.
//!
//! This module defines the command-line interface for the e2e-site-spawner
//! using the clap library. It specifies all available commands, their arguments,
//! and provides help text and examples for users.
//!
//! # CLI Structure
//!
//! The CLI follows a subcommand pattern:
//! ```text
//! e2sp <COMMAND> [OPTIONS] [ARGS]
//! ```
//!
//! # Available Commands
//!
//! - `spawn` - Create new sites with optional WordPress and SSL
//! - `delete` - Remove sites and all associated resources
//! - `deactivate` - Temporarily disable site access
//! - `activate` - Re-enable deactivated sites
//! - `update` - Switch the PHP-FPM version, add WordPress and/or SSL to an existing site
//! - `migrate-acme` - Move the ACME challenges of older sites out of their directories
//! - `list` - Show every site configured on the server

use std::time::Duration;

use clap::builder::styling::{AnsiColor, Effects, Styles};
use clap::{Arg, ArgMatches, ColorChoice, Command};

use crate::constants::{
    ACME_CHALLENGE_ROOT, DEFAULT_PHP_VERSION, DEFAULT_SETUP_PROFILE, E2SP_CONFIG_PATH,
    HOST_LOCK_MAX_WAIT, HOST_LOCK_WAIT, MIGRATION_TIMEOUT, WP_CLI_PATH,
};
use crate::utils::php::PhpVersion;
use crate::utils::setup_profile::validate_profile_name;

/// Application version string compiled from Cargo metadata.
///
/// Combines the package version and authors from Cargo.toml into a single
/// version string displayed with the `--version` flag.
///
/// # Format
/// ```text
/// {version}
/// {authors}
/// ```
///
/// # Example Output
/// ```text
/// 0.1.0
/// WP Media Team
/// ```
const VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\n", env!("CARGO_PKG_AUTHORS"));

/// Id and long name of the `--json` flag.
const JSON_ARG: &str = "json";

/// Id and long name of the `--wait` flag.
const WAIT_ARG: &str = "wait";

// TODO: Add aliases to commands where appropriate

/// Builds the complete CLI application structure with all commands and arguments.
///
/// Constructs the command-line interface using clap, defining all subcommands,
/// their arguments, and visual styling for terminal output.
///
/// # Returns
///
/// A configured `Command` instance ready to parse command-line arguments.
///
/// # CLI Design
///
/// ## Visual Styling
/// - **Headers**: Green and bold for command names
/// - **Usage**: Cyan and bold for usage instructions
/// - **Literals**: Yellow and bold for literal values
/// - **Placeholders**: Magenta for argument placeholders
///
/// ## Command Structure
///
/// ### Root Command
/// - Name: "E2E Site Spawner"
/// - Shows help if no subcommand provided
/// - Auto-detects terminal color support
///
/// ### Subcommands
///
/// #### `spawn`
/// Creates new sites with optional features:
/// - **Required**: Site name (domain)
/// - **Options**:
///   - `--ssl`: Enable Let's Encrypt SSL
///   - `--no-wp`: Skip WordPress installation (the site still needs a live
///     PHP-FPM socket, since the templates always emit `fastcgi_pass`)
///   - `--php <VERSION>`: PHP-FPM version (`X.Y`, default
///     [`crate::constants::DEFAULT_PHP_VERSION`]), parsed into a
///     [`PhpVersion`] by [`PhpVersion::parse_cli`] (invalid values exit 2
///     before any privilege check)
///   - `--setup`: install and configure WordPress via WP-CLI; conflicts
///     with `--no-wp` (exit 2)
///   - `--profile <NAME>`: setup profile from
///     [`crate::constants::E2SP_CONFIG_PATH`] (default `default`); requires
///     `--setup`; names are checked by [`parse_profile_name`] (exit 2)
///   - `--json`: the result, logins included, as one JSON document
///
/// Every command but `list` also has `--wait <SECONDS>`: how long it waits for
/// another run ([`crate::utils::host_lock`]).
///
/// #### `delete`
/// Completely removes sites:
/// - **Required**: Site name to delete
/// - **Removes**: Files, database, nginx config (active and/or deactivated),
///   SSL certs; refuses sites not managed by e2sp
/// - **Options**: `--force` (no e2sp config: remove leftovers instead of
///   refusing), `--json` (machine-readable)
///
/// #### `deactivate`
/// Temporarily disables sites:
/// - **Required**: Site name to deactivate
/// - **Preserves**: All data and configuration; refuses sites not managed by
///   e2sp
/// - **Options**: `--json` (machine-readable)
///
/// #### `activate`
/// Re-enables deactivated sites:
/// - **Required**: Site name to activate
/// - **Restores**: Full site access; refuses sites not managed by e2sp
/// - **Options**: `--json` (machine-readable)
///
/// #### `update`
/// Modifies an existing managed site:
/// - **Required**: Site name to update
/// - **Options**: `--wp` (install WordPress), `--ssl` (add HTTPS, keeping the
///   site's PHP version, and switch an installed WordPress to https URLs),
///   `--php <VERSION>` (switch PHP-FPM version; no default),
///   `--setup` (finish a not-yet-installed WordPress via WP-CLI, after the
///   other steps and only if they and the nginx apply succeeded; counts as an
///   update on its own), `--profile <NAME>` (setup
///   profile, same rules as on `spawn`; requires `--setup`), `--json`
///   (machine-readable)
///
/// #### `migrate-acme`
/// Has acme.sh put its challenge files outside the site directory, for sites that got
/// HTTPS from an older e2sp:
/// - **Optional**: Site name; without it every site that e2sp manages
/// - **Options**: `--json` (machine-readable)
///
/// #### `list`
/// Shows every configured site with its status, SSL, WordPress, PHP version
/// and whether e2sp manages it (symlinked configs: never, marked `(symlink)`).
/// - **Options**: `--json` (machine-readable)
///
/// # Examples
///
/// ## Basic Usage
/// ```bash
/// # Create a WordPress site
/// e2sp spawn example.com
///
/// # Create site with SSL
/// e2sp spawn example.com --ssl
///
/// # Create static HTML site
/// e2sp spawn example.com --no-wp
///
/// # Create a WordPress site served by PHP-FPM 8.3
/// e2sp spawn example.com --php 8.3
///
/// # Create a fully installed WordPress site (no setup wizard)
/// e2sp spawn example.com --setup
///
/// # Same, with the `qa` profile from /etc/e2sp/config.toml
/// e2sp spawn example.com --setup --profile qa
///
/// # Same for scripts: one JSON document with the logins on stdout
/// e2sp spawn example.com --setup --json
///
/// # Switch an existing site to PHP-FPM 8.5
/// e2sp update example.com --php 8.5
///
/// # Add WordPress to a static site and install it (no wizard)
/// e2sp update example.com --wp --setup
///
/// # Same, with the `qa` profile from /etc/e2sp/config.toml
/// e2sp update example.com --wp --setup --profile qa
///
/// # Delete a site
/// e2sp delete example.com
/// ```
///
/// # Color Support
///
/// The CLI automatically detects terminal capabilities:
/// - Full color on modern terminals
/// - Graceful degradation on limited terminals
/// - No color when output is piped
pub fn build_cli() -> Command {
    // Define custom styles for different elements
    let styles = Styles::styled()
        .header(AnsiColor::Green.on_default() | Effects::BOLD)
        .usage(AnsiColor::Cyan.on_default() | Effects::BOLD)
        .literal(AnsiColor::Yellow.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Magenta.on_default());

    Command::new("E2E Site Spawner")
        .styles(styles)
        .color(ColorChoice::Auto)
        .version(VERSION)
        .author(env!("CARGO_PKG_AUTHORS"))
        .about("CLI tool for managing Nginx sites on the e2e server")
        .arg_required_else_help(true)
        .subcommand(
            Command::new("spawn")
                .about("Creates a new site with Nginx configuration")
                .long_about(format!("Creates a new site with Nginx configuration. By default, creates a WordPress site with database, downloaded from wordpress.org or the mirror set by [wordpress] download_url in {E2SP_CONFIG_PATH}: a WordPress spawn reads that file before creating anything, and a broken file (insecure, invalid TOML, refused URL) blocks it (exit 1); --no-wp does not read it. Refuses (exit 1, nothing created) a name whose site directory, .conf or .conf.deactivated already exists, a name differing only in letter case from a configured site, and (WordPress only) a name whose database name belongs to another configured site ('.' and '-' both become '_'). Also refuses an existing /etc/nginx/ssl/<site> (--ssl) and, for WordPress, an existing database wp_<site>, a site name over 61 characters or a MySQL server that does not answer"))
                .after_help("EXAMPLES:\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh               # Create a WordPress site with database\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --ssl         # Create a WordPress site with SSL\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --no-wp       # Create a static site without WordPress\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --no-wp --ssl # Create a static site with SSL\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --php 8.3     # Create a WordPress site using PHP-FPM 8.3\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --setup       # Create a fully installed WordPress site (no wizard)\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --setup --profile qa # Same, with the 'qa' profile from the config file\n    \
                    e2sp spawn example.e2e.rocketlabsqa.ovh --setup --json >result.json 2>e2sp.log # For scripts\n\n\
                    JSON OUTPUT (--json):\n    \
                    stdout holds exactly one line, a JSON document. Everything else goes to stderr, as a log without passwords.\n    \
                    The document holds the password of every WordPress user created by --setup, also the ones set in the config\n    \
                    file: store it with mode 0600 and keep it out of CI logs.\n    \
                    ok            true exactly when the exit code is 0 (1: refused or failed, 2: usage error, 3: document lost)\n    \
                    result        the site: url, docroot, nginx_config, php_version, ssl, wordpress (login_url, database, users); null on failure\n    \
                    error.code    why it failed, e.g. site_exists\n    \
                    error.state   unchanged | rolled_back | partial (then run the commands in error.recovery at once, as root, in order)\n    \
                    Empty stdout  exit 1: nothing ran (e.g. sudo refused), see stderr; else the outcome is unknown: killed, or\n    \
                                  the document could not be written (exit 3, see stderr)\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(
                    site_name_arg("The name of the site to create"),
                )
                .arg(
                    Arg::new("ssl")
                        .long("ssl")
                        .help("Enable SSL certificate (Let's Encrypt)")
                        .action(clap::ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("no-wp")
                        .long("no-wp")
                        .help("Create the site without WordPress installation (still needs a live PHP-FPM socket, see --php)")
                        .action(clap::ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("setup")
                        .long("setup")
                        .help(format!("Install and configure WordPress with WP-CLI (admin and non-admin user, title, permalinks, ...) so no setup wizard is needed; until it is installed, WordPress answers every visitor with 503; requires WP-CLI at {WP_CLI_PATH}"))
                        .action(clap::ArgAction::SetTrue)
                        .conflicts_with("no-wp"),
                )
                .arg(
                    // clap skips `requires` when the required arg conflicts
                    // with a present one, so `--no-wp --profile x` would
                    // otherwise parse and silently ignore the profile.
                    profile_arg().conflicts_with("no-wp"),
                )
                .arg(
                    Arg::new("php")
                        .long("php")
                        .help("PHP-FPM version (X.Y) the site's Nginx config uses; its socket must exist, even with --no-wp")
                        .value_name("VERSION")
                        .value_parser(PhpVersion::parse_cli)
                        .default_value(DEFAULT_PHP_VERSION),
                )
                .arg(json_arg().help("Print the result, WordPress logins with passwords included, as one JSON document on stdout; all other output goes to stderr, without passwords (see below)"))
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("delete")
                .about("Completely removes a site and all associated resources")
                .long_about("Completely removes a site including: site files, database, Nginx configuration (active or deactivated, with temporary files an interrupted run left), and SSL certificates (if present). Refuses (exit 1, nothing removed) a site whose Nginx config is not managed by e2sp. When the site has no e2sp config, reloads Nginx and exits 0 if nothing of it exists, otherwise lists the leftovers (site dir, SSL dir, database, acme.sh registration) and exits 1 unless --force. A database another configured site maps to ('.' and '-' both become '_') is never dropped, unless that site is a static e2sp site. Refuses (exit 1, nothing removed) when another Nginx config references the site dir or SSL dir. Exits 1 if any removal step failed")
                .after_help("EXAMPLES:\n    \
                    e2sp delete example.e2e.rocketlabsqa.ovh          # Delete site and all associated resources\n    \
                    e2sp delete example.e2e.rocketlabsqa.ovh --force  # No e2sp config left: remove its leftovers anyway\n    \
                    e2sp delete example.e2e.rocketlabsqa.ovh --json   # For scripts: one JSON document on stdout\n\n\
                    JSON OUTPUT (--json):\n    \
                    result.existed  false: nothing of the site was there, which is a success; nginx is reloaded all the same, so repeat a delete that was killed\n    \
                    result.steps    what happened to each part: removed | absent (was not there) | kept (left on purpose) | failed\n    \
                    error.recovery  commands that finish an incomplete delete; run them at once, as root, in order\n    \
                    A delete goes by the name alone: repeated later, it removes a new site of that name\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(site_name_arg("The name of the site to delete"))
                .arg(
                    Arg::new("force")
                        .long("force")
                        .help("Only when the site has no e2sp Nginx config: remove its leftovers (site dir, SSL dir, database, acme.sh registration) instead of refusing. Never overrides the refusal of a config not managed by e2sp (or differing only in letter case) and never drops a database another configured site maps to (unless that site is a static e2sp site), nor a directory another Nginx config uses")
                        .action(clap::ArgAction::SetTrue),
                )
                .arg(json_arg())
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("deactivate")
                .about("Temporarily disables site access without data loss")
                .long_about("Deactivates the site (making it inaccessible) while preserving all data including files, database, SSL certificates, and Nginx configuration. Refuses (exit 1, nothing changed) a site whose Nginx config is not managed by e2sp. Nginx is reloaded also when the site is deactivated already, so repeating an interrupted run finishes it")
                .after_help("EXAMPLES:\n    \
                    e2sp deactivate example.e2e.rocketlabsqa.ovh         # Temporarily disable site access\n    \
                    e2sp deactivate example.e2e.rocketlabsqa.ovh --json  # For scripts: one JSON document on stdout\n\n\
                    JSON OUTPUT (--json):\n    \
                    result.active   whether the site is active now; null if there is no such site (exists: false)\n    \
                    result.changed  whether this run changed that; nginx is reloaded all the same, so repeat a run that was killed\n    \
                    error.recovery  commands that finish or undo the run; run them at once, as root, in order\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(
                    site_name_arg("The name of the site to deactivate"),
                )
                .arg(json_arg())
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("activate")
                .about("Re-enables a previously deactivated site")
                .long_about("Reactivates a previously deactivated site, restoring access while keeping all existing data, configuration, and SSL certificates intact. Refuses (exit 1, nothing changed) a site that does not exist or whose Nginx config is not managed by e2sp. Nginx is reloaded also when the site is active already, so repeating an interrupted run finishes it")
                .after_help("EXAMPLES:\n    \
                    e2sp activate example.e2e.rocketlabsqa.ovh         # Re-enable site access\n    \
                    e2sp activate example.e2e.rocketlabsqa.ovh --json  # For scripts: one JSON document on stdout\n\n\
                    JSON OUTPUT (--json):\n    \
                    result.active   whether the site is active now; null if there is no such site (exists: false)\n    \
                    result.changed  whether this run changed that; nginx is reloaded all the same, so repeat a run that was killed\n    \
                    error.recovery  commands that finish or undo the run; run them at once, as root, in order\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(
                    site_name_arg("The name of the site to activate"),
                )
                .arg(json_arg())
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("update")
                .about("Modifies an existing site's configuration")
                .long_about("Updates an existing site: switches its PHP-FPM version, adds WordPress and/or adds SSL. Steps run in that order; --ssl keeps the site's PHP version (or the --php target). --ssl also switches an already installed WordPress (siteurl/home) to https via WP-CLI once HTTPS is live. --setup then installs WordPress via WP-CLI, only if every other step and the final nginx validation and reload succeeded. Nginx is reloaded also when nothing had to be changed, so repeating an interrupted run finishes it. Without any of these flags only the site name and the site are checked")
                .after_help("EXAMPLES:\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --wp       # Add WordPress to a static site\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --ssl      # Add SSL certificate to HTTP-only site\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --wp --ssl # Add both WordPress and SSL\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --php 8.5  # Switch the site to PHP-FPM 8.5\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --php 8.5 --ssl # Switch to 8.5, then add SSL on 8.5\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --wp --setup    # Add WordPress and install it (no wizard)\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --setup         # Finish the install of an existing WordPress site\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --setup --profile qa # Same, with the 'qa' profile from the config file\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --ssl --json --wait 60 # For scripts: one JSON document on stdout\n    \
                    e2sp update example.e2e.rocketlabsqa.ovh --setup --json >result.json 2>e2sp.log # The same with the logins\n\n\
                    JSON OUTPUT (--json):\n    \
                    result          what the site has now, also after a failure: url, php_version, ssl, wordpress (null without --wp or --setup)\n    \
                    result.wordpress.users  with --setup: every login of this run with its password, ALSO IF ok IS FALSE; it is nowhere else\n    \
                    result.steps    what became of each part: changed | unchanged | undone (taken back at the end) | failed | skipped\n    \
                    skipped         wanted, but not done: check for it even if ok is true\n    \
                    error.code      of the failed step; update_failed if several failed\n    \
                    error.recovery  commands that finish or undo the run; run them at once, as root, in order\n    \
                    Repeating an update is safe, but --wp is refused (already_enabled) once wp-config.php exists\n    \
                    https_not_working  --ssl: HTTPS is set up, but does not work (e.g. expired certificate): never take it for done\n    \
                    wordpress_incomplete  --setup: an interrupted install is in the way; error.recovery, if set, empties its database: run it at once or never\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(
                    site_name_arg("The name of the site to update"),
                )
                .arg(
                    Arg::new("wp")
                        .long("wp")
                        .help(format!("Install WordPress on an existing non-WP site (from wordpress.org or [wordpress] download_url in {E2SP_CONFIG_PATH}; a broken file blocks it before any step)"))
                        .action(clap::ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("ssl")
                        .long("ssl")
                        .help("Add SSL certificate to an HTTP-only site (the HTTPS block keeps the site's PHP version; refused if it cannot be detected, unless --php is given). On an installed WordPress, then switches siteurl/home from http:// to https:// with WP-CLI (without a usable WP-CLI: only a warning; re-run --ssl to finish). Nothing to do on a site that already serves HTTPS (exit 0); refused if its HTTPS block is disabled or not live (an expired certificate counts as not live)")
                        .action(clap::ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("php")
                        .long("php")
                        .help("Switch the site's PHP-FPM version (X.Y); its socket must exist. Omit to keep the current version")
                        .value_name("VERSION")
                        .value_parser(PhpVersion::parse_cli),
                )
                .arg(
                    Arg::new("setup")
                        .long("setup")
                        .help(format!("Install and configure WordPress (including an admin and a non-admin user) with WP-CLI after the other steps (only if they and the final nginx validation and reload all succeeded); refused if the site has no wp-config.php (use --wp --setup) or is already installed; also finishes and opens a site that an interrupted --setup left closed (503); requires WP-CLI at {WP_CLI_PATH}"))
                        .action(clap::ArgAction::SetTrue),
                )
                // `update --setup` conflicts with nothing, so `requires`
                // alone always applies (unlike spawn's `--no-wp`).
                .arg(profile_arg())
                .arg(json_arg().help("Print the result, with --setup including the WordPress logins with passwords, as one JSON document on stdout; all other output goes to stderr, without passwords (see below)"))
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("migrate-acme")
                .about("Moves the ACME challenges of older sites out of their directories")
                .long_about(format!("Has acme.sh put the challenge files for certificate renewals into {ACME_CHALLENGE_ROOT} instead of the site directory, where local users can redirect what it writes as root. Only sites that got HTTPS from an older e2sp need it: run it once after the upgrade. Changes the site's Nginx config, checks that Nginx serves the new directory, and only then changes acme.sh's record. No certificate is requested, and renewals work at every moment. An edited Nginx config is never changed: the lines to add are printed unless it serves the directory already. A deactivated site moves only if its config proves that renewals will work; else activate it first. At the end acme.sh's records are read again, and other domains for which acme.sh writes below /var/www are named (not with a site name). One failure does not stop the other sites (exit 1 at the end). Safe to repeat: a site that is in order is only checked. Begins with no further site after {} minutes; run it again for the rest", MIGRATION_TIMEOUT.as_secs() / 60))
                .after_help("EXAMPLES:\n    \
                    e2sp migrate-acme                                 # Every site that e2sp manages\n    \
                    e2sp migrate-acme example.e2e.rocketlabsqa.ovh    # Only this one\n    \
                    e2sp migrate-acme --json                          # For scripts: one JSON document on stdout\n\n\
                    OUTPUT FORMAT:\n    \
                    One line per site: moved, nothing to change, or what is wrong; then how many ended how\n\n\
                    JSON OUTPUT (--json):\n    \
                    result.sites    site, status (changed, unchanged, failed, skipped), code, state, messages of each\n    \
                    error.recovery  the command to run again, if that is all it takes; else a person must look at the failed sites\n    \
                    warnings        renewals that may fail, and other domains for which acme.sh writes below /var/www; ok can be true\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(
                    site_name_arg("The only site to move; all sites if it is not given").required(false),
                )
                .arg(json_arg())
                .arg(wait_arg()),
        )
        .subcommand(
            Command::new("list")
                .about("Lists all configured sites on the server")
                .long_about("Displays a comprehensive list of all sites configured on this server, showing their status, \
                            SSL configuration, WordPress installation, and other relevant details")
                .after_help("EXAMPLES:\n    \
                    e2sp list                  # Show all configured sites\n    \
                    e2sp list --json           # For scripts: one JSON document on stdout\n\n\
                    OUTPUT FORMAT:\n    \
                    Managed sites:   <site> - <features> - (active|deactivated)\n    \
                    Unmanaged sites: <site> - (active|deactivated) - not managed by e2sp\n    \
                    Symlinked sites: <site> - (active|deactivated) - not managed by e2sp (symlink)\n\n    \
                    <features> is a comma-separated list, in this order:\n    \
                    • ssl          HTTPS is configured (only when present)\n    \
                    • wp           There is a wp-config.php; WordPress may still need its wizard (only when present)\n    \
                    • php X.Y      PHP-FPM version (php ? if it cannot be detected)\n\n    \
                    Example:\n    \
                      example.com - ssl, wp, php 8.5 - (active)\n    \
                      old-site.com - (active) - not managed by e2sp\n\n    \
                    A summary with total, active, deactivated and managed counts follows.\n\n\
                    NOTES:\n    \
                    Sites are detected by scanning Nginx configuration files in /etc/nginx/conf.d/\n    \
                    Symlinked configs are never followed and always count as unmanaged\n\n\
                    JSON OUTPUT (--json):\n    \
                    result.sites  name, active, managed, symlink, ssl, has_wordpress, php_version of each; null: unknown or not managed\n    \
                    warnings      config files that are not listed, and why\n    \
                    Full reference: README, \"Use from scripts and agents\"")
                .arg(json_arg()),
        )
}

/// The required positional `SITE_NAME` shared by every site command.
///
/// Values go through [`normalize_site_name`], so the rest of the tool only
/// ever sees lowercase names.
///
/// # Arguments
///
/// * `purpose` - Start of the help line, e.g. `"The name of the site to create"`.
fn site_name_arg(purpose: &'static str) -> Arg {
    Arg::new("site_name")
        .help(format!(
            "{purpose} (e.g., example.e2e.rocketlabsqa.ovh; case-insensitive, stored lowercase)"
        ))
        .required(true)
        .value_name("SITE_NAME")
        .value_parser(normalize_site_name)
        .index(1)
}

/// `SITE_NAME` value parser: lowercases ASCII letters, so `Example.COM` and
/// `example.com` name the same site (DNS names are case-insensitive) and map
/// to the same config, directory and database.
///
/// Only ASCII is folded: Unicode lowercasing could turn a non-ASCII
/// character into an ASCII one (e.g. the Kelvin sign `K` → `k`), letting it
/// slip past the RFC-1035 validation; non-ASCII input stays as is and is
/// rejected there.
///
/// # Errors
///
/// Never fails (`Infallible`); validation happens later.
pub fn normalize_site_name(name: &str) -> Result<String, std::convert::Infallible> {
    Ok(name.to_ascii_lowercase())
}

/// `--profile <NAME>` shared by `spawn` and `update`: validated by
/// [`parse_profile_name`] (exit 2) and requiring `--setup`.
fn profile_arg() -> Arg {
    Arg::new("profile")
        .long("profile")
        .help(format!("Setup profile from {E2SP_CONFIG_PATH} (default: '{DEFAULT_SETUP_PROFILE}', built in when the file does not define it); requires --setup"))
        .value_name("NAME")
        .value_parser(parse_profile_name)
        .requires("setup")
}

/// `--profile` value parser: accepts names matching the profile-name rule
/// ([`validate_profile_name`]), so a bad name exits 2 before anything runs.
///
/// # Errors
/// The rule, as clap's validation message.
fn parse_profile_name(name: &str) -> Result<String, String> {
    validate_profile_name(name)
        .map(|()| name.to_string())
        .map_err(|e| e.to_string())
}

/// The `SITE_NAME` of a command that has one.
///
/// # Arguments
///
/// * `matches` - The matches of any subcommand but `list` and `migrate-acme`.
pub fn site_name(matches: &ArgMatches) -> &str {
    // Invariant: clap requires it.
    matches.get_one::<String>("site_name").unwrap()
}

/// The `SITE_NAME` of any command, if it was given.
///
/// # Arguments
///
/// * `matches` - The matches of a subcommand that can have one.
pub fn optional_site_name(matches: &ArgMatches) -> Option<&str> {
    matches.get_one::<String>("site_name").map(String::as_str)
}

/// `--wait <SECONDS>`, for every command that takes the host lock.
fn wait_arg() -> Arg {
    Arg::new(WAIT_ARG)
        .long(WAIT_ARG)
        .help(format!("Seconds to wait for another running e2sp command to end before giving up (exit 1, nothing changed); {} unless given, 0 = do not wait", HOST_LOCK_WAIT.as_secs()))
        .value_name("SECONDS")
        .value_parser(clap::value_parser!(u64).range(0..=HOST_LOCK_MAX_WAIT.as_secs()))
}

/// How long the command may wait for the host lock: `--wait`, else
/// [`HOST_LOCK_WAIT`].
///
/// # Arguments
///
/// * `matches` - The matches of a command with [`wait_arg`].
pub fn lock_wait(matches: &ArgMatches) -> Duration {
    let seconds = matches.get_one::<u64>(WAIT_ARG);
    seconds.map_or(HOST_LOCK_WAIT, |&seconds| Duration::from_secs(seconds))
}

/// `--json`, for every command that supports it.
fn json_arg() -> Arg {
    Arg::new(JSON_ARG)
        .long(JSON_ARG)
        .help("Print the result as one JSON document on stdout; all other output goes to stderr")
        .action(clap::ArgAction::SetTrue)
}

/// Whether `--json` was given to a subcommand; `false` if it has no such flag.
///
/// # Arguments
///
/// * `matches` - The subcommand's matches.
pub fn json_requested(matches: &ArgMatches) -> bool {
    matches!(matches.try_get_one::<bool>(JSON_ARG), Ok(Some(true)))
}

/// Parses the process's command line ([`build_cli`]).
///
/// # Errors
///
/// What to print instead of running, also for `--help` and `--version`. It
/// carries its stream and exit code; nothing is printed here.
pub fn try_get_matches() -> Result<ArgMatches, clap::Error> {
    build_cli().try_get_matches()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    /// Parses `args` (without the binary name) through [`build_cli`].
    fn parse(args: &[&str]) -> Result<ArgMatches, clap::Error> {
        build_cli().try_get_matches_from(std::iter::once("e2sp").chain(args.iter().copied()))
    }

    /// Every subcommand with `--wait` waits 2470 s unless told otherwise, and
    /// takes 0 to 86400 s.
    #[test]
    fn wait_has_a_default_and_limits_on_every_locking_command() {
        for command in ["spawn", "delete", "deactivate", "activate", "update"] {
            let wait = |value: &[&str]| {
                let matches = parse(&[&[command, "x.com"], value].concat())?;
                let (_, args) = matches.subcommand().expect("subcommand");
                assert_eq!(site_name(args), "x.com");
                Ok::<_, clap::Error>(lock_wait(args).as_secs())
            };
            assert_eq!(wait(&[]).unwrap(), 2470, "{command}");
            assert_eq!(wait(&["--wait", "0"]).unwrap(), 0);
            assert_eq!(wait(&["--wait=86400"]).unwrap(), 86_400);
            for bad in ["86401", "-1", "1.5", "5s", "", "99999999999999999999"] {
                let error = wait(&[&format!("--wait={bad}")]).expect_err(bad);
                assert_eq!(error.kind(), ErrorKind::ValueValidation, "{bad}");
            }
        }
    }

    #[test]
    fn migrate_acme_takes_one_site_or_none() {
        for (args, expected) in [
            (&["migrate-acme"][..], None),
            (&["migrate-acme", "X.com", "--wait", "5"], Some("x.com")),
        ] {
            let matches = parse(args).expect("valid");
            let (_, args) = matches.subcommand().expect("subcommand");
            assert_eq!(optional_site_name(args), expected);
            let wait = if expected.is_some() { 5 } else { 2470 };
            assert_eq!(lock_wait(args).as_secs(), wait);
        }
        assert!(parse(&["migrate-acme", "a.com", "b.com"]).is_err());
    }

    #[test]
    fn every_command_but_list_can_wait() {
        for command in build_cli().get_subcommands() {
            let waits = command.get_arguments().any(|arg| arg.get_id() == WAIT_ARG);
            assert_eq!(
                waits,
                command.get_name() != "list",
                "{}",
                command.get_name()
            );
        }
    }

    /// Returns the `--php` value of a successfully parsed `spawn` invocation.
    fn spawn_php(args: &[&str]) -> PhpVersion {
        let matches = parse(args).expect("spawn should parse");
        let spawn = matches
            .subcommand_matches("spawn")
            .expect("spawn subcommand");
        *spawn
            .get_one::<PhpVersion>("php")
            .expect("php always has a value")
    }

    #[test]
    fn test_spawn_php_defaults_to_default_version() {
        let php = spawn_php(&["spawn", "x.com"]);
        assert_eq!(php, PhpVersion::default_version());
        assert_eq!(php.to_string(), DEFAULT_PHP_VERSION);
    }

    #[test]
    fn test_spawn_php_accepts_explicit_version() {
        assert_eq!(
            spawn_php(&["spawn", "x.com", "--php", "8.3"]).to_string(),
            "8.3"
        );
    }

    #[test]
    fn test_spawn_php_accepts_equals_syntax_with_other_flags() {
        let php = spawn_php(&["spawn", "x.com", "--ssl", "--no-wp", "--php=7.4"]);
        assert_eq!(php.to_string(), "7.4");
    }

    #[test]
    fn test_spawn_php_rejects_invalid_values() {
        for bad in [
            "abc", "8", "8.5.1", "v8.5", " 8.5", "8.x", "8.5/x", "100.1", "",
        ] {
            let err = parse(&["spawn", "x.com", "--php", bad]).expect_err(bad);
            assert!(
                matches!(
                    err.kind(),
                    ErrorKind::ValueValidation | ErrorKind::InvalidValue
                ),
                "{bad:?} gave {:?}",
                err.kind()
            );
        }
    }

    #[test]
    fn test_spawn_php_requires_a_value() {
        assert!(parse(&["spawn", "x.com", "--php"]).is_err());
    }

    #[test]
    fn test_spawn_php_rejects_repeated_flag() {
        let err =
            parse(&["spawn", "x.com", "--php", "8.3", "--php", "8.4"]).expect_err("repeated flag");
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    /// Returns the `--php` value of a successfully parsed `update` invocation.
    fn update_php(args: &[&str]) -> Option<PhpVersion> {
        let matches = parse(args).expect("update should parse");
        let update = matches
            .subcommand_matches("update")
            .expect("update subcommand");
        update.get_one::<PhpVersion>("php").copied()
    }

    #[test]
    fn test_update_php_has_no_default() {
        assert_eq!(update_php(&["update", "x.com", "--ssl"]), None);
    }

    #[test]
    fn test_update_php_accepts_version_with_other_flags() {
        let php = update_php(&["update", "x.com", "--wp", "--ssl", "--php=8.3"]);
        assert_eq!(php.map(|v| v.to_string()).as_deref(), Some("8.3"));
    }

    #[test]
    fn test_update_php_rejects_invalid_values() {
        for bad in ["abc", "8", "8.5.1", "v8.5", "8.5/../x", ""] {
            let err = parse(&["update", "x.com", "--php", bad]).expect_err(bad);
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "{bad}");
        }
    }

    #[test]
    fn test_update_php_rejects_repeated_flag() {
        let err =
            parse(&["update", "x.com", "--php", "8.3", "--php", "8.4"]).expect_err("repeated flag");
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    /// Returns the `--setup` flag of a successfully parsed `spawn` invocation.
    fn spawn_setup(args: &[&str]) -> bool {
        let matches = parse(args).expect("spawn should parse");
        matches
            .subcommand_matches("spawn")
            .expect("spawn subcommand")
            .get_flag("setup")
    }

    #[test]
    fn test_spawn_setup_defaults_to_false() {
        assert!(!spawn_setup(&["spawn", "x.com"]));
    }

    #[test]
    fn test_spawn_setup_combines_with_ssl_and_php_in_any_position() {
        assert!(spawn_setup(&[
            "spawn", "x.com", "--setup", "--ssl", "--php", "8.3"
        ]));
        assert!(spawn_setup(&["spawn", "--setup", "x.com"]));
    }

    #[test]
    fn test_spawn_setup_conflicts_with_no_wp() {
        for args in [
            ["spawn", "x.com", "--setup", "--no-wp"],
            ["spawn", "x.com", "--no-wp", "--setup"],
        ] {
            let err = parse(&args).expect_err("conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{args:?}");
        }
    }

    #[test]
    fn test_spawn_setup_help_names_wp_cli_path() {
        let mut cmd = build_cli();
        let spawn = cmd.find_subcommand_mut("spawn").expect("spawn");
        let setup = spawn
            .get_arguments()
            .find(|a| a.get_id() == "setup")
            .expect("--setup");
        let help = setup.get_help().expect("help").to_string();
        assert!(help.contains(WP_CLI_PATH), "{help}");
    }

    #[test]
    fn test_spawn_setup_takes_no_value() {
        assert!(parse(&["spawn", "x.com", "--setup=qa"]).is_err());
    }

    /// Returns the `--setup` flag of a successfully parsed `update` invocation.
    fn update_setup(args: &[&str]) -> bool {
        let matches = parse(args).expect("update should parse");
        matches
            .subcommand_matches("update")
            .expect("update subcommand")
            .get_flag("setup")
    }

    #[test]
    fn test_update_setup_defaults_to_false() {
        assert!(!update_setup(&["update", "x.com", "--wp"]));
    }

    #[test]
    fn test_update_setup_alone_and_with_every_other_flag() {
        assert!(update_setup(&["update", "x.com", "--setup"]));
        assert!(update_setup(&[
            "update", "--setup", "x.com", "--wp", "--ssl", "--php", "8.3"
        ]));
    }

    #[test]
    fn test_update_setup_takes_no_value_and_names_wp_cli_path() {
        assert!(parse(&["update", "x.com", "--setup=qa"]).is_err());
        let mut cmd = build_cli();
        let update = cmd.find_subcommand_mut("update").expect("update");
        let setup = update
            .get_arguments()
            .find(|a| a.get_id() == "setup")
            .expect("--setup");
        let help = setup.get_help().expect("help").to_string();
        assert!(help.contains(WP_CLI_PATH), "{help}");
        assert!(help.contains("--wp --setup"), "{help}");
    }

    #[test]
    fn test_default_php_version_constant_passes_the_cli_parser() {
        assert!(PhpVersion::parse_cli(DEFAULT_PHP_VERSION).is_ok());
    }

    /// Returns the `--profile` value of a successfully parsed `spawn` invocation.
    fn spawn_profile(args: &[&str]) -> Option<String> {
        let matches = parse(args).expect("spawn should parse");
        matches
            .subcommand_matches("spawn")
            .expect("spawn subcommand")
            .get_one::<String>("profile")
            .cloned()
    }

    #[test]
    fn test_spawn_profile_is_optional_and_parsed_with_setup() {
        assert_eq!(spawn_profile(&["spawn", "x.com", "--setup"]), None);
        assert_eq!(
            spawn_profile(&["spawn", "x.com", "--setup", "--profile", "qa-1_x"]).as_deref(),
            Some("qa-1_x")
        );
        assert_eq!(
            spawn_profile(&["spawn", "--profile=rocket", "x.com", "--setup", "--ssl"]).as_deref(),
            Some("rocket")
        );
    }

    #[test]
    fn test_spawn_profile_requires_setup() {
        let err = parse(&["spawn", "x.com", "--profile", "qa"]).expect_err("needs --setup");
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn test_spawn_profile_rejects_invalid_names() {
        let too_long = "a".repeat(33);
        for bad in [
            "",
            "QA",
            "-qa",
            "_qa",
            "q a",
            "qa.x",
            "qa/x",
            too_long.as_str(),
        ] {
            let flag = format!("--profile={bad}");
            let err = parse(&["spawn", "x.com", "--setup", &flag]).expect_err(bad);
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "{bad:?}");
            assert_eq!(err.exit_code(), 2);
        }
        let max = "a".repeat(32);
        assert_eq!(
            spawn_profile(&["spawn", "x.com", "--setup", "--profile", &max]).as_deref(),
            Some(max.as_str())
        );
    }

    #[test]
    fn test_spawn_profile_conflicts_with_no_wp() {
        for args in [
            ["spawn", "x.com", "--no-wp", "--profile", "qa"],
            ["spawn", "x.com", "--profile", "qa", "--no-wp"],
        ] {
            let err = parse(&args).expect_err("conflict");
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{args:?}");
        }
    }

    #[test]
    fn test_parse_profile_name_reports_the_rule() {
        assert_eq!(parse_profile_name("qa"), Ok("qa".to_string()));
        let err = parse_profile_name("QA").expect_err("uppercase");
        assert!(
            err.starts_with("profile name: must be 1-32 characters"),
            "{err}"
        );
    }

    #[test]
    fn test_default_setup_profile_constant_passes_the_profile_parser() {
        assert!(parse_profile_name(DEFAULT_SETUP_PROFILE).is_ok());
    }

    /// Returns the `--profile` value of a successfully parsed `update` invocation.
    fn update_profile(args: &[&str]) -> Option<String> {
        let matches = parse(args).expect("update should parse");
        matches
            .subcommand_matches("update")
            .expect("update subcommand")
            .get_one::<String>("profile")
            .cloned()
    }

    #[test]
    fn test_update_profile_is_optional_and_parsed_with_setup() {
        assert_eq!(update_profile(&["update", "x.com", "--setup"]), None);
        assert_eq!(
            update_profile(&["update", "x.com", "--setup", "--profile", "qa-1_x"]).as_deref(),
            Some("qa-1_x")
        );
        assert_eq!(
            update_profile(&[
                "update",
                "--profile=rocket",
                "x.com",
                "--wp",
                "--ssl",
                "--php",
                "8.3",
                "--setup"
            ])
            .as_deref(),
            Some("rocket")
        );
    }

    #[test]
    fn test_update_profile_requires_setup_with_any_other_flag() {
        for args in [
            vec!["update", "x.com", "--profile", "qa"],
            vec!["update", "x.com", "--wp", "--profile", "qa"],
            vec!["update", "x.com", "--ssl", "--profile", "qa"],
            vec!["update", "x.com", "--php", "8.3", "--profile", "qa"],
            vec![
                "update",
                "x.com",
                "--wp",
                "--ssl",
                "--php",
                "8.3",
                "--profile",
                "qa",
            ],
        ] {
            let err = parse(&args).expect_err("needs --setup");
            assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument, "{args:?}");
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn test_update_profile_rejects_invalid_names() {
        let too_long = "a".repeat(33);
        for bad in [
            "",
            "QA",
            "-qa",
            "_qa",
            "q a",
            "qa.x",
            "qa/x",
            too_long.as_str(),
        ] {
            let flag = format!("--profile={bad}");
            let err = parse(&["update", "x.com", "--setup", &flag]).expect_err(bad);
            assert_eq!(err.kind(), ErrorKind::ValueValidation, "{bad:?}");
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn test_update_profile_rejects_repeated_flag() {
        let err = parse(&[
            "update",
            "x.com",
            "--setup",
            "--profile",
            "a",
            "--profile",
            "b",
        ])
        .expect_err("repeated flag");
        assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_spawn_accepts_json_with_every_other_flag() {
        let args = "spawn x.com --json --ssl --setup --profile qa --php 8.3";
        for (args, expected) in [
            (args, true),
            ("spawn x.com --no-wp --json", true),
            ("spawn x.com --setup", false),
        ] {
            let args: Vec<&str> = args.split(' ').collect();
            let matches = parse(&args).expect("valid");
            let spawn = matches.subcommand_matches("spawn").expect("spawn");
            assert_eq!(json_requested(spawn), expected, "{args:?}");
        }
    }

    #[test]
    fn test_toggles_accept_json() {
        for command in ["activate", "deactivate"] {
            for (args, expected) in [
                (&["e2sp", command, "x.com", "--json"][..], true),
                (&["e2sp", command, "--json", "x.com"], true),
                (&["e2sp", command, "x.com"], false),
            ] {
                let matches = build_cli().try_get_matches_from(args).unwrap();
                let (_, toggle) = matches.subcommand().unwrap();
                assert_eq!(json_requested(toggle), expected, "{args:?}");
            }
        }
    }

    /// Every command says the same about `--json`: a block of its own that ends
    /// with where the rest is.
    #[test]
    fn every_command_documents_its_json_output() {
        for command in build_cli().get_subcommands_mut() {
            let name = command.get_name().to_string();
            let json = command.get_arguments().find(|arg| arg.get_id() == JSON_ARG);
            assert!(json.is_some(), "{name}");
            let help = command.render_long_help().to_string();
            assert!(help.contains("\nJSON OUTPUT (--json):\n"), "{name}");
            let reference = "Full reference: README, \"Use from scripts and agents\"";
            assert!(help.trim_end().ends_with(reference), "{name}: {help}");
        }
    }

    #[test]
    fn test_json_flag_only_where_supported() {
        let requested = |args: &[&str]| {
            let matches = parse(args).expect("valid");
            json_requested(matches.subcommand().expect("subcommand").1)
        };
        assert!(requested(&["list", "--json"]));
        assert!(!requested(&["list"]));
        assert!(!requested(&["delete", "x.com"]));
        assert!(requested(&["delete", "x.com", "--force", "--json"]));
        assert!(requested(&["update", "x.com", "--json"]));
        let every_flag = "update x.com --php 8.3 --wp --ssl --setup --profile a --wait 0 --json";
        assert!(requested(&every_flag.split(' ').collect::<Vec<_>>()));
        assert!(!requested(&["update", "x.com", "--setup"]));
        for (args, kind) in [
            (&["list", "--json=true"][..], ErrorKind::TooManyValues),
            (&["list", "--json", "--json"], ErrorKind::ArgumentConflict),
            (&["--json", "list"], ErrorKind::UnknownArgument),
            (
                &["update", "x.com", "--json", "--profile=a"],
                ErrorKind::MissingRequiredArgument,
            ),
        ] {
            assert_eq!(parse(args).expect_err("rejected").kind(), kind, "{args:?}");
        }
    }

    #[test]
    fn test_normalize_site_name_lowercases_ascii_only() {
        assert_eq!(normalize_site_name("Example.COM"), Ok("example.com".into()));
        assert_eq!(normalize_site_name("a-1.b.c"), Ok("a-1.b.c".into()));
        // Kelvin sign stays non-ASCII (so validation rejects it); never `k`.
        assert_eq!(
            normalize_site_name("\u{212A}.com"),
            Ok("\u{212A}.com".into())
        );
        assert_eq!(normalize_site_name("ÉX.com"), Ok("Éx.com".into()));
    }

    #[test]
    fn test_every_site_command_lowercases_its_site_name() {
        for command in ["spawn", "delete", "deactivate", "activate", "update"] {
            let matches = parse(&[command, "MiXeD.Example.COM"]).expect("parses");
            let sub = matches.subcommand_matches(command).expect(command);
            assert_eq!(
                sub.get_one::<String>("site_name").map(String::as_str),
                Some("mixed.example.com"),
                "{command}"
            );
        }
    }

    #[test]
    fn test_delete_force_flag_defaults_off() {
        for (args, expected) in [
            (&["delete", "x.com"][..], false),
            (&["delete", "x.com", "--force"][..], true),
        ] {
            let matches = parse(args).expect("parses");
            let delete = matches.subcommand_matches("delete").expect("delete");
            assert_eq!(delete.get_flag("force"), expected, "{args:?}");
        }
    }
}
