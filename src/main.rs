//! Entry point for the e2e-site-spawner CLI application.
//!
//! This module sets up the command-line interface and handles the execution of
//! commands based on user input. It ensures proper privileges are in place before
//! executing system-level operations and provides user-friendly error messages.
//!
//! # Architecture
//!
//! The application follows a modular architecture:
//! - `cli` - Command-line interface and argument parsing
//! - `nginx` - Web server configuration management
//! - `utils` - Shared utilities for database, SSL, and validation
//! - `constants` - Global configuration constants
//!
//! # Security
//!
//! All operations require elevated privileges (root/sudo) to ensure proper
//! system file access and service management capabilities.

// These macros panic when nobody reads: print with `utils::term`.
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]
// Only `main` ends the process: commands return a `CommandError`.
#![deny(clippy::exit)]

mod cli;
pub mod constants;
pub mod nginx;
/// Root-test gates shared with `tests/integration_tests.rs` (one copy).
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;
pub mod utils;
use crate::constants::{DEFAULT_SETUP_PROFILE, E2SP_CONFIG_PATH, WP_CLI_PATH};
use crate::utils::diag;
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;
use crate::utils::setup_config::{ConfigError, LoadedConfig, load_config};
use crate::utils::setup_profile::NamedProfile;
use crate::utils::term::{err, out};
use crate::utils::wp_cli::{ParentFault, WpCliError, check_phar};
use cli::args::{optional_site_name, site_name};
use cli::commands::list_sites;
use cli::delete::delete_site;
use cli::json_output::{StdoutGuard, asks_for_json};
use cli::locking::with_host_lock;
use cli::migrate::migrate_acme;
use cli::outcome::{
    CommandError, CommandOutput, ErrorCode, Outcome, SiteState, exit_code, with_warnings,
};
use cli::panic_guard::{guarded, install_hook};
use cli::setup::LoginOutput;
use cli::spawn::spawn_site;
use cli::toggle::{activate_site, deactivate_site};
use cli::update::{SetupRequest, update_site};
use std::path::Path;
use std::process::ExitCode;

/// Main entry point for the e2e-site-spawner application.
///
/// Parses command-line arguments and dispatches to the appropriate command handler.
/// All commands require elevated privileges and will exit with an error if not
/// running as root or with sudo.
///
/// # Command Flow
///
/// 1. Prepare the process ([`start`])
/// 2. Parse command-line arguments using clap ([`finish_unparsed`] on failure)
/// 3. With `--json`: reserve stdout for the document ([`run`])
/// 4. Check for required privileges (root/sudo)
/// 5. Validate prerequisites (acme.sh for `--ssl` and `migrate-acme`, WP-CLI for `--setup`)
///    and, when WordPress is installed or set up, load [`E2SP_CONFIG_PATH`]
///    once (download URL and `--setup` profile)
/// 6. Take the host lock, or wait for it (every command but `list`)
/// 7. Execute the requested command, then free the lock
/// 8. With `--json`: write the document
/// 9. Return the exit code
///
/// # Commands
///
/// - `spawn` - Creates a new WordPress site with Nginx configuration
/// - `delete` - Removes a site and all associated resources
/// - `deactivate` - Disables a site without removing files
/// - `activate` - Re-enables a previously deactivated site
/// - `update` - Switches the PHP-FPM version, adds WordPress and/or SSL to an existing site,
///   and/or finishes its WordPress install (`--setup`)
/// - `migrate-acme` - Moves the ACME challenges of older sites out of their directories
/// - `list` - Lists all configured sites and their status
///
/// # Exit Codes
///
/// - `0` - Successful execution
/// - `1` - Error during execution (missing privileges, failed operations, a
///   panic, etc.), or, without `--json`, a generated password could not be
///   written
/// - `2` - The command line does not parse
/// - `3` - With `--json`: the document could not be written
fn main() -> ExitCode {
    start(|| match cli::args::try_get_matches() {
        Ok(matches) => run(&matches),
        Err(e) => finish_unparsed(&e),
    })
}

/// Prepares the process, then calls `work`. Separate from [`main`] so that the
/// tests start a run the same way.
///
/// # Arguments
///
/// * `work` - Everything else e2sp does; returns the exit code.
fn start(work: impl FnOnce() -> ExitCode) -> ExitCode {
    install_hook();
    // Before any child runs: an inherited ignored SIGCHLD breaks every wait.
    utils::bounded_process::reset_sigchld();
    work()
}

/// Answers a command line that names nothing to run: prints clap's text
/// (`--help`, `--version`, usage errors). A usage error of a run that asked for
/// JSON also gets a document; help and version stay text.
///
/// # Arguments
///
/// * `error` - What clap returned instead of matches.
///
/// # Returns
///
/// clap's exit code (0 or 2), or see [`with_document`].
fn finish_unparsed(error: &clap::Error) -> ExitCode {
    if error.use_stderr() && asks_for_json(std::env::args_os()) {
        return with_document(None, || {
            let text = error.render().to_string();
            Err(CommandError::report(
                ErrorCode::Usage,
                SiteState::Unchanged,
                text.trim_end(),
            ))
        });
    }
    let _ = error.print(); // Nobody reads: same exit code, as everywhere.
    u8::try_from(error.exit_code()).map_or(ExitCode::FAILURE, ExitCode::from)
}

/// Runs the parsed command and reports its end ([`finish`]).
///
/// # Arguments
///
/// * `matches` - The parsed command line.
fn run(matches: &clap::ArgMatches) -> ExitCode {
    // Not reached: without a subcommand clap returns its help as an error.
    let Some((command, args)) = matches.subcommand() else {
        return ExitCode::SUCCESS;
    };
    let json = cli::args::json_requested(args);
    finish(command, json, || run_command(command, args))
}

/// Calls `run` and reports its end: with `json` the document, else only the
/// exit code (its text is already printed).
///
/// # Arguments
///
/// * `command` - Subcommand.
/// * `json` - `--json` was given.
/// * `run` - Does the work. May panic.
fn finish(command: &str, json: bool, run: impl FnOnce() -> Outcome) -> ExitCode {
    if json {
        return with_document(Some(command), run);
    }
    ExitCode::from(exit_code(&guarded(Some(command), run)))
}

/// Calls `run` with stdout reserved, then writes the document of its outcome.
///
/// # Arguments
///
/// * `command` - Subcommand; `None` when the command line did not parse.
/// * `run` - Does the work; whatever it prints goes to stderr. May panic.
///
/// # Returns
///
/// The exit code (3 if the document cannot be written); 1 without calling
/// `run` if stdout cannot be reserved.
fn with_document(command: Option<&str>, run: impl FnOnce() -> Outcome) -> ExitCode {
    match StdoutGuard::take() {
        Ok(stdout) => {
            let outcome = guarded(command, run);
            stdout.finish(command, &with_warnings(outcome, diag::take()))
        }
        Err(e) => {
            err!("✗ Cannot reserve stdout for the JSON result: {e}. Nothing was changed.");
            ExitCode::FAILURE
        }
    }
}

/// Checks for root, then runs `command`, all but `list` under the host lock. It
/// is free again when this returns: a slow reader of the document blocks nobody.
///
/// # Arguments
///
/// * `command` - Name of the subcommand.
/// * `args` - Its matches.
///
/// # Errors
///
/// Why the command was refused or failed.
fn run_command(command: &str, args: &clap::ArgMatches) -> Outcome {
    require_elevated_privileges()?;
    match command {
        "list" => list_sites(), // Changes nothing, so it needs no lock.
        // They lock after checks of their own.
        "spawn" => run_spawn(args),
        "update" => run_update(args),
        "migrate-acme" => run_migrate_acme(args),
        _ => with_host_lock(command, args, || run_locked(command, args)),
    }
}

/// Runs a command that checks nothing before it has the host lock.
///
/// # Arguments
///
/// See [`run_command`].
///
/// # Errors
///
/// See [`run_command`].
fn run_locked(command: &str, args: &clap::ArgMatches) -> Outcome {
    match command {
        "delete" => delete_site(site_name(args), args.get_flag("force")),
        "deactivate" => deactivate_site(site_name(args)),
        "activate" => activate_site(site_name(args)),
        _ => Ok(CommandOutput::default()), // clap accepts no other name.
    }
}

/// Checks what `spawn` needs besides root, then runs it.
///
/// # Arguments
///
/// * `args` - The matches of `spawn`.
///
/// # Errors
///
/// The first check that failed, or see [`with_host_lock`], [`spawn_site`] and
/// [`cli::spawn::Spawned::report`].
fn run_spawn(args: &clap::ArgMatches) -> Outcome {
    let ssl = args.get_flag("ssl");
    if ssl {
        require_acme_sh()?;
    }
    let install_wp = !args.get_flag("no-wp");
    // Invariant: clap validated `--php` and supplies DEFAULT_PHP_VERSION when absent.
    let php = *args.get_one::<PhpVersion>("php").unwrap();
    let (wordpress, setup) = require_config_inputs(install_wp, requested_setup(args)?)?;
    let spawned = with_host_lock("spawn", args, || {
        spawn_site(site_name(args), ssl, wordpress, php, setup)
    })?;
    // Without the lock: it touches nothing of the site, and may block on a
    // slow reader.
    spawned.report(cli::args::json_requested(args))
}

/// Checks what `update` needs besides root, then runs it.
///
/// # Arguments
///
/// * `args` - The matches of `update`.
///
/// # Errors
///
/// The first check that failed, or see [`with_host_lock`] and [`update_site`].
fn run_update(args: &clap::ArgMatches) -> Outcome {
    let ssl = args.get_flag("ssl");
    if ssl {
        require_acme_sh()?;
    }
    let php = args.get_one::<PhpVersion>("php").copied();
    let (wordpress, setup) = require_config_inputs(args.get_flag("wp"), requested_setup(args)?)?;
    let login = LoginOutput::for_run(cli::args::json_requested(args));
    let setup = setup.map(|profile| SetupRequest { profile, login });
    with_host_lock("update", args, || {
        update_site(site_name(args), wordpress, ssl, php, setup)
    })
}

/// Checks what `migrate-acme` needs besides root, then runs it.
///
/// # Arguments
///
/// * `args` - The matches of `migrate-acme`.
///
/// # Errors
///
/// See [`require_acme_sh`], [`with_host_lock`] and [`migrate_acme`].
fn run_migrate_acme(args: &clap::ArgMatches) -> Outcome {
    require_acme_sh()?;
    with_host_lock("migrate-acme", args, || {
        migrate_acme(optional_site_name(args))
    })
}

/// Checks if the program is running with elevated privileges (root or sudo).
///
/// This function verifies that the current process has the necessary administrative
/// privileges to perform system-level operations. If not running with proper privileges,
/// it displays a detailed error message explaining what operations require elevation
/// and how to run the command correctly.
///
/// # Errors
///
/// `not_root`, after printing the message.
///
/// # Why Privileges Are Required
///
/// The e2e-site-spawner needs elevated privileges to:
/// - Create and modify files in `/etc/nginx/` (nginx configurations)
/// - Create directories in `/var/www/` (web content)
/// - Reload system services (nginx)
/// - Create and manage MySQL databases
/// - Set file ownership and permissions
///
/// # Platform Support
///
/// - **Unix/Linux**: Uses `libc::geteuid()` to check effective user ID
/// - **Other platforms**: Displays a warning and denies access
///
/// # Example
///
/// ```no_run
/// // At the start of any privileged operation
/// require_elevated_privileges()?;
/// // Code here only runs if user has proper privileges
/// ```
fn require_elevated_privileges() -> Result<(), CommandError> {
    if is_running_as_root() {
        return Ok(());
    }
    print_privilege_error();
    // Not from the printed text: that is a banner.
    let message = "This command must run as root (use sudo)";
    Err(CommandError::new(
        ErrorCode::NotRoot,
        SiteState::Unchanged,
        message,
    ))
}

/// Ensures `acme.sh` is available before any SSL operation is attempted.
///
/// SSL issuance and installation are delegated to `acme.sh`, which must be
/// installed **as root**: on root's `PATH`, or at
/// [`constants::ACME_SH_FALLBACK_PATH`] (the official installer's location,
/// used only if root-owned and not group/world-writable; see
/// [`utils::acme_bin`]). Checking up front keeps the failure fast and
/// actionable instead of surfacing deep inside
/// [`crate::utils::ssl::generate_ssl`].
///
/// # Errors
///
/// `acme_unavailable` unless `acme.sh --version` succeeds, after printing the
/// cause and installation guidance to stderr.
///
/// # Used By
///
/// `spawn --ssl`, `update --ssl` and `migrate-acme`, so the prerequisite is enforced
/// consistently for every command that needs a certificate or its registration.
fn require_acme_sh() -> Result<(), CommandError> {
    check_acme_sh().map_err(|reason| acme_sh_refusal(&reason))
}

/// Prints and returns the refusal for an unusable acme.sh.
///
/// # Arguments
///
/// * `reason` - Why [`check_acme_sh`] failed.
fn acme_sh_refusal(reason: &str) -> CommandError {
    CommandError::refusal(ErrorCode::AcmeUnavailable, &acme_sh_missing_lines(reason))
}

/// Runs the resolved `acme.sh --version` (see [`utils::acme_bin::acme_command`])
/// within [`constants::ACME_LOCAL_TIMEOUT`].
///
/// # Errors
///
/// Why acme.sh is unusable: not found, untrusted fallback, failed to start,
/// timed out, or a non-zero exit.
fn check_acme_sh() -> Result<(), String> {
    let output = utils::ssl::run_acme(&["--version"], constants::ACME_LOCAL_TIMEOUT)
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!("`acme.sh --version` failed ({})", output.status))
}

/// Error report for an unusable acme.sh (pure).
///
/// # Arguments
///
/// * `reason` - Why [`check_acme_sh`] failed.
///
/// # Returns
///
/// The cause, where e2sp looks for acme.sh, and where to get it.
fn acme_sh_missing_lines(reason: &str) -> Vec<String> {
    vec![
        format!(
            "✗ 'acme.sh' is not usable by root: {reason}. SSL generation requires 'acme.sh' installed as root."
        ),
        format!(
            "  e2sp runs the first 'acme.sh' on root's PATH, else {} (the official installer's location; it must be root-owned and not group/world-writable).",
            constants::ACME_SH_FALLBACK_PATH
        ),
        String::new(),
        "Install it as root from https://github.com/acmesh-official/acme.sh".to_string(),
    ]
}

/// Ensures the WP-CLI phar is installed and safe to run before `--setup`.
///
/// Mirrors [`require_acme_sh`]: the phar at [`WP_CLI_PATH`] and its two
/// parent directories must be root-owned and not group/world-writable
/// ([`check_phar`]), because root hands it to `www-data`'s PHP. Never
/// installs it (D1). Called after the privilege gate, so non-root users get
/// the privilege message first.
///
/// # Errors
///
/// `wp_cli_unavailable`, after printing the reason and how to fix it
/// ([`wp_cli_missing_lines`]).
fn require_wp_cli() -> Result<(), CommandError> {
    check_phar(Path::new(WP_CLI_PATH)).map_err(|e| wp_cli_refusal(&e))
}

/// Prints and returns the refusal for a missing/unsafe WP-CLI phar.
///
/// # Arguments
///
/// * `error` - Why [`check_phar`] refused [`WP_CLI_PATH`].
fn wp_cli_refusal(error: &WpCliError) -> CommandError {
    CommandError::refusal(ErrorCode::WpCliUnavailable, &wp_cli_missing_lines(error))
}

/// Error report for a missing/unsafe WP-CLI phar (pure).
///
/// # Arguments
///
/// * `error` - Why [`check_phar`] refused [`WP_CLI_PATH`].
///
/// # Returns
///
/// The cause, then how to fix it ([`wp_cli_fix_lines`]).
fn wp_cli_missing_lines(error: &WpCliError) -> Vec<String> {
    let fix = wp_cli_fix_lines(error);
    let mut lines = vec![format!("✗ WP-CLI is required for --setup: {error}")];
    if !fix.is_empty() {
        lines.push(String::new());
        lines.extend(fix);
    }
    lines
}

/// The fix for a refused phar (pure). For an unsafe parent directory the
/// phar itself is fine: a wrong owner/mode gets the `chown`/`chmod` that
/// fixes it, a symlink or non-directory a note that it must be a real
/// directory (`chown`/`chmod` would follow a symlink), and a directory that
/// could not be inspected no fix (the error says why). Any other error gets
/// the install commands ([`wp_cli_install_commands`]).
///
/// # Arguments
///
/// * `error` - Why [`check_phar`] refused [`WP_CLI_PATH`].
fn wp_cli_fix_lines(error: &WpCliError) -> Vec<String> {
    let (title, commands) = match error {
        WpCliError::InsecureParent { dir, fault, .. } => match fault {
            ParentFault::OwnerOrMode => (
                format!(
                    "Make {} root-owned and not group/world-writable:",
                    dir.display()
                ),
                vec![format!(
                    "sudo chown root:root {0} && sudo chmod go-w {0}",
                    dir.display()
                )],
            ),
            ParentFault::NotADirectory => (
                format!(
                    "{} must be a real directory (not a symlink), root-owned and not group/world-writable.",
                    dir.display()
                ),
                Vec::new(),
            ),
            ParentFault::Uninspectable => return Vec::new(),
        },
        _ => (
            format!("Install it (official phar) at {WP_CLI_PATH}:"),
            wp_cli_install_commands(),
        ),
    };
    std::iter::once(title)
        .chain(commands.iter().map(|c| format!("  {c}")))
        .collect()
}

/// Official WP-CLI phar install commands
/// (<https://make.wordpress.org/cli/handbook/guides/installing/>) targeting
/// [`WP_CLI_PATH`], plus the ownership/mode [`check_phar`] requires (pure).
/// Printed, never executed.
fn wp_cli_install_commands() -> Vec<String> {
    vec![
        "curl -O https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"
            .to_string(),
        "php wp-cli.phar --info".to_string(),
        "chmod +x wp-cli.phar".to_string(),
        format!("sudo mv wp-cli.phar {WP_CLI_PATH}"),
        format!("sudo chown root:root {WP_CLI_PATH} && sudo chmod 755 {WP_CLI_PATH}"),
    ]
}

/// Name of the setup profile requested by `--profile`, or
/// [`DEFAULT_SETUP_PROFILE`] (clap already validated the name).
fn selected_profile_name(matches: &clap::ArgMatches) -> &str {
    matches
        .get_one::<String>("profile")
        .map_or(DEFAULT_SETUP_PROFILE, String::as_str)
}

/// The `--setup` profile name when `--setup` was given, after checking WP-CLI.
///
/// # Errors
///
/// See [`require_wp_cli`]; never without `--setup`.
fn requested_setup(matches: &clap::ArgMatches) -> Result<Option<&str>, CommandError> {
    if !matches.get_flag("setup") {
        return Ok(None);
    }
    require_wp_cli()?;
    Ok(Some(selected_profile_name(matches)))
}

/// Loads [`E2SP_CONFIG_PATH`] once, only when the run installs WordPress
/// (`install_wp`) or sets it up (`setup`), before anything is mutated.
///
/// # Returns
///
/// The archive URL (`Some` iff `install_wp`: the configured mirror or
/// wordpress.org) and the named setup profile (`Some` iff `setup`).
///
/// # Errors
///
/// See [`require_config`] and [`require_setup_profile`].
fn require_config_inputs(
    install_wp: bool,
    setup: Option<&str>,
) -> Result<(Option<DownloadUrl>, Option<NamedProfile>), CommandError> {
    if !install_wp && setup.is_none() {
        return Ok((None, None));
    }
    let config = require_config()?;
    let wordpress = install_wp.then(|| config.download_url());
    let profile = setup
        .map(|name| require_setup_profile(config, name))
        .transpose()?;
    Ok((wordpress, profile))
}

/// Loads and trusts [`E2SP_CONFIG_PATH`] (missing → defaults).
///
/// # Errors
///
/// [`config_error_code`], after printing [`config_error_lines`] (never a value
/// from the file).
fn require_config() -> Result<LoadedConfig, CommandError> {
    load_config(Path::new(E2SP_CONFIG_PATH))
        .map_err(|e| config_refusal(&e, &config_error_lines(&e)))
}

/// Prints and returns the refusal for a [`ConfigError`].
///
/// # Arguments
///
/// * `error` - Picks the code ([`config_error_code`]).
/// * `lines` - The complete message.
fn config_refusal(error: &ConfigError, lines: &[String]) -> CommandError {
    CommandError::refusal(config_error_code(error), lines)
}

/// The stable code of a [`ConfigError`] (pure): `config_invalid` if the file is
/// at fault, `profile_invalid` if only the requested profile is missing.
fn config_error_code(error: &ConfigError) -> ErrorCode {
    match error {
        ConfigError::Insecure(_)
        | ConfigError::Unreadable(_)
        | ConfigError::Parse(_)
        | ConfigError::InvalidProfileNames(_) => ErrorCode::ConfigInvalid,
        ConfigError::UnknownProfile { .. } | ConfigError::NoConfigFile { .. } => {
            ErrorCode::ProfileInvalid
        }
    }
}

/// Error report for a config file that cannot be used (pure).
///
/// # Arguments
///
/// * `error` - Why loading failed.
///
/// # Returns
///
/// The cause, why this run needed the file, plus the expected
/// ownership/mode for [`ConfigError::Insecure`].
fn config_error_lines(error: &ConfigError) -> Vec<String> {
    let mut lines = vec![
        format!("✗ Cannot use {E2SP_CONFIG_PATH}: {error}"),
        "  Every WordPress install (spawn without --no-wp, update --wp) and --setup reads it \
         ([wordpress] download_url, setup profiles). Nothing was changed: fix the file and re-run."
            .to_string(),
    ];
    if matches!(error, ConfigError::Insecure(_)) {
        lines.push(format!(
            "  Expected: {E2SP_CONFIG_PATH} a regular file owned by root:root with mode 0600 \
             (0644 is allowed only without passwords, non-empty options or download_url); \
             /etc/e2sp and /etc owned by root, not group/world-writable."
        ));
    }
    lines
}

/// Selects setup profile `name` from the loaded `config` (built-ins for
/// `default` when the file is missing), before anything is mutated.
///
/// # Errors
///
/// [`config_error_code`], after printing the reason (never a value from the
/// file).
fn require_setup_profile(config: LoadedConfig, name: &str) -> Result<NamedProfile, CommandError> {
    let profile = config
        .into_profile(name)
        .map_err(|e| config_refusal(&e, &setup_profile_error_lines(name, &e)))?;
    Ok(NamedProfile {
        name: name.to_string(),
        profile,
    })
}

/// Error report for a setup profile that could not be loaded (pure).
///
/// # Arguments
///
/// * `name` - Requested profile name.
/// * `error` - Why loading failed.
///
/// # Returns
///
/// The cause (an unknown or invalid profile name; file-level errors are
/// reported by [`config_error_lines`]).
fn setup_profile_error_lines(name: &str, error: &ConfigError) -> Vec<String> {
    vec![format!(
        "✗ Cannot load setup profile '{name}' from {E2SP_CONFIG_PATH}: {error}"
    )]
}

/// Checks if the current process is running as root (UID 0).
///
/// Determines whether the process has root privileges by checking the
/// effective user ID (euid) of the current process.
///
/// # Returns
///
/// * `true` - If the effective user ID is 0 (root)
/// * `false` - If not running as root or on non-Unix systems
///
/// # Platform Behavior
///
/// ## Unix/Linux Systems
/// Uses the POSIX `geteuid()` system call to retrieve the effective user ID.
/// Root is always UID 0 on Unix-like systems.
///
/// ## Non-Unix Systems
/// Returns `false` with a warning message, as privilege checking is
/// platform-specific and not implemented for non-Unix systems.
///
/// # Safety
///
/// Uses `unsafe` to call the C library function `libc::geteuid()`.
/// This is safe because:
/// - `geteuid()` is guaranteed not to fail
/// - It only reads the process's euid, causing no side effects
/// - The function is thread-safe
///
/// # Example
///
/// ```no_run
/// if is_running_as_root() {
///     println!("Running with root privileges");
/// } else {
///     println!("Not running as root");
/// }
/// ```
///
/// # See Also
///
/// - [`libc::geteuid`](https://docs.rs/libc/latest/libc/fn.geteuid.html)
/// - [geteuid(2) man page](https://man7.org/linux/man-pages/man2/geteuid.2.html)
fn is_running_as_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(not(unix))]
    {
        // For non-Unix systems, you might want to implement a different check
        // or just return false with a warning
        err!("Warning: Cannot check for root privileges on non-Unix systems");
        false
    }
}

/// Prints a beautiful, informative error message about missing privileges.
///
/// Displays a comprehensive, color-formatted error message that explains:
/// - Why elevated privileges are required
/// - What operations need administrative access
/// - How to run the command with proper privileges
/// - Links to relevant documentation
///
/// # Visual Design
///
/// The message uses:
/// - Color coding for different sections (red for errors, yellow for warnings)
/// - Unicode box-drawing characters for visual structure
/// - Emoji indicators for better visibility
/// - Bold text for important information
///
/// # Message Sections
///
/// 1. **Header**: Eye-catching warning about privilege requirements
/// 2. **Explanation**: List of operations requiring privileges
/// 3. **Solution**: Shows exact command to run with sudo
/// 4. **Alternative**: Instructions for root user
/// 5. **Resources**: Links to documentation
///
/// # Dynamic Content
///
/// The function reconstructs the original command line with
/// [`display_command_line`] and displays it with `sudo` prepended, making it
/// easy for users to copy and run the correct command.
///
/// # Example Output
///
/// ```text
/// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
///                ⚠️  ELEVATED PRIVILEGES REQUIRED  ⚠️
/// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
///
/// This command requires administrative privileges to:
///
///   • Create/modify files in system directories (/etc/nginx, /var/www)
///   • Manage Nginx configuration and reload the service
///   • Create MySQL/MariaDB databases and manage permissions
///   • Set proper file ownership and permissions
///
/// Please run this command with sudo:
///
///   $ sudo e2e-site-spawner spawn example.com --ssl
/// ```
fn print_privilege_error() {
    use colored::*;

    out!();
    out!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bright_red()
    );
    out!(
        "{}",
        "                    ⚠️  ELEVATED PRIVILEGES REQUIRED  ⚠️"
            .bright_red()
            .bold()
    );
    out!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bright_red()
    );
    out!();
    out!(
        "{}",
        "This command requires administrative privileges to:".bright_yellow()
    );
    out!();
    out!(
        "  {}  Create/modify files in system directories (/etc/nginx, /var/www)",
        "•".bright_cyan()
    );
    out!(
        "  {}  Manage Nginx configuration and reload the service",
        "•".bright_cyan()
    );
    out!(
        "  {}  Create MySQL/MariaDB databases and manage permissions",
        "•".bright_cyan()
    );
    out!(
        "  {}  Set proper file ownership and permissions",
        "•".bright_cyan()
    );
    out!();
    out!(
        "{}",
        "─────────────────────────────────────────────────────────────".bright_black()
    );
    out!();
    out!(
        "{} ",
        "Please run this command with sudo:".bright_white().bold()
    );
    out!();

    // Get the current command line arguments to show the exact command
    let command = display_command_line(std::env::args_os());

    out!(
        "  {} {}",
        "$ sudo".bright_green().bold(),
        command.bright_white()
    );
    out!();

    out!(
        "{} ",
        "Or, if you're using the root user:".italic().bright_black()
    );
    out!();
    out!("  {} {}", "$".bright_green().bold(), command.bright_white());
    out!();
    out!(
        "{}",
        "─────────────────────────────────────────────────────────────".bright_black()
    );
    out!();
    out!("{}", "📚 Learn more:".bright_blue().bold());
    out!("   • https://linux.die.net/man/8/sudo");
    out!("   • https://docs.nginx.com/nginx/admin-guide/");
    out!();
}

/// Joins the program path and arguments with spaces, for display only.
///
/// Takes `OsString`s because `std::env::args()` panics on a non-UTF-8 value;
/// invalid bytes are shown as `U+FFFD`.
///
/// # Arguments
///
/// * `args` - The command line, normally `std::env::args_os()`.
fn display_command_line(args: impl IntoIterator<Item = std::ffi::OsString>) -> String {
    args.into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Turns [`panic_helper`] on; its value is the run to do.
    const PANIC_HELPER_ENV: &str = "E2SP_TEST_PANIC_HELPER";

    /// Not a test by itself: the process [`panicking_run`] starts, because the
    /// hook and the reserved stdout belong to the whole process.
    #[test]
    #[expect(clippy::exit, reason = "the exit code of the run is what is tested")]
    fn panic_helper() {
        let Ok(run) = std::env::var(PANIC_HELPER_ENV) else {
            return;
        };
        let bug = || -> Outcome {
            out!("working");
            panic!("{}", ["hidden", "s3cr3t"].join(" "))
        };
        let thread_bug = || -> Outcome {
            let bug = || panic!("constant message");
            let thread = std::thread::Builder::new().name("helper".into());
            assert!(thread.spawn(bug).unwrap().join().is_err());
            Ok(CommandOutput::default())
        };
        let library_bug = || -> Outcome {
            let text = ["hidden", "s3cr3t"].join(" ");
            out!("{}", text.split_at(99).0);
            Ok(CommandOutput::default())
        };
        let code = start(|| match run.as_str() {
            "json" => finish("spawn", true, bug),
            "json-thread" => finish("spawn", true, thread_bug),
            "library" => finish("spawn", false, library_bug),
            _ => finish("spawn", false, bug),
        });
        let code = (0..=u8::MAX).find(|&n| ExitCode::from(n) == code);
        std::process::exit(code.unwrap().into());
    }

    /// Runs [`panic_helper`]: `(exit code, stdout without libtest's text,
    /// stderr)`.
    fn panicking_run(run: &str, backtrace: &str) -> (Option<i32>, String, String) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["tests::panic_helper", "--exact", "--nocapture"])
            .arg("--test-threads=1")
            .env(PANIC_HELPER_ENV, run)
            .env("RUST_BACKTRACE", backtrace)
            .env_remove("RUST_LIB_BACKTRACE")
            .output()
            .unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        let stdout = text(out.stdout);
        let own = stdout.split_once("running 1 test\n").unwrap().1;
        (out.status.code(), own.to_string(), text(out.stderr))
    }

    /// A bug in the middle of a run: exit 1 instead of 101, a document that
    /// does not claim that nothing changed, and no panic text anywhere.
    #[test]
    fn a_panic_ends_as_an_internal_error() {
        let place = "✗ Internal error at src/main.rs:";
        let stopped = "✗ e2sp stopped because of an internal error.";
        for backtrace in ["0", "1"] {
            let (code, stdout, stderr) = panicking_run("json", backtrace);
            assert_eq!(code, Some(1), "{stderr}");
            let json = &stdout[stdout.find('{').unwrap()..];
            let document: serde_json::Value = serde_json::from_str(json).unwrap();
            assert_eq!(document["ok"], false);
            assert_eq!(document["result"], serde_json::Value::Null);
            assert_eq!(document["error"]["code"], "internal_error");
            assert_eq!(document["error"]["state"], "partial");
            assert!(stderr.starts_with("working\n✗ Internal"), "{stderr}");
            assert!(stderr.contains(place) && stderr.contains(stopped));
            assert!(!format!("{stdout}{stderr}").contains("s3cr3t"), "{stderr}");
            assert_eq!(stderr.contains("panic_guard::guarded"), backtrace == "1");
        }
        let (code, stdout, stderr) = panicking_run("human", "0");
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stdout.ends_with("working\n"), "{stdout}");
        assert!(stderr.contains(place) && stderr.contains(stopped));
        assert!(!stderr.contains("s3cr3t"), "{stderr}");
    }

    /// A panic inside std names the e2sp function that caused it.
    #[test]
    fn a_panic_outside_e2sp_names_its_caller() {
        let (code, _, stderr) = panicking_run("library", "0");
        assert_eq!(code, Some(1), "{stderr}");
        let line = stderr.lines().next().unwrap();
        assert!(
            line.contains(", called from e2sp::tests::panic_helper"),
            "{line}"
        );
        assert!(!stderr.contains("s3cr3t"), "{stderr}");
        let (_, _, own) = panicking_run("human", "0");
        assert!(!own.contains("called from"), "{own}");
    }

    /// Whoever started the thread handles its end: the run goes on.
    #[test]
    fn a_panic_in_a_helper_thread_does_not_end_the_run() {
        let (code, stdout, stderr) = panicking_run("json-thread", "0");
        assert_eq!(code, Some(0), "{stderr}");
        assert!(stdout.contains(r#""ok":true"#), "{stdout}");
        assert!(stderr.starts_with("✗ Internal error at "), "{stderr}");
        assert!(stderr.ends_with("thread 'helper'): constant message\n"));
    }

    #[test]
    fn display_command_line_joins_args_and_replaces_invalid_utf8() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let args = [
            OsString::from_vec(b"/opt/\xff/e2sp".to_vec()),
            "list".into(),
            "caf\u{e9}".into(),
        ];
        assert_eq!(
            display_command_line(args),
            "/opt/\u{fffd}/e2sp list caf\u{e9}"
        );
        assert_eq!(display_command_line([]), "");
    }

    #[test]
    fn acme_sh_missing_lines_name_cause_and_fallback() {
        let lines = acme_sh_missing_lines("refusing to run /x: it is a symbolic link");
        assert_eq!(lines.len(), 4);
        assert!(
            lines[0].starts_with(
                "✗ 'acme.sh' is not usable by root: refusing to run /x: it is a symbolic link."
            ),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains(constants::ACME_SH_FALLBACK_PATH),
            "{}",
            lines[1]
        );
        assert!(lines[3].contains("github.com/acmesh-official/acme.sh"));
    }

    #[test]
    fn wp_cli_install_commands_target_wp_cli_path() {
        let cmds = wp_cli_install_commands();
        assert_eq!(cmds.len(), 5);
        assert_eq!(cmds[3], format!("sudo mv wp-cli.phar {WP_CLI_PATH}"));
        assert_eq!(
            cmds[4],
            format!("sudo chown root:root {WP_CLI_PATH} && sudo chmod 755 {WP_CLI_PATH}")
        );
    }

    #[test]
    fn wp_cli_missing_lines_show_cause_then_commands() {
        let error = WpCliError::Insecure("/usr/local/bin/wp is group/world-writable".to_string());
        let lines = wp_cli_missing_lines(&error);
        assert_eq!(
            lines[0],
            format!("✗ WP-CLI is required for --setup: {error}")
        );
        assert_eq!(lines[1], "");
        assert_eq!(
            lines[2],
            format!("Install it (official phar) at {WP_CLI_PATH}:")
        );
        let indented: Vec<String> = wp_cli_install_commands()
            .iter()
            .map(|c| format!("  {c}"))
            .collect();
        assert_eq!(lines[3..], indented[..]);
    }

    #[test]
    fn wp_cli_missing_lines_fix_an_unsafe_parent_dir_not_the_phar() {
        let error = WpCliError::InsecureParent {
            dir: Path::new("/usr/local").to_path_buf(),
            fault: ParentFault::OwnerOrMode,
            message: "WP-CLI phar /usr/local/bin/wp: directory /usr/local must not be group/world-writable (mode 2775)".into(),
        };
        assert_eq!(
            wp_cli_missing_lines(&error),
            vec![
                format!("✗ WP-CLI is required for --setup: {error}"),
                String::new(),
                "Make /usr/local root-owned and not group/world-writable:".to_string(),
                "  sudo chown root:root /usr/local && sudo chmod go-w /usr/local".to_string(),
            ]
        );
        assert!(
            error
                .to_string()
                .starts_with("refusing unsafe path: WP-CLI phar")
        );
    }

    /// An [`WpCliError::InsecureParent`] for `/usr/local` with `fault`.
    fn parent_error(fault: ParentFault) -> WpCliError {
        WpCliError::InsecureParent {
            dir: Path::new("/usr/local").to_path_buf(),
            fault,
            message: "WP-CLI phar /usr/local/bin/wp: directory /usr/local …".into(),
        }
    }

    #[test]
    fn wp_cli_fix_lines_never_suggest_chmod_for_a_symlinked_parent() {
        let error = parent_error(ParentFault::NotADirectory);
        assert_eq!(
            wp_cli_missing_lines(&error),
            vec![
                format!("✗ WP-CLI is required for --setup: {error}"),
                String::new(),
                "/usr/local must be a real directory (not a symlink), root-owned and not group/world-writable."
                    .to_string(),
            ]
        );
    }

    #[test]
    fn wp_cli_fix_lines_give_no_fix_for_an_uninspectable_parent() {
        let error = parent_error(ParentFault::Uninspectable);
        assert!(wp_cli_fix_lines(&error).is_empty());
        assert_eq!(
            wp_cli_missing_lines(&error),
            vec![format!("✗ WP-CLI is required for --setup: {error}")]
        );
    }

    #[test]
    fn setup_profile_error_lines_name_profile_path_and_cause() {
        let error = ConfigError::NoConfigFile { name: "qa".into() };
        assert_eq!(
            setup_profile_error_lines("qa", &error),
            vec![format!(
                "✗ Cannot load setup profile 'qa' from {E2SP_CONFIG_PATH}: {error}"
            )]
        );
    }

    #[test]
    fn require_setup_profile_returns_the_profile_or_profile_invalid() {
        let named = require_setup_profile(LoadedConfig::default(), DEFAULT_SETUP_PROFILE);
        assert_eq!(named.expect("built in").name, DEFAULT_SETUP_PROFILE);

        let error = ConfigError::NoConfigFile { name: "qa".into() };
        let expected = CommandError::refusal(
            ErrorCode::ProfileInvalid,
            &setup_profile_error_lines("qa", &error),
        );
        let refused = require_setup_profile(LoadedConfig::default(), "qa");
        assert_eq!(refused.expect_err("no config file"), expected);
    }

    #[test]
    fn unusable_programs_have_their_own_codes() {
        assert_eq!(acme_sh_refusal("x").code(), ErrorCode::AcmeUnavailable);
        let error = WpCliError::NotFound("x".into());
        assert_eq!(wp_cli_refusal(&error).code(), ErrorCode::WpCliUnavailable);
    }

    #[test]
    fn config_refusal_tells_the_file_from_the_requested_profile() {
        for error in [
            ConfigError::Insecure("x".into()),
            ConfigError::Unreadable("x".into()),
            ConfigError::Parse("x".into()),
            ConfigError::InvalidProfileNames(vec!["B".into()]),
        ] {
            let refusal = config_refusal(&error, &["x".to_string()]);
            assert_eq!(refusal.code(), ErrorCode::ConfigInvalid);
        }
        let unknown = ConfigError::UnknownProfile {
            name: "qa".into(),
            available: vec!["default".into()],
        };
        let no_file = ConfigError::NoConfigFile { name: "qa".into() };
        for error in [unknown, no_file] {
            let refusal = config_refusal(&error, &["x".to_string()]);
            assert_eq!(refusal.code(), ErrorCode::ProfileInvalid);
        }
    }

    /// Without the flags neither WP-CLI nor the config file is looked at.
    #[test]
    fn nothing_is_required_without_its_flag() {
        let matches = cli::args::build_cli()
            .try_get_matches_from(["e2sp", "spawn", "a.test", "--no-wp"])
            .expect("parses");
        let (_, args) = matches.subcommand().expect("spawn");
        assert_eq!(requested_setup(args), Ok(None));
        let inputs = require_config_inputs(false, None).expect("nothing to load");
        assert!(inputs.0.is_none() && inputs.1.is_none());
    }

    #[test]
    fn config_error_lines_say_why_the_file_was_read_and_hint_only_when_insecure() {
        let insecure = ConfigError::Insecure("x is a symbolic link".into());
        let lines = config_error_lines(&insecure);
        assert_eq!(
            lines[0],
            format!("✗ Cannot use {E2SP_CONFIG_PATH}: {insecure}")
        );
        assert!(lines[1].contains("update --wp"), "{}", lines[1]);
        assert!(lines[1].contains("download_url"), "{}", lines[1]);
        assert!(lines[1].contains("Nothing was changed"), "{}", lines[1]);
        assert_eq!(lines.len(), 3);
        assert!(
            lines[2].contains("root:root with mode 0600"),
            "{}",
            lines[2]
        );
        assert!(lines[2].contains("download_url"), "{}", lines[2]);
        let parse = ConfigError::Parse("line 1, column 1: x".into());
        assert_eq!(config_error_lines(&parse).len(), 2);
    }
}
