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

mod cli;
pub mod constants;
pub mod nginx;
/// Root-test gates shared with `tests/integration_tests.rs` (one copy).
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;
pub mod utils;
use crate::constants::{DEFAULT_SETUP_PROFILE, E2SP_CONFIG_PATH, WP_CLI_PATH};
use crate::utils::php::PhpVersion;
use crate::utils::setup_config::{ConfigError, load_profile};
use crate::utils::setup_profile::NamedProfile;
use crate::utils::wp_cli::{WpCliError, check_phar};
use cli::commands::{
    activate_site, deactivate_site, delete_site, list_sites, spawn_site, update_site,
};
use colored::*;
use std::path::Path;
use std::process;

/// Main entry point for the e2e-site-spawner application.
///
/// Parses command-line arguments and dispatches to the appropriate command handler.
/// All commands require elevated privileges and will exit with an error if not
/// running as root or with sudo.
///
/// # Command Flow
///
/// 1. Parse command-line arguments using clap
/// 2. Check for required privileges (root/sudo)
/// 3. Validate prerequisites (acme.sh for `--ssl`, WP-CLI for `--setup`)
///    and load the `--setup` profile from [`E2SP_CONFIG_PATH`]
/// 4. Execute the requested command
/// 5. Exit with appropriate status code
///
/// # Commands
///
/// - `spawn` - Creates a new WordPress site with Nginx configuration
/// - `delete` - Removes a site and all associated resources
/// - `deactivate` - Disables a site without removing files
/// - `activate` - Re-enables a previously deactivated site
/// - `update` - Switches the PHP-FPM version, adds WordPress and/or SSL to an existing site,
///   and/or finishes its WordPress install (`--setup`)
/// - `list` - Lists all configured sites and their status
///
/// # Exit Codes
///
/// - `0` - Successful execution
/// - `1` - Error during execution (missing privileges, failed operations, etc.)
fn main() {
    let matches = cli::args::get_matches();

    // Placeholder for command execution logic
    if let Some(matches) = matches.subcommand_matches("spawn") {
        // Check for root/sudo privileges before executing
        require_elevated_privileges();

        let site_name = matches.get_one::<String>("site_name").unwrap();
        let ssl = matches.get_flag("ssl");
        if ssl {
            require_acme_sh();
        }
        let no_wp = matches.get_flag("no-wp");
        // Invariant: clap validated `--php` and supplies DEFAULT_PHP_VERSION when absent.
        let php = *matches.get_one::<PhpVersion>("php").unwrap();
        let setup = matches.get_flag("setup").then(|| {
            require_wp_cli();
            require_setup_profile(selected_profile_name(matches))
        });
        spawn_site(site_name, ssl, no_wp, php, setup);
    } else if let Some(matches) = matches.subcommand_matches("delete") {
        // Check for root/sudo privileges before executing
        require_elevated_privileges();

        let site_name = matches.get_one::<String>("site_name").unwrap();
        delete_site(site_name, matches.get_flag("force"));
    } else if let Some(matches) = matches.subcommand_matches("deactivate") {
        require_elevated_privileges();

        let site_name = matches.get_one::<String>("site_name").unwrap();
        deactivate_site(site_name);
    } else if let Some(matches) = matches.subcommand_matches("activate") {
        require_elevated_privileges();

        let site_name = matches.get_one::<String>("site_name").unwrap();
        activate_site(site_name);
    } else if let Some(matches) = matches.subcommand_matches("update") {
        // Check for root/sudo privileges before executing
        require_elevated_privileges();

        let site_name = matches.get_one::<String>("site_name").unwrap();
        let wp = matches.get_flag("wp");
        let ssl = matches.get_flag("ssl");
        if ssl {
            require_acme_sh();
        }
        let php = matches.get_one::<PhpVersion>("php").copied();
        let setup = matches.get_flag("setup").then(|| {
            require_wp_cli();
            require_setup_profile(selected_profile_name(matches))
        });
        update_site(site_name, wp, ssl, php, setup);
    } else if matches.subcommand_matches("list").is_some() {
        require_elevated_privileges();

        // List sites
        list_sites();
    }
}

/// Checks if the program is running with elevated privileges (root or sudo).
///
/// This function verifies that the current process has the necessary administrative
/// privileges to perform system-level operations. If not running with proper privileges,
/// it displays a detailed error message explaining what operations require elevation
/// and how to run the command correctly, then exits the program.
///
/// # Behavior
///
/// - If running as root (UID 0): Continues execution normally
/// - If not running as root: Prints error message and exits with code 1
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
/// require_elevated_privileges();
/// // Code here only runs if user has proper privileges
/// ```
fn require_elevated_privileges() {
    if !is_running_as_root() {
        print_privilege_error();
        process::exit(1);
    }
}

/// Ensures `acme.sh` is available before any SSL operation is attempted.
///
/// SSL issuance and installation are delegated to `acme.sh`, which must be
/// installed **as root** and reachable on `PATH` for `sudo`. Checking up front
/// keeps the failure fast and actionable instead of surfacing deep inside
/// [`crate::utils::ssl::generate_ssl`].
///
/// # Behavior
///
/// - If `acme.sh` responds to `--version`: returns normally.
/// - Otherwise: prints installation guidance and exits with code 1.
///
/// # Used By
///
/// Both `spawn --ssl` and `update --ssl`, so the prerequisite is enforced
/// consistently for every command that can request a certificate.
fn require_acme_sh() {
    if check_if_acme_sh_installed() {
        return;
    }

    println!(
        "{} 'acme.sh' is not installed or not available for root / sudo. SSL generation requires 'acme.sh' to be installed as root. (Make sure to create symlink as well: 'sudo ln -sf \"/root/acme.sh\" /usr/local/bin/acme.sh')",
        "❌".bright_yellow()
    );
    println!();
    println!(
        "{}  You can install it manually from https://github.com/acmesh-official/acme.sh",
        "ℹ️".bright_blue()
    );
    process::exit(1);
}

/// Ensures the WP-CLI phar is installed and safe to run before `--setup`.
///
/// Mirrors [`require_acme_sh`]: the phar at [`WP_CLI_PATH`] must be a regular
/// root-owned file that is not group/world-writable ([`check_phar`]), because
/// root hands it to `www-data`'s PHP. Never installs it (D1). Called after
/// the privilege gate, so non-root users get the privilege message first.
///
/// # Behavior
///
/// Returns if the phar passes; otherwise prints the reason and the official
/// install commands, then exits with code 1.
fn require_wp_cli() {
    let Err(e) = check_phar(Path::new(WP_CLI_PATH)) else {
        return;
    };
    wp_cli_missing_lines(&e)
        .iter()
        .for_each(|line| eprintln!("{line}"));
    process::exit(1);
}

/// Error report for a missing/unsafe WP-CLI phar (pure).
///
/// # Arguments
///
/// * `error` - Why [`check_phar`] refused [`WP_CLI_PATH`].
///
/// # Returns
///
/// The cause, then the install commands (see [`wp_cli_install_commands`]).
fn wp_cli_missing_lines(error: &WpCliError) -> Vec<String> {
    let mut lines = vec![
        format!("✗ WP-CLI is required for --setup: {error}"),
        String::new(),
        format!("Install it (official phar) at {WP_CLI_PATH}:"),
    ];
    lines.extend(wp_cli_install_commands().iter().map(|c| format!("  {c}")));
    lines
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

/// Loads setup profile `name` from [`E2SP_CONFIG_PATH`] (built-ins for
/// `default` when the file is missing), before anything is mutated.
///
/// # Behavior
///
/// Returns the named profile; on any [`ConfigError`] prints the reason
/// (never a value from the file) plus a fix hint, then exits with code 1.
fn require_setup_profile(name: &str) -> NamedProfile {
    match load_profile(Path::new(E2SP_CONFIG_PATH), name) {
        Ok(profile) => NamedProfile {
            name: name.to_string(),
            profile,
        },
        Err(e) => {
            setup_profile_error_lines(name, &e)
                .iter()
                .for_each(|line| eprintln!("{line}"));
            process::exit(1);
        }
    }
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
/// The cause, plus the expected ownership/mode for [`ConfigError::Insecure`].
fn setup_profile_error_lines(name: &str, error: &ConfigError) -> Vec<String> {
    let mut lines = vec![format!(
        "✗ Cannot load setup profile '{name}' from {E2SP_CONFIG_PATH}: {error}"
    )];
    if matches!(error, ConfigError::Insecure(_)) {
        lines.push(format!(
            "  Expected: {E2SP_CONFIG_PATH} a regular file owned by root:root with mode 0600 \
             (0644 is allowed only without admin_password); /etc/e2sp and /etc owned by root, \
             not group/world-writable."
        ));
    }
    lines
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
        eprintln!("Warning: Cannot check for root privileges on non-Unix systems");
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
/// The function reconstructs the original command line from `std::env::args()`
/// and displays it with `sudo` prepended, making it easy for users to copy
/// and run the correct command.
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

    println!();
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bright_red()
    );
    println!(
        "{}",
        "                    ⚠️  ELEVATED PRIVILEGES REQUIRED  ⚠️"
            .bright_red()
            .bold()
    );
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".bright_red()
    );
    println!();
    println!(
        "{}",
        "This command requires administrative privileges to:".bright_yellow()
    );
    println!();
    println!(
        "  {}  Create/modify files in system directories (/etc/nginx, /var/www)",
        "•".bright_cyan()
    );
    println!(
        "  {}  Manage Nginx configuration and reload the service",
        "•".bright_cyan()
    );
    println!(
        "  {}  Create MySQL/MariaDB databases and manage permissions",
        "•".bright_cyan()
    );
    println!(
        "  {}  Set proper file ownership and permissions",
        "•".bright_cyan()
    );
    println!();
    println!(
        "{}",
        "─────────────────────────────────────────────────────────────".bright_black()
    );
    println!();
    println!(
        "{} ",
        "Please run this command with sudo:".bright_white().bold()
    );
    println!();

    // Get the current command line arguments to show the exact command
    let args: Vec<String> = std::env::args().collect();
    let command = args.join(" ");

    println!(
        "  {} {}",
        "$ sudo".bright_green().bold(),
        command.bright_white()
    );
    println!();

    println!(
        "{} ",
        "Or, if you're using the root user:".italic().bright_black()
    );
    println!();
    println!("  {} {}", "$".bright_green().bold(), command.bright_white());
    println!();
    println!(
        "{}",
        "─────────────────────────────────────────────────────────────".bright_black()
    );
    println!();
    println!("{}", "📚 Learn more:".bright_blue().bold());
    println!("   • https://linux.die.net/man/8/sudo");
    println!("   • https://docs.nginx.com/nginx/admin-guide/");
    println!();
}

/// Checks if acme.sh is installed on the system.
///
/// Verifies the presence of acme.sh by attempting to run `acme.sh --version`.
/// This tool is required for SSL certificate generation through Let's Encrypt.
///
/// # Returns
///
/// * `true` - If acme.sh is installed and responds to version query
/// * `false` - If acme.sh is not found or fails to execute
///
/// # How It Works
///
/// Executes `acme.sh --version` as a subprocess and checks if:
/// 1. The command can be found and executed
/// 2. The command exits with success status (0)
///
/// # Use Cases
///
/// Called before SSL certificate generation to ensure the required tooling
/// is available. If not installed, the user is prompted to install it.
///
/// # Example
///
/// ```no_run
/// if check_if_acme_sh_installed() {
///     // Proceed with SSL certificate generation
///     generate_ssl(&config)?;
/// } else {
///     println!("Please install acme.sh first");
///     println!("Visit: https://github.com/acmesh-official/acme.sh");
/// }
/// ```
///
/// # Note
///
/// This function assumes acme.sh is in the system's PATH. If installed
/// in a non-standard location, it may return false even if present.
fn check_if_acme_sh_installed() -> bool {
    use std::process::Command;

    match Command::new("acme.sh").arg("--version").output() {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

/// Attempts to automatically install acme.sh from the official repository.
///
/// Downloads and installs acme.sh using the official installation script
/// from <https://get.acme.sh>. This provides automated SSL certificate
/// management through Let's Encrypt.
///
/// # Returns
///
/// * `Ok(())` - If acme.sh was successfully installed
/// * `Err(String)` - If installation failed, with error details
///
/// # Installation Process
///
/// 1. Downloads the installation script from <https://get.acme.sh>
/// 2. Executes the script with shell
/// 3. Installs acme.sh to `~/.acme.sh/`
/// 4. Sets up automatic renewal cron job
///
/// # Prerequisites
///
/// - `curl` must be installed
/// - Internet connection required
/// - Write access to home directory
///
/// # Security Considerations
///
/// ⚠️ **Warning**: This function downloads and executes a script from the internet.
/// Ensure you trust the source (<https://get.acme.sh>) before running.
///
/// # Example
///
/// ```no_run
/// match try_acme_sh_installation() {
///     Ok(()) => println!("acme.sh installed successfully"),
///     Err(e) => eprintln!("Installation failed: {}", e),
/// }
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - `curl` is not installed
/// - Network connection fails
/// - Installation script fails
/// - Insufficient permissions to install
///
/// # Note
///
/// This function is currently marked as `#[allow(dead_code)]` as it's not
/// actively used in the main flow. Consider enabling it for automated setup
/// or removing if manual installation is preferred.
///
/// # Alternative Installation
///
/// For manual installation, users can run:
/// ```bash
/// curl https://get.acme.sh | sh -s email=my@example.com
/// ```
#[allow(dead_code)]
fn try_acme_sh_installation() -> Result<(), String> {
    use std::process::Command;

    println!("{} Attempting to install acme.sh...", "🔄".bright_blue());

    let install_output = Command::new("curl")
        .args(["https://get.acme.sh", "|", "sh"])
        .output()
        .map_err(|e| format!("Failed to execute curl command: {}", e))?;

    if !install_output.status.success() {
        let stderr = String::from_utf8_lossy(&install_output.stderr);
        let stdout = String::from_utf8_lossy(&install_output.stdout);

        return Err(format!(
            "Failed to install acme.sh:\n\
            Error output:\n{}{}",
            stdout, stderr
        ));
    }

    println!("{} acme.sh installed successfully!", "✓".bright_green());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn setup_profile_error_lines_add_a_fix_hint_only_when_insecure() {
        let insecure = ConfigError::Insecure("x is a symbolic link".into());
        let lines = setup_profile_error_lines("default", &insecure);
        assert_eq!(lines.len(), 2);
        assert!(
            lines[1].contains("root:root with mode 0600"),
            "{}",
            lines[1]
        );
        let parse = ConfigError::Parse("line 1, column 1: x".into());
        assert_eq!(setup_profile_error_lines("default", &parse).len(), 1);
    }
}
