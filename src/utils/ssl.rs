//! SSL/TLS certificate management utilities.
//!
//! This module provides functionality for generating and installing SSL certificates
//! using acme.sh and Let's Encrypt. It handles certificate issuance, installation,
//! and provides user-friendly warnings and confirmations for SSL operations.
//!
//! # Features
//!
//! - Let's Encrypt certificate generation via acme.sh
//! - Automatic certificate installation to nginx directories
//! - Auto-renewal configuration through acme.sh cron
//! - User warnings and confirmations for DNS requirements
//! - Colored terminal output for better user experience
//!
//! # Requirements
//!
//! - acme.sh must be installed on the system
//! - Domain must be pointing to the server
//! - Port 80 must be accessible for domain validation
//! - Proper permissions for certificate directories
//!
//! Every acme.sh run is bounded ([`crate::utils::ssl::run_acme`]):
//! [`crate::constants::ACME_ISSUE_TIMEOUT`] for `--issue`,
//! [`crate::constants::ACME_LOCAL_TIMEOUT`] for the rest. A run that
//! outlives its limit is killed with everything it started and fails like
//! any other acme.sh error, so callers roll back as usual.

use crate::cli::outcome::WarningCode;
use crate::constants::{
    ACME_CHALLENGE_ROOT, ACME_CONFIG_HOME, ACME_ISSUE_TIMEOUT, ACME_LOCAL_TIMEOUT,
    ACME_SH_FALLBACK_PATH, NGINX_TIMEOUT,
};
use crate::nginx;
use crate::utils::acme_bin::{AcmeBinary, acme_binary, acme_command};
use crate::utils::acme_conf;
use crate::utils::acme_dir::{AcmeDir, EarlierRegistrations, KeyType};
use crate::utils::bounded_process::{self, Input};
use crate::utils::diag::{self, error_line};
use crate::utils::fs_atomic::rename_noreplace;
use crate::utils::sites::get_sudo_user;
use crate::utils::term::out;
use crate::utils::untrusted::quoted_block;
use colored::*;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

/// File name acme.sh gives to the issued full chain inside a certificate
/// directory (`CERT_FULLCHAIN_PATH` in acme.sh).
const ACME_FULLCHAIN_FILE: &str = "fullchain.cer";

/// Minimum validity a stored certificate must have left to be installed as-is.
///
/// Installing a certificate that is already expired — or expires within hours —
/// leaves the site serving HTTPS that every browser rejects, so such a
/// certificate is re-issued instead of reused.
const MIN_CERTIFICATE_VALIDITY_SECS: u64 = 24 * 60 * 60;

/// What acme.sh currently holds for a given certificate name (domain).
///
/// Classifying this up front is what makes a retry after a failed issuance work:
///
/// - `acme.sh --issue` aborts with `Domain key exists, do you want to overwrite
///   it?` when it finds the domain key left behind by an interrupted attempt,
///   without ever contacting Let's Encrypt.
/// - `acme.sh --install-cert` only checks that the certificate *directory*
///   exists, then copies `fullchain.cer` unconditionally — failing with a bare
///   `cat: …/fullchain.cer: No such file or directory` when no certificate was
///   ever issued.
///
/// Deciding from the files acme.sh actually wrote — instead of pattern-matching
/// its log output — lets the caller pick the right invocation and refuse to
/// install a certificate that does not exist.
///
/// Ordered by use: [`most_useful`] compares a domain's two directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AcmeCertificateState {
    /// acme.sh has no certificate directory for this name: nothing was attempted yet.
    Absent,
    /// A certificate directory exists but holds no usable certificate, because a
    /// previous issuance failed or was interrupted before the certificate was
    /// downloaded — or a refused re-issue replaced the key, so that the older
    /// certificate no longer matches it — or the certificate is fine but the domain is no longer
    /// registered (`<domain>.conf` missing) and its registration cannot be
    /// restored (see [`AcmeCertificateState::Restorable`]).
    ///
    /// The unregistered case must be re-issued too: `--install-cert` alone
    /// would recreate a bare `<domain>.conf` without `Le_Webroot`/`Le_API`,
    /// and every later renewal would fail (`issue ""`) until the certificate
    /// expires.
    Incomplete,
    /// A certificate exists but is expired, or expires within
    /// [`MIN_CERTIFICATE_VALIDITY_SECS`], so it must not be installed as-is.
    Expired,
    /// A usable certificate and key whose registration was removed
    /// (`acme.sh --remove`: `<domain>.conf` renamed to `<domain>.conf.removed`,
    /// by `delete` or an e2sp rollback), for this domain and a webroot of e2sp's
    /// ([`removed_registration_matches`]).
    ///
    /// Renaming the conf back restores a renewable registration without a new
    /// issuance: QA hosts re-spawn the same names, and Let's Encrypt allows
    /// only 5 duplicate certificates per week.
    Restorable,
    /// A usable certificate and its private key are present, ready to install.
    Ready,
}

impl AcmeCertificateState {
    /// Explains why issuance has to be forced in this state, for both the
    /// operator-facing notice and the `--force` decision.
    ///
    /// acme.sh refuses to overwrite an existing domain key, and skips renewal
    /// before the renewal window, unless `--force` is passed — so any leftover
    /// state has to be overwritten explicitly.
    ///
    /// # Returns
    ///
    /// * `Some(&str)` - Issuance must be forced, with the reason to display
    /// * `None` - Nothing to overwrite ([`AcmeCertificateState::Absent`]) or
    ///   nothing to issue ([`AcmeCertificateState::Ready`],
    ///   [`AcmeCertificateState::Restorable`])
    fn forced_issuance_reason(self) -> Option<&'static str> {
        match self {
            Self::Incomplete => Some(
                "Incomplete or unregistered certificate from a previous attempt found, re-issuing",
            ),
            Self::Expired => Some("Stored certificate has expired, re-issuing"),
            Self::Absent | Self::Restorable | Self::Ready => None,
        }
    }
}

/// Generates SSL certificates for a site using acme.sh.
///
/// This function performs two main operations:
/// 1. Issues a new SSL certificate using Let's Encrypt
/// 2. Installs the certificate in the appropriate nginx directories
///
/// # Arguments
///
/// * `nginx_config` - The nginx configuration containing site details and paths
/// * `webroot` - Where acme.sh puts the HTTP-01 token of a new certificate, and
///   of its renewals: [`ACME_CHALLENGE_ROOT`], except in tests. The site's config
///   must serve it, now and later, and the directory must exist
///   ([`crate::utils::challenge_dir::ensure_challenge_dir`]). A reused registration
///   keeps its own.
///
/// # Returns
///
/// * `Ok(())` - If SSL certificates were generated and installed successfully
/// * `Err(String)` - If SSL generation failed at any step
///
/// # Process Flow
///
/// 1. **Validation**: Ensures SSL root directory is configured
/// 2. **Certificate Issuance**: `ensure_certificate_issued` requests the
///    certificate from Let's Encrypt using the HTTP-01 challenge, reusing or
///    replacing whatever acme.sh already holds for the domain
/// 3. **Certificate Installation**: `install_certificate` copies the key and full
///    chain to the nginx SSL directory and registers auto-renewal
/// 4. **Nginx Reload**: Triggered by acme.sh's reload command once the files are in place
///
/// # Retrying a Failed Attempt
///
/// A failed issuance (an unpointed domain being the usual cause) leaves a domain
/// key and renewal configuration behind in acme.sh. Re-running this function is
/// safe: leftover state is detected and overwritten, and a certificate is only
/// installed once acme.sh has actually produced one.
///
/// # Requirements
///
/// - acme.sh must be installed on the system
/// - The domain must be pointing to this server's IP address
/// - The webroot directory must exist and be accessible
/// - SSL root directory must be configured in nginx_config
/// - Port 80 must be open for Let's Encrypt validation
///
/// # Error Handling
///
/// The function provides detailed error messages for common issues:
/// - Domain verification failures with troubleshooting steps
/// - Missing acme.sh installation instructions
/// - Permission issues with directories
/// - Issuance that completed without producing a certificate
///
/// # Auto-Renewal
///
/// Certificates installed through this function are automatically added to
/// acme.sh's renewal cron job, ensuring they are renewed before expiration
/// (typically every 60 days, with certificates valid for 90 days).
///
/// # Example
///
/// ```ignore
/// let config = NginxConfig::new(
///     "example.com".to_string(),
///     "/var/www/html".to_string(),
///     "/etc/nginx/conf.d".to_string(),
///     true  // SSL enabled
/// );
///
/// match generate_ssl(&config, ACME_CHALLENGE_ROOT) {
///     Ok(()) => println!("SSL certificates installed successfully"),
///     Err(e) => eprintln!("SSL generation failed: {}", e),
/// }
/// ```
///
/// # Certificate Paths
///
/// After successful installation, certificates are located at:
/// - Private Key: `{ssl_root}/privkey.pem`
/// - Full Chain: `{ssl_root}/fullchain.pem`
///
/// # Security Notes
///
/// - Certificates are issued by Let's Encrypt (trusted CA)
/// - Private keys are stored with restricted permissions
/// - Uses ACME protocol for secure certificate issuance
/// - Supports both RSA and ECDSA key types (configured in acme.sh)
pub fn generate_ssl(
    nginx_config: &nginx::config::NginxConfig,
    webroot: &str,
) -> Result<(), String> {
    // Validate SSL root is configured
    let ssl_root = nginx_config.ssl_root.as_ref().ok_or_else(|| {
        "SSL root path is not configured. Cannot generate SSL certificates.".to_string()
    })?;

    let site_name = &nginx_config.site_name;

    out!(
        "\n{} Generating SSL certificate for '{}'",
        "🔐".bright_blue(),
        site_name.bright_white()
    );
    out!("{}", "─".repeat(60).bright_black());

    let dir = ensure_certificate_issued(site_name, &nginx_config.root, webroot)?;
    install_certificate(&dir, ssl_root)?;
    print_generation_summary(site_name, ssl_root);

    Ok(())
}

/// Makes sure acme.sh holds a usable certificate for `site_name`, issuing one
/// when needed.
///
/// This is step 1 of [`generate_ssl`]. It inspects what acme.sh has on disk and
/// issues accordingly, then verifies the outcome so the install step can never
/// run against a certificate that does not exist:
///
/// | State | Action |
/// |-------|--------|
/// | [`AcmeCertificateState::Ready`] | Issuance is skipped, the existing certificate is reused |
/// | [`AcmeCertificateState::Restorable`] | The removed registration is restored, then as `Ready` |
/// | [`AcmeCertificateState::Absent`] | `acme.sh --issue` |
/// | [`AcmeCertificateState::Incomplete`] / [`AcmeCertificateState::Expired`] | `acme.sh --issue --force`, to overwrite the leftover state |
///
/// The state is that of the more useful of the domain's two directories. Which of
/// them `--issue` writes to depends on the release of acme.sh, so both are looked
/// at again afterwards.
///
/// # Arguments
///
/// * `site_name` - Domain the certificate is issued for
/// * `site_root` - The site directory
/// * `webroot` - See [`generate_ssl`]
///
/// # Returns
///
/// * `Ok(AcmeDir)` - Where acme.sh now holds a usable certificate for the domain
/// * `Err(String)` - acme.sh could not be executed, or finished without
///   producing a certificate (typically a failed domain validation)
fn ensure_certificate_issued(
    site_name: &str,
    site_root: &str,
    webroot: &str,
) -> Result<AcmeDir, String> {
    out!(
        "  {} Requesting certificate from Let's Encrypt...",
        "1.".bright_cyan()
    );

    let dirs = acme_dirs(site_name)?;
    let (state, dir) = most_useful(&dirs, site_root);
    if state == AcmeCertificateState::Ready {
        out!(
            "  {} Valid certificate already issued by acme.sh, skipping issuance",
            "ℹ️".bright_yellow()
        );
        return Ok(dir.clone());
    }
    if state == AcmeCertificateState::Restorable {
        restore_acme_registration(dir)?;
        out!(
            "  {} Valid certificate found, restored its acme.sh registration, skipping issuance",
            "ℹ️".bright_yellow()
        );
        return Ok(dir.clone());
    }

    let force_reason = state.forced_issuance_reason();
    if let Some(reason) = force_reason {
        out!("  {} {}", "ℹ️".bright_yellow(), reason);
    }

    let old_chains = full_chains(&dirs);
    let acme_output = run_acme_issue(site_name, webroot, force_reason.is_some())?;

    // acme.sh exits non-zero for benign reasons too, so its status alone cannot
    // tell issuance apart from a no-op. Only the certificate it wrote can. Neither
    // directory was ready before, so the one that is now is the one it wrote. But a
    // refused run registers the domain, too, which can make an old one ready.
    let (state, dir) = most_useful(&dirs, site_root);
    if state != AcmeCertificateState::Ready || full_chains(&dirs) == old_chains {
        return Err(describe_issuance_failure(site_name, webroot, &acme_output));
    }

    out!("  {} Certificate issued successfully", "✓".bright_green());
    Ok(dir.clone())
}

/// The full chains in a domain's directories; `None` for one that cannot be read.
fn full_chains(dirs: &[AcmeDir; 2]) -> [Option<Vec<u8>>; 2] {
    dirs.each_ref()
        .map(|dir| fs::read(dir.path.join(ACME_FULLCHAIN_FILE)).ok())
}

/// Installs the issued certificate into the site's nginx SSL directory.
///
/// This is step 2 of [`generate_ssl`]. Besides copying the key and full chain,
/// `acme.sh --install-cert` registers the paths and the reload command in the
/// certificate's renewal configuration, which is what keeps auto-renewal working.
///
/// # Arguments
///
/// * `dir` - acme.sh's directory with the certificate
/// * `ssl_root` - Nginx SSL directory for the site, e.g. `/etc/nginx/ssl/example.com`
///
/// # Returns
///
/// * `Ok(())` - Certificate installed and nginx reloaded by acme.sh
/// * `Err(String)` - acme.sh could not be executed, or the installation failed
fn install_certificate(dir: &AcmeDir, ssl_root: &str) -> Result<(), String> {
    out!(
        "  {} Installing certificate to nginx directories...",
        "2.".bright_cyan()
    );

    let (privkey_path, fullchain_path) = nginx_certificate_paths(ssl_root);
    let reloadcmd = format!(
        "sudo systemctl reload nginx && chown -R {}:root {}",
        get_sudo_user(),
        ssl_root
    );

    let mut args = dir.args("--install-cert");
    args.extend([
        "--key-file",
        &privkey_path,
        "--fullchain-file",
        &fullchain_path,
        "--reloadcmd",
        &reloadcmd,
        "--server",
        "letsencrypt",
    ]);
    let install_output = run_acme(&args, ACME_LOCAL_TIMEOUT).map_err(acme_execution_error)?;

    if !install_output.status.success() {
        return Err(format!(
            "Failed to install SSL certificate:\n\
            • Check if the SSL directory {} exists\n\
            • Ensure proper permissions to write to {}\n\
            • Verify nginx service is running\n\n\
            Error output:{}",
            ssl_root,
            ssl_root,
            quoted_block(&combined_output(&install_output))
        ));
    }

    Ok(())
}

/// Prints the certificate summary shown after a successful generation.
///
/// # Arguments
///
/// * `site_name` - Domain the certificate was issued for
/// * `ssl_root` - Nginx SSL directory holding the installed certificate
fn print_generation_summary(site_name: &str, ssl_root: &str) {
    let (privkey_path, fullchain_path) = nginx_certificate_paths(ssl_root);

    out!("{}", "─".repeat(60).bright_black());
    out!(
        "{} SSL certificate generated and installed successfully!",
        "🎉".bright_green()
    );
    out!();
    out!("{} Certificate details:", "📋".bright_blue());
    out!("  • Domain: {}", site_name.bright_white());
    out!("  • Private key: {}", privkey_path.bright_white());
    out!("  • Certificate: {}", fullchain_path.bright_white());
    out!(
        "  • Auto-renewal: {}",
        "Enabled via acme.sh cron".bright_green()
    );
}

/// Returns the `(private key, full chain)` paths nginx reads for a site.
///
/// These are the destinations acme.sh installs to and the paths embedded in the
/// generated HTTPS server block.
///
/// # Arguments
///
/// * `ssl_root` - Nginx SSL directory for the site
///
/// # Returns
///
/// A tuple of `({ssl_root}/privkey.pem, {ssl_root}/fullchain.pem)`.
fn nginx_certificate_paths(ssl_root: &str) -> (String, String) {
    (
        format!("{}/privkey.pem", ssl_root),
        format!("{}/fullchain.pem", ssl_root),
    )
}

/// Runs `acme.sh --issue` for a domain (within [`ACME_ISSUE_TIMEOUT`]) and
/// returns its combined output.
///
/// A non-zero exit status is deliberately **not** treated as an error here:
/// acme.sh also exits non-zero when it simply declines to act, for instance when
/// an existing certificate is not yet due for renewal. Whether a certificate now
/// exists is decided by `most_useful`, which inspects what acme.sh
/// wrote rather than how it worded its log.
///
/// # Arguments
///
/// * `site_name` - Domain to issue the certificate for
/// * `webroot` - See [`generate_ssl`]
/// * `force` - Adds `--force`, required to overwrite the domain key and renewal
///   state left behind by an earlier attempt
///
/// # Returns
///
/// * `Ok(String)` - acme.sh's stdout followed by its stderr
/// * `Err(String)` - acme.sh could not be executed at all, or timed out (it
///   was killed; whatever it saved, e.g. the domain conf, is left for the
///   caller's rollback)
fn run_acme_issue(site_name: &str, webroot: &str, force: bool) -> Result<String, String> {
    issue_output(run_acme(
        &issue_args(site_name, webroot, force),
        ACME_ISSUE_TIMEOUT,
    ))
}

/// The `acme.sh --issue` argv after the program (pure); see [`run_acme_issue`].
fn issue_args<'a>(site_name: &'a str, webroot: &'a str, force: bool) -> Vec<&'a str> {
    let mut args = vec![
        "--issue",
        "-d",
        site_name,
        "--webroot",
        webroot,
        "--server",
        "letsencrypt",
    ];
    if force {
        args.push("--force");
    }
    args
}

/// Maps an `acme.sh --issue` run to [`run_acme_issue`]'s result (pure).
///
/// # Errors
///
/// [`acme_execution_error`] of a start failure or timeout.
fn issue_output(result: io::Result<Output>) -> Result<String, String> {
    let output = result.map_err(acme_execution_error)?;
    Ok(combined_output(&output))
}

/// stdout followed by stderr, as (raw) text (pure).
fn combined_output(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Runs the resolved acme.sh (see [`crate::utils::acme_bin::acme_command`])
/// with `args`, stdin `/dev/null`, within `limit` (see
/// [`crate::utils::bounded_process::run`]).
///
/// # Arguments
///
/// * `args` - Arguments after the program; the first names the run in
///   errors (`acme.sh <args[0]>`)
/// * `limit` - [`ACME_ISSUE_TIMEOUT`] or [`ACME_LOCAL_TIMEOUT`]
///
/// # Returns
///
/// The finished run, whatever its exit status.
///
/// # Errors
///
/// * [`io::ErrorKind::NotFound`] / [`io::ErrorKind::PermissionDenied`] when
///   acme.sh is missing or untrusted (from `acme_command`), or not found at
///   start
/// * [`io::ErrorKind::TimedOut`] when it outlived `limit` and was killed (the
///   message carries the output captured before the kill: acme.sh's log,
///   which these commands also print on failure; see [`run_acme_quiet`])
/// * Any other start, feed or read failure
pub fn run_acme(args: &[&str], limit: Duration) -> io::Result<Output> {
    let mut acme = acme_command()?;
    acme.args(args);
    run_acme_command(acme, args, limit, TimeoutOutput::Show)
}

/// [`run_acme`] whose timeout message never carries the captured output:
/// for `--info`, whose output is the domain conf (it may hold deploy-hook
/// `SAVED_*` credentials).
///
/// # Errors
///
/// See [`run_acme`].
fn run_acme_quiet(args: &[&str], limit: Duration) -> io::Result<Output> {
    let mut acme = acme_command()?;
    acme.args(args);
    run_acme_command(acme, args, limit, TimeoutOutput::Hide)
}

/// Whether a timeout message may show what acme.sh printed before the kill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeoutOutput {
    /// Show it: acme.sh's log, no secrets at its default log level.
    Show,
    /// Drop it ([`bounded_process::ProcError::without_output`]).
    Hide,
}

/// [`run_acme`] on a prepared `acme` command (args already added; tests add
/// env to drive the fake acme.sh), with the timeout output policy `output`.
///
/// # Errors
///
/// See [`run_acme`].
fn run_acme_command(
    acme: Command,
    args: &[&str],
    limit: Duration,
    output: TimeoutOutput,
) -> io::Result<Output> {
    let label = acme_run_label(args);
    bounded_process::run(&label, acme, Input::Null, limit).map_err(|e| match output {
        TimeoutOutput::Show => io::Error::from(e),
        TimeoutOutput::Hide => io::Error::from(e.without_output()),
    })
}

/// Names an acme.sh run in errors (pure): `acme.sh <first arg>`, e.g.
/// `acme.sh --issue` (never the domain or paths that follow).
fn acme_run_label(args: &[&str]) -> String {
    match args.first() {
        Some(command) => format!("acme.sh {command}"),
        None => "acme.sh".to_string(),
    }
}

/// Whether an `acme.sh --issue` output reports that the domain validation
/// failed (pure): refused by the CA, or, with the same wording, its result
/// could not be read (unknown status, failed poll).
///
/// The wording depends on the release: `Verify error` up to 3.0.7 (e.g.
/// `Invalid status, <d>:Verify error detail:…`), `Verification error` since
/// 3.0.8 (e.g. `<d>: Invalid status. Verification error details: …`).
fn is_validation_failure(acme_output: &str) -> bool {
    ["Verify error", "Verification error"]
        .iter()
        .any(|wording| acme_output.contains(wording))
}

/// Builds the error reported when an issuance attempt produced no certificate.
///
/// A failed domain validation is by far the most common cause, so it gets the
/// full checklist; anything else falls back to acme.sh's own output.
///
/// # Arguments
///
/// * `site_name` - Domain that failed to be issued
/// * `webroot` - Where acme.sh put the token
/// * `acme_output` - Combined output of the `acme.sh --issue` run
///
/// # Returns
///
/// The user-facing error message.
fn describe_issuance_failure(site_name: &str, webroot: &str, acme_output: &str) -> String {
    if is_validation_failure(acme_output) {
        return format!(
            "Domain verification failed for '{}'.\n\
            Please ensure:\n\
            • The domain is pointing to this server's IP\n\
            • DNS has propagated (can take up to 48 hours)\n\
            • Port 80 is accessible from the internet\n\
            • The webroot path {} exists and is accessible\n\n\
            Error output:{}",
            site_name,
            webroot,
            quoted_block(acme_output)
        );
    }

    format!(
        "Failed to issue SSL certificate for '{}': \
        acme.sh finished without producing a certificate.\n\n\
        Error output:{}",
        site_name,
        quoted_block(acme_output)
    )
}

/// Which of a domain's directories is of most use, and its state.
///
/// Only a valid certificate counts, so one directory never hides that of the other.
/// Of two valid ones the one that this site can renew ([`renews_for_site`]) goes
/// first, as the renewals of the other may fail. One that is alone is used all the
/// same, as the CA limits new ones. Of two equal ones the RSA directory wins, as with
/// acme.sh itself.
///
/// # Arguments
///
/// * `dirs` - From [`acme_dirs`]
/// * `site_root` - The site directory (see [`removed_registration_matches`])
fn most_useful<'a>(dirs: &'a [AcmeDir; 2], site_root: &str) -> (AcmeCertificateState, &'a AcmeDir) {
    let state = |dir: &AcmeDir| match dir.path.is_dir() {
        true => classify_acme_cert_dir(&dir.path, &dir.site_name, site_root),
        false => AcmeCertificateState::Absent,
    };
    let rank = |dir: &AcmeDir| {
        let state = state(dir);
        (renews_for_site(state, dir, site_root), state)
    };
    let [rsa, ecc] = dirs;
    let (of_rsa, of_ecc) = (rank(rsa), rank(ecc));
    if of_ecc > of_rsa {
        (of_ecc.1, ecc)
    } else {
        (of_rsa.1, rsa)
    }
}

/// Whether `dir` has a valid certificate whose renewal looks for its token where
/// this site serves it ([`is_webroot_of_site`]).
///
/// # Arguments
///
/// * `state` - That of `dir`.
/// * `dir` - One of the domain's directories.
/// * `site_root` - The site directory.
fn renews_for_site(state: AcmeCertificateState, dir: &AcmeDir, site_root: &str) -> bool {
    match state {
        // Else it would not be restorable.
        AcmeCertificateState::Restorable => true,
        AcmeCertificateState::Ready => {
            acme_conf::read(&dir.conf()).is_ok_and(|conf| is_webroot_of_site(&conf, site_root))
        }
        _ => false,
    }
}

/// What [`classify_acme_cert_dir`] reads from a certificate directory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AcmeCertDirFacts {
    /// Both `fullchain.cer` and `<domain>.key` exist.
    has_cert_and_key: bool,
    /// The full chain expires within [`MIN_CERTIFICATE_VALIDITY_SECS`] (or is
    /// unreadable); only meaningful with `has_cert_and_key`.
    expiring: bool,
    /// The full chain is for that key ([`certificate_matches_key`]); only
    /// meaningful with `has_cert_and_key` and without `expiring`.
    matches_key: bool,
    /// `<domain>.conf` exists: acme.sh tracks the domain.
    registered: bool,
    /// Contents of `<domain>.conf.removed`, if it exists and is readable.
    removed_conf: Option<String>,
}

/// Classifies the acme.sh state stored in a certificate directory: reads the
/// [`AcmeCertDirFacts`], then decides with [`decide_cert_dir_state`].
///
/// # Arguments
///
/// * `cert_dir` - An existing acme.sh certificate directory
/// * `site_name` - Domain the directory belongs to, used to build file names
/// * `site_root` - The site directory (see [`AcmeCertificateState::Restorable`])
///
/// # Returns
///
/// Any state except [`AcmeCertificateState::Absent`], which is decided by
/// the caller.
fn classify_acme_cert_dir(
    cert_dir: &Path,
    site_name: &str,
    site_root: &str,
) -> AcmeCertificateState {
    let fullchain = cert_dir.join(ACME_FULLCHAIN_FILE);
    let key = cert_dir.join(format!("{}.key", site_name));
    let has_cert_and_key = fullchain.is_file() && key.is_file();
    // Only run openssl when there is a certificate to check.
    let expiring =
        has_cert_and_key && is_certificate_expiring(&fullchain, MIN_CERTIFICATE_VALIDITY_SECS);
    let facts = AcmeCertDirFacts {
        has_cert_and_key,
        expiring,
        matches_key: has_cert_and_key && !expiring && certificate_matches_key(&fullchain, &key),
        registered: cert_dir.join(format!("{}.conf", site_name)).is_file(),
        removed_conf: acme_conf::read(&cert_dir.join(format!("{}.conf.removed", site_name))).ok(),
    };
    decide_cert_dir_state(&facts, site_name, site_root)
}

/// Decides the [`AcmeCertificateState`] of a certificate directory.
///
/// Both the full chain and the domain key are required, because
/// `acme.sh --install-cert` copies both and fails on whichever is missing; and
/// Nginx refuses a pair that does not match. A
/// registration is required too, since without one acme.sh cannot renew:
/// either `<domain>.conf`, or a removed one this site can safely restore.
///
/// # Arguments
///
/// * `facts` - What the directory holds
/// * `site_name` - Domain being set up
/// * `site_root` - The site directory
///
/// # Returns
///
/// `Incomplete` without cert + key, `Expired` for an expiring certificate,
/// `Incomplete` if the key is another one, else
/// `Ready` when registered, `Restorable` when the removed registration
/// matches the site ([`removed_registration_matches`]), else `Incomplete`.
fn decide_cert_dir_state(
    facts: &AcmeCertDirFacts,
    site_name: &str,
    site_root: &str,
) -> AcmeCertificateState {
    if !facts.has_cert_and_key {
        return AcmeCertificateState::Incomplete;
    }
    if facts.expiring {
        return AcmeCertificateState::Expired;
    }
    if !facts.matches_key {
        return AcmeCertificateState::Incomplete;
    }
    if facts.registered {
        return AcmeCertificateState::Ready;
    }
    match &facts.removed_conf {
        Some(conf) if removed_registration_matches(conf, site_name, site_root) => {
            AcmeCertificateState::Restorable
        }
        _ => AcmeCertificateState::Incomplete,
    }
}

/// Whether a removed acme.sh domain conf can be restored for this site: it
/// must name exactly this domain (`Le_Domain`) and a webroot of this site
/// ([`is_webroot_of_site`]).
///
/// # Arguments
///
/// * `conf` - Contents of `<domain>.conf.removed`
/// * `site_name` - Domain being set up
/// * `site_root` - The site directory
///
/// # Returns
///
/// `true` only if both values parse ([`acme_conf::value`]) and match.
fn removed_registration_matches(conf: &str, site_name: &str, site_root: &str) -> bool {
    acme_conf::value(conf, "Le_Domain") == Some(site_name) && is_webroot_of_site(conf, site_root)
}

/// Whether the domain conf `conf` has, as `Le_Webroot`, one of the two directories
/// in which a config of e2sp's looks for tokens, however it is spelled: the site's own or
/// [`ACME_CHALLENGE_ROOT`]. Any other belongs to somebody else's setup (pure).
fn is_webroot_of_site(conf: &str, site_root: &str) -> bool {
    let is_served = |webroot| {
        [site_root, ACME_CHALLENGE_ROOT]
            .iter()
            .any(|dir| acme_conf::is_spelling_of(webroot, dir))
    };
    acme_conf::webroot(conf).is_some_and(is_served)
}

/// Restores a removed acme.sh registration: `<domain>.conf.removed` becomes
/// `<domain>.conf` again (undoing what `acme.sh --remove` did).
///
/// The rename is atomic and never overwrites a `<domain>.conf` that appeared
/// meanwhile ([`crate::utils::fs_atomic::rename_noreplace`]). Both names must
/// never end up as links to one inode: acme.sh's `--remove` then fails ("are the same file"), so
/// neither a rollback nor a later `delete` could unregister the domain.
///
/// # Arguments
///
/// * `dir` - acme.sh's directory with the removed registration
///
/// # Returns
///
/// * `Ok(())` - acme.sh tracks the domain again
/// * `Err(String)` - The conf could not be restored (nothing was changed)
fn restore_acme_registration(dir: &AcmeDir) -> Result<(), String> {
    rename_noreplace(&dir.removed_conf(), &dir.conf()).map_err(|e| {
        format!(
            "Failed to restore the acme.sh registration of '{}': {}",
            dir.site_name, e
        )
    })
}

/// acme.sh's directories for a domain, whether they exist or not.
///
/// acme.sh itself is asked (`acme.sh --info -d <domain>`), so a custom
/// `CERT_HOME`/`LE_CONFIG_HOME` is honoured. Which of the two it names does not
/// matter: both are in the same place.
///
/// # Errors
///
/// acme.sh could not be executed at all.
pub fn acme_dirs(site_name: &str) -> Result<[AcmeDir; 2], String> {
    let info = acme_info(site_name)?;
    Ok(dirs_from_info(
        &info,
        Path::new(ACME_CONFIG_HOME),
        site_name,
    ))
}

/// [`acme_dirs`] from the output of `--info`.
///
/// # Arguments
///
/// * `info_output` - Stdout of `acme.sh --info -d <domain>`
/// * `default_home` - The certificate home if that names none: releases older than
///   3.0.2 have no `--info`
/// * `site_name` - Domain (certificate name)
fn dirs_from_info(info_output: &str, default_home: &Path, site_name: &str) -> [AcmeDir; 2] {
    // <home>/<domain>[_ecc]/<domain>.conf
    let conf = parse_domain_conf_path(info_output);
    let home = conf.as_deref().and_then(|conf| conf.parent()?.parent());
    AcmeDir::both(home.unwrap_or(default_home), site_name)
}

/// Runs `acme.sh --info -d <domain>` and returns its stdout.
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to query
///
/// # Returns
///
/// * `Ok(String)` - acme.sh's stdout (its exit status is irrelevant: releases
///   without `--info` simply print no `DOMAIN_CONF=` line)
/// * `Err(String)` - acme.sh could not be executed at all
fn acme_info(site_name: &str) -> Result<String, String> {
    run_acme_info(site_name).map_err(acme_execution_error)
}

/// Runs `acme.sh --info -d <domain>`, keeping the spawn error's kind (see
/// [`acme_info`]).
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to query
fn run_acme_info(site_name: &str) -> io::Result<String> {
    let output = run_acme_quiet(&["--info", "-d", site_name], ACME_LOCAL_TIMEOUT)?;
    complete_info(&output.stdout)
}

/// The `--info` stdout as text, only if complete (pure): a missing
/// `DOMAIN_CONF=` line would read as "not registered".
///
/// # Errors
///
/// [`io::ErrorKind::InvalidData`] if it was truncated (never quoting it: it
/// may hold hook credentials).
fn complete_info(stdout: &[u8]) -> io::Result<String> {
    if bounded_process::is_truncated(stdout) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "acme.sh --info printed too much output to be read safely",
        ));
    }
    Ok(String::from_utf8_lossy(stdout).into_owned())
}

/// Maps an `acme.sh --info` run for checks that tolerate a host without a
/// usable acme.sh (it is only required for `--ssl`) (pure).
///
/// # Arguments
///
/// * `result` - The run's stdout, or the error spawning acme.sh
///
/// # Returns
///
/// * `Ok(stdout)` - acme.sh ran
/// * `Err(AcmeUnusable::Missing)` - `NotFound` when spawning it (resolved,
///   then gone)
/// * `Err(AcmeUnusable::Hung)` - It outlived [`ACME_LOCAL_TIMEOUT`] and was
///   killed, or its output was truncated ([`complete_info`])
/// * `Err(AcmeUnusable::Unstartable)` - Any other spawn error (e.g.
///   `ENOEXEC`, `EACCES`); the caller falls back to the on-disk check
fn info_or_unusable(result: io::Result<String>) -> Result<String, AcmeUnusable> {
    result.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => AcmeUnusable::Missing,
        io::ErrorKind::TimedOut | io::ErrorKind::InvalidData => AcmeUnusable::Hung(e.to_string()),
        _ => AcmeUnusable::Unstartable(e.to_string()),
    })
}

/// Extracts the `DOMAIN_CONF=` path from `acme.sh --info` output.
///
/// `acme.sh --info -d <domain>` prints the resolved `DOMAIN_CONF` path even when
/// that file does not exist yet, which makes it a reliable way to learn where
/// acme.sh keeps the domain's certificate material. It is not necessarily the
/// first line: acme.sh may print informational notices — such as its
/// ECC-certificate detection — to stdout beforehand, so every line is scanned.
///
/// # Arguments
///
/// * `info_output` - Stdout of `acme.sh --info -d <domain>`
///
/// # Returns
///
/// * `Some(PathBuf)` - The reported `<domain>.conf` path
/// * `None` - No `DOMAIN_CONF=` line, e.g. on acme.sh releases without `--info`
fn parse_domain_conf_path(info_output: &str) -> Option<PathBuf> {
    info_output
        .lines()
        .find_map(|line| line.trim().strip_prefix("DOMAIN_CONF="))
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// Whether a certificate expires within a look-ahead window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateExpiry {
    /// It expires within the window, or openssl could not parse it.
    Expiring,
    /// It is valid for longer.
    Valid,
    /// openssl could not start or did not finish in time (cause).
    Unknown(String),
}

/// Checks whether a certificate expires within the given look-ahead window.
///
/// Delegates to `openssl x509 -checkend`, which reads the leaf certificate of a
/// full-chain file and exits non-zero when it is expired, about to expire, or
/// unreadable.
///
/// # Arguments
///
/// * `cert_path` - Path to a PEM certificate or full chain
/// * `within_secs` - Look-ahead window in seconds
///
/// # Returns
///
/// The [`CertificateExpiry`]; [`CertificateExpiry::Unknown`] also when openssl
/// was killed after [`NGINX_TIMEOUT`].
pub fn certificate_expiry(cert_path: &Path, within_secs: u64) -> CertificateExpiry {
    let mut openssl = Command::new("openssl");
    openssl
        .args([
            "x509",
            "-checkend",
            &within_secs.to_string(),
            "-noout",
            "-in",
        ])
        .arg(cert_path);
    run_expiry_check(openssl, NGINX_TIMEOUT)
}

/// Runs the prepared `openssl x509 -checkend` (see [`certificate_expiry`])
/// within `limit` and interprets its exit status.
fn run_expiry_check(openssl: Command, limit: Duration) -> CertificateExpiry {
    match bounded_process::run("openssl x509", openssl, Input::Null, limit) {
        Ok(output) if output.status.success() => CertificateExpiry::Valid,
        Ok(_) => CertificateExpiry::Expiring,
        Err(error) => CertificateExpiry::Unknown(error.to_string()),
    }
}

/// Whether a certificate acme.sh holds must be replaced instead of installed:
/// [`certificate_expiry`] is [`CertificateExpiry::Expiring`].
///
/// An unknown expiry counts as valid: that avoids a needless re-issue, and
/// the install step still verifies what it copies. Code that promises a valid
/// certificate must use [`certificate_expiry`] instead.
///
/// # Arguments
///
/// * `cert_path` - Path to a PEM certificate or full chain
/// * `within_secs` - Look-ahead window in seconds
fn is_certificate_expiring(cert_path: &Path, within_secs: u64) -> bool {
    certificate_expiry(cert_path, within_secs) == CertificateExpiry::Expiring
}

/// Whether the certificate is for this private key, RSA or EC: only then can Nginx
/// load the pair. acme.sh replaces the key before the CA answers, so a refused
/// re-issue leaves the older certificate next to a new key.
///
/// openssl reads both files itself and gives out public keys only, so the private
/// key is in no argument, output or message.
///
/// # Arguments
///
/// * `cert_path` - Path to a PEM certificate or full chain (the first one counts)
/// * `key_path` - Path to the private key
///
/// # Returns
///
/// `false` also if openssl cannot read one of them, as Nginx could not either.
/// `true` if openssl could not run or finish: then nothing is known, and a
/// certificate that worked so far must not be issued again. acme.sh needs openssl,
/// too, so it cannot have issued one then, and `nginx -t` still checks the pair
/// before the site uses it.
fn certificate_matches_key(cert_path: &Path, key_path: &Path) -> bool {
    let read = |args: &[&str], path: &Path| {
        let mut openssl = Command::new("openssl");
        openssl.args(args).arg("-in").arg(path);
        public_key(openssl, NGINX_TIMEOUT)
    };
    let of_cert = read(&["x509", "-noout", "-pubkey"], cert_path);
    // The empty password: an encrypted key fails instead of asking the terminal.
    let of_key = read(&["pkey", "-pubout", "-passin", "pass:"], key_path);
    same_public_key(&of_cert, &of_key)
}

/// What openssl says about the public key of a file.
#[derive(Debug, PartialEq, Eq)]
enum PublicKey {
    /// The key, as PEM.
    Known(Vec<u8>),
    /// openssl cannot read the file.
    Unreadable,
    /// openssl could not start, or was killed.
    Unknown,
}

/// Runs the prepared `openssl` that prints a public key, within `limit`. Its error
/// output is dropped.
fn public_key(openssl: Command, limit: Duration) -> PublicKey {
    let Ok(output) = bounded_process::run("openssl", openssl, Input::Null, limit) else {
        return PublicKey::Unknown;
    };
    match output.status.code() {
        Some(0) => PublicKey::Known(output.stdout),
        Some(_) => PublicKey::Unreadable,
        // Ended by a signal: says nothing about the file.
        None => PublicKey::Unknown,
    }
}

/// See [`certificate_matches_key`] (pure).
fn same_public_key(of_cert: &PublicKey, of_key: &PublicKey) -> bool {
    match (of_cert, of_key) {
        (PublicKey::Unreadable, _) | (_, PublicKey::Unreadable) => false,
        (PublicKey::Unknown, _) | (_, PublicKey::Unknown) => true,
        (PublicKey::Known(cert), PublicKey::Known(key)) => cert == key,
    }
}

/// Builds the error reported when an acme.sh run failed before producing a
/// result.
///
/// # Arguments
///
/// * `error` - From [`run_acme`]
///
/// # Returns
///
/// For a timeout, its message (`acme.sh <command> timed out after N s and
/// was killed: <output>`), and for unusable output ([`complete_info`]) its
/// message; otherwise the start error plus where to get
/// acme.sh.
fn acme_execution_error(error: io::Error) -> String {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::InvalidData
    ) {
        return error.to_string();
    }
    format!(
        "Failed to execute acme.sh: {}. \
        Please ensure acme.sh is installed for root, on root's PATH or at {}: \
        https://github.com/acmesh-official/acme.sh",
        error, ACME_SH_FALLBACK_PATH
    )
}

/// Ends the renewals of one certificate (`acme.sh --remove`); its files stay.
///
/// # Arguments
///
/// * `dir` - acme.sh's directory of the certificate, which is registered
///
/// # Errors
///
/// acme.sh could not be run, or failed, also if the registration is gone.
pub fn remove_registration(dir: &AcmeDir) -> Result<(), String> {
    run_acme(&dir.args("--remove"), ACME_LOCAL_TIMEOUT)
        .map_err(acme_execution_error)
        .and_then(|output| match output.status.success() {
            true => Ok(()),
            false => Err(format!(
                "Failed to remove site {} from acme:\n\
                Error output:{}",
                dir.site_name,
                quoted_block(&combined_output(&output))
            )),
        })
}

/// What was done with the domain's acme.sh registrations (its `<domain>.conf` files,
/// which acme.sh's cron uses to renew it) after a failed SSL step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeRollbackAction {
    /// All predate the failed run (manual, an existing site, a leftover): kept,
    /// they are not this run's to remove.
    KeepPreExisting,
    /// The failed run created the only one: removed with `acme.sh --remove`, so
    /// acme.sh stops renewing a certificate no site uses.
    Unregister,
    /// The failed run created one for the other type of key, next to an earlier
    /// one: only the new one was removed.
    UnregisterBesideEarlier,
    /// The domain is not registered (the run failed before acme.sh saved it).
    Nothing,
}

/// Decides what to do with the acme.sh registrations after a failed SSL step.
///
/// Only one that the failed run created is removed: acme.sh 3.x saves
/// `<domain>.conf` at the start of `--issue` (and keeps it when verification
/// fails), and `--install-cert` writes it too.
///
/// # Arguments
///
/// * `earlier` - The domain was registered before the run started
/// * `made` - The run registered it
///
/// # Returns
///
/// The [`AcmeRollbackAction`] to take.
pub fn acme_rollback_action(earlier: bool, made: bool) -> AcmeRollbackAction {
    match (earlier, made) {
        (true, false) => AcmeRollbackAction::KeepPreExisting,
        (true, true) => AcmeRollbackAction::UnregisterBesideEarlier,
        (false, true) => AcmeRollbackAction::Unregister,
        (false, false) => AcmeRollbackAction::Nothing,
    }
}

/// The registrations with which acme.sh renews the domain. `acme.sh --remove`
/// renames `<domain>.conf` to `<domain>.conf.removed`, so a removed one does not
/// count.
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to look up
///
/// # Errors
///
/// acme.sh could not be executed at all.
pub fn registrations(site_name: &str) -> Result<Vec<AcmeDir>, String> {
    acme_dirs(site_name).map(registered)
}

/// Those of `dirs` that are registered.
fn registered(dirs: [AcmeDir; 2]) -> Vec<AcmeDir> {
    let registered = dirs.into_iter().filter(AcmeDir::is_registered);
    registered.collect()
}

/// What an `--ssl` must remember of the domain's registrations before acme.sh
/// runs, to undo a failure ([`rollback_acme_registration`]).
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to look up
///
/// # Errors
///
/// acme.sh could not be executed at all, or its record cannot be read.
pub fn registrations_before_run(site_name: &str) -> Result<EarlierRegistrations, String> {
    acme_dirs(site_name).and_then(EarlierRegistrations::read)
}

/// [`registrations`] for `delete`, which must work on hosts
/// without a usable acme.sh. When acme.sh is not installed (neither on
/// `PATH` nor at [`crate::constants::ACME_SH_FALLBACK_PATH`]) or only an
/// untrusted fallback exists, or acme.sh cannot be started (e.g. `ENOEXEC`)
/// or does not answer within [`ACME_LOCAL_TIMEOUT`], the domain counts as not registered unless root's acme.sh home still
/// holds a domain conf: then a registration exists that e2sp cannot
/// remove, so this fails closed instead of letting `delete` report it as
/// absent (see [`registration_without_usable_acme`]). Without a domain conf,
/// an untrusted, unstartable or hung acme.sh is only a warning
/// ([`WarningCode::AcmeUnusable`]).
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to check
///
/// # Returns
///
/// * `Ok(Vec)` - The registrations; empty if the domain is not registered
/// * `Err(String)` - acme.sh is unusable while a domain conf exists
pub fn registrations_if_installed(site_name: &str) -> Result<Vec<AcmeDir>, String> {
    let home = Path::new(ACME_CONFIG_HOME);
    let cause = match AcmeUnusable::of(acme_binary()) {
        Some(cause) => cause,
        None => match info_or_unusable(run_acme_info(site_name)) {
            Ok(info) => return Ok(registered(dirs_from_info(&info, home, site_name))),
            Err(cause) => cause,
        },
    };
    let orphans = registered(AcmeDir::both(home, site_name));
    if let Some(warning) = registration_without_usable_acme(&cause, &orphans, site_name)? {
        let text = format!("{} {warning}", "⚠".bright_yellow());
        diag::warn(WarningCode::AcmeUnusable, None, &text);
    }
    Ok(Vec::new())
}

/// [`registrations`] by the files alone, for a hint that must cost nothing: acme.sh is
/// not run and need not be there. Knows the certificate home that acme.sh has saved in
/// its `account.conf`, not one that is only in the environment of its cron job.
///
/// # Arguments
///
/// * `site_name` - Domain (certificate name) to look up
pub fn registrations_on_disk(site_name: &str) -> Vec<AcmeDir> {
    let home = saved_cert_home(Path::new(ACME_CONFIG_HOME));
    registered(AcmeDir::both(&home, site_name))
}

/// The certificate home in the `account.conf` of `config_home`, else that itself, as
/// in acme.sh. Also if the file cannot be read ([`acme_conf::read`]).
fn saved_cert_home(config_home: &Path) -> PathBuf {
    let account = acme_conf::read(&config_home.join("account.conf")).unwrap_or_default();
    let saved = acme_conf::value(&account, "CERT_HOME").filter(|home| home.starts_with('/'));
    saved.map_or(config_home.to_path_buf(), PathBuf::from)
}

/// Why acme.sh cannot be asked about a registration.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AcmeUnusable {
    /// Not installed (not on `PATH`, no fallback).
    Missing,
    /// Only an untrusted fallback exists; holds
    /// [`AcmeBinary::untrusted_message`].
    Untrusted(String),
    /// Resolved but could not be started (spawn error other than
    /// `NotFound`); holds the error.
    Unstartable(String),
    /// Started but outlived its limit and was killed; holds the timeout
    /// message.
    Hung(String),
}

impl AcmeUnusable {
    /// Maps the resolved binary (pure).
    ///
    /// # Returns
    ///
    /// `None` for [`AcmeBinary::Found`] (acme.sh can be asked).
    fn of(binary: &AcmeBinary) -> Option<Self> {
        match binary {
            AcmeBinary::Found(_) => None,
            AcmeBinary::Missing => Some(Self::Missing),
            AcmeBinary::Untrusted { .. } => Some(Self::Untrusted(
                binary.untrusted_message().unwrap_or_default(),
            )),
        }
    }
}

/// Registration verdict when acme.sh cannot be asked (pure).
///
/// # Arguments
///
/// * `cause` - Why acme.sh cannot be asked
/// * `orphans` - The registrations found on disk
/// * `site_name` - Domain (certificate name)
///
/// # Returns
///
/// * `Ok(None)` - Not registered (acme.sh missing, no domain conf)
/// * `Ok(Some(warning))` - Not registered, but an untrusted fallback (it
///   names the file and the broken rule), a start error or a timeout is
///   worth a warning
///
/// # Errors
///
/// There are some: registrations e2sp cannot remove (fail closed).
fn registration_without_usable_acme(
    cause: &AcmeUnusable,
    orphans: &[AcmeDir],
    site_name: &str,
) -> Result<Option<String>, String> {
    let why = match cause {
        AcmeUnusable::Missing => {
            format!("acme.sh was not found (not on root's PATH, not at {ACME_SH_FALLBACK_PATH})")
        }
        AcmeUnusable::Untrusted(message) => format!("acme.sh cannot be used ({message})"),
        AcmeUnusable::Unstartable(error) => format!("acme.sh could not be started ({error})"),
        AcmeUnusable::Hung(error) => format!("acme.sh did not answer ({error})"),
    };
    match (orphans, cause) {
        ([_, ..], _) => {
            let confs = orphans.iter().map(|dir| dir.conf().display().to_string());
            Err(format!(
                "{why}, but {} {} '{site_name}' for renewal. \
                Install or fix acme.sh for root and re-run, or run {} yourself",
                confs.collect::<Vec<_>>().join(" and "),
                if orphans.len() == 1 {
                    "registers"
                } else {
                    "register"
                },
                removal_commands(orphans.iter().map(|dir| dir.key_type), site_name)
            ))
        }
        ([], AcmeUnusable::Missing) => Ok(None),
        ([], AcmeUnusable::Untrusted(_) | AcmeUnusable::Unstartable(_) | AcmeUnusable::Hung(_)) => {
            Ok(Some(format!(
                "{why}; no acme.sh registration of '{site_name}' in {ACME_CONFIG_HOME}, treating it as not registered"
            )))
        }
    }
}

/// The commands that end these registrations, as text for people (pure):
/// `` `acme.sh --remove …` ``, joined by "and".
fn removal_commands(key_types: impl IntoIterator<Item = KeyType>, site_name: &str) -> String {
    let command = |key: KeyType| format!("`{}`", key.removal_command("acme.sh", site_name));
    let commands: Vec<String> = key_types.into_iter().map(command).collect();
    commands.join(" and ")
}

/// Undoes the acme.sh registration a failed SSL step created, and prints the
/// outcome. Best effort: an `Err` must never replace the step's own error.
///
/// Prints a `✓` line after an unregistration, and a `✗` line with the manual
/// `acme.sh --remove` command on failure. That an earlier registration stays is
/// left to the caller, whose context decides what to tell the operator.
///
/// # Arguments
///
/// * `site_name` - Domain whose SSL step failed
/// * `before` - From [`registrations_before_run`], called before the step first
///   ran acme.sh
///
/// # Returns
///
/// What was done.
///
/// # Errors
///
/// Why `--remove` failed (already printed). What stays:
/// [`EarlierRegistrations::made_since`].
pub fn rollback_acme_registration(
    site_name: &str,
    before: &EarlierRegistrations,
) -> Result<AcmeRollbackAction, String> {
    let made = before.made_since();
    let action = acme_rollback_action(before.any(), !made.is_empty());
    let failed = made.iter().filter_map(|dir| {
        // One that is gone anyway needs nothing more.
        let error = remove_registration(dir)
            .err()
            .filter(|_| dir.is_registered())?;
        error_line(&format!(
            "✗ Failed to remove '{site_name}' from acme.sh: {error}"
        ));
        error_line(&format!(
            "  Run {} to stop its renewals.",
            removal_commands([dir.key_type], site_name)
        ));
        Some(error)
    });
    let failed: Vec<String> = failed.collect();
    if !failed.is_empty() {
        return Err(failed.join("\n"));
    }
    match action {
        AcmeRollbackAction::Unregister => {
            out!("✓ Removed '{}' from acme.sh (no renewals)", site_name);
        }
        AcmeRollbackAction::UnregisterBesideEarlier => {
            out!(
                "✓ Removed the new registration of '{}' from acme.sh",
                site_name
            );
        }
        AcmeRollbackAction::KeepPreExisting | AcmeRollbackAction::Nothing => {}
    }
    Ok(action)
}

/// Builds the note shown when a rolled-back SSL step keeps a pre-existing
/// acme.sh registration (see [`AcmeRollbackAction::KeepPreExisting`]).
///
/// # Arguments
///
/// * `site_name` - The site whose certificate stays in acme.sh
/// * `earlier` - The kinds of its registrations
/// * `command` - The e2sp subcommand that reuses it with `--ssl` (`spawn` or
///   `update`)
///
/// # Returns
///
/// Two indented lines (newline-separated, no trailing newline).
fn acme_tracking_note(site_name: &str, earlier: &[KeyType], command: &str) -> String {
    format!(
        "  acme.sh still tracks this certificate; re-run `e2sp {command} {site_name} --ssl` to reuse it,\n  \
         or `e2sp delete {site_name}` / {} to stop renewals.",
        removal_commands(earlier.iter().copied(), site_name)
    )
}

/// Prints [`acme_tracking_note`] on stderr.
///
/// # Arguments
///
/// * `site_name` - The site whose certificate stays in acme.sh
/// * `before` - Its earlier registrations
/// * `command` - The e2sp subcommand that reuses it with `--ssl` (`spawn` or
///   `update`)
pub fn print_acme_tracking_note(site_name: &str, before: &EarlierRegistrations, command: &str) {
    error_line(&acme_tracking_note(site_name, &before.key_types(), command));
}

/// Checks if SSL certificate files exist in the specified directory.
///
/// This function verifies the presence of SSL certificate files that would
/// indicate an already configured SSL setup for a site. It checks for both
/// the private key and the certificate chain files in the SSL root directory.
///
/// # Arguments
///
/// * `ssl_root` - The root directory path where SSL certificates are stored,
///   typically `/etc/nginx/ssl/{site_name}/`
///
/// # Returns
///
/// * `true` - If either the private key OR the certificate file exists
/// * `false` - If neither file exists in the specified directory
///
/// # Detection Logic
///
/// The function returns `true` if **either** of these files exists:
/// - `{ssl_root}/privkey.pem` - The private key file
/// - `{ssl_root}/fullchain.pem` - The full certificate chain file
///
/// The OR logic is intentional because:
/// - Partial SSL setup should still prevent regeneration
/// - Either file existing indicates SSL was attempted
/// - Prevents accidental overwrite of certificates
/// - Allows detection of incomplete SSL installations
///
/// # File Paths
///
/// Standard certificate file locations checked:
/// ```text
/// {ssl_root}/
/// ├── privkey.pem      # Private key (RSA/ECDSA)
/// └── fullchain.pem    # Certificate + intermediate certificates
/// ```
///
/// # Use Cases
///
/// This function is typically used to:
/// - Prevent duplicate SSL certificate generation
/// - Check if SSL can be safely removed
/// - Verify SSL setup completion
/// - Detect partial SSL installations that need cleanup
/// - Determine if update operations can proceed
///
/// # Examples
///
/// ```ignore
/// use utils::ssl::check_if_ssl_files_exist;
///
/// // Check if SSL is already configured for a site
/// let ssl_root = "/etc/nginx/ssl/example.com";
/// if check_if_ssl_files_exist(ssl_root) {
///     println!("SSL certificates already exist, skipping generation");
/// } else {
///     println!("No SSL certificates found, safe to generate");
/// }
///
/// // Use in update operations
/// let nginx_config = NginxConfig::new(/* ... */);
/// if let Some(ssl_root) = &nginx_config.ssl_root {
///     if check_if_ssl_files_exist(ssl_root) {
///         return Err("Cannot update: SSL already configured");
///     }
/// }
/// ```
///
/// # Performance Note
///
/// This function only checks for file existence using filesystem metadata,
/// not file contents. This is efficient but doesn't validate:
/// - Certificate validity or expiration
/// - Certificate/key matching
/// - Proper PEM formatting
/// - Certificate domain matching
///
/// # Security Considerations
///
/// - Only checks existence, doesn't read certificate contents
/// - Doesn't expose any sensitive information
/// - No file permissions are modified
/// - Safe to call without elevated privileges (read-only check)
///
/// # Edge Cases
///
/// The function handles these scenarios gracefully:
/// - Non-existent ssl_root directory (returns false)
/// - Empty directory (returns false)
/// - Symbolic links (follows links to check target)
/// - Permission denied (returns false, doesn't panic)
/// - Other file types with same names (returns true)
///
/// # Related Functions
///
/// Works in conjunction with:
/// - [`generate_ssl`] - Creates the certificates this function checks for
/// - [`crate::cli::update::update_site`] - Its `update_with_ssl` step uses this to
///   prevent duplicate SSL setup
/// - [`crate::cli::delete::delete_site`] - Should remove files this function checks
///
/// # Implementation Note
///
/// Uses `std::path::Path::exists()` which:
/// - Returns false for non-existent paths
/// - Returns false if permission denied
/// - Follows symbolic links
/// - Is atomic and thread-safe
///
/// # Why Not Check Both Files?
///
/// We use OR (`||`) instead of AND (`&&`) because:
/// - Partial installations should block regeneration
/// - Certificate might be manually placed
/// - Private key might exist from previous attempt
/// - Either file indicates SSL work was done
///
/// # Typical Workflow
///
/// ```text
/// 1. check_if_ssl_files_exist() -> false
/// 2. generate_ssl() creates both files
/// 3. check_if_ssl_files_exist() -> true
/// 4. Subsequent SSL operations are blocked
/// ```
pub fn check_if_ssl_files_exist(ssl_root: &str) -> bool {
    let privkey_path = format!("{}/privkey.pem", ssl_root);
    let fullchain_path = format!("{}/fullchain.pem", ssl_root);

    std::path::Path::new(&privkey_path).exists() || std::path::Path::new(&fullchain_path).exists()
}

/// Prints a warning message about SSL requirements.
///
/// Displays a formatted warning to inform users about the prerequisites
/// for successful SSL certificate generation. This is a non-interactive
/// version that simply displays the information without requesting confirmation.
///
/// # Arguments
///
/// * `site_name` - The domain name for which SSL will be configured
///
/// # Output
///
/// Prints to stdout:
/// - Warning header with emoji indicators
/// - DNS requirements for the domain
/// - Information about fallback behavior if SSL fails
/// - Visual separators for clarity
///
/// # Use Cases
///
/// Call this function before attempting SSL generation to ensure users
/// understand the requirements, particularly useful in automated scripts
/// or when running with `--yes` flag.
///
/// # Example
///
/// ```ignore
/// print_ssl_warning("example.com");
/// // Continues with SSL generation without asking for confirmation
/// ```
///
/// # Visual Design
///
/// Uses Unicode box-drawing characters and emoji for enhanced visibility:
/// - ⚠️ Warning emoji to catch attention
/// - ━ Heavy horizontal lines for separation
/// - • Bullet points for requirement lists
pub fn print_ssl_warning(site_name: &str) {
    out!();
    out!("⚠️  SSL CONFIGURATION WARNING ⚠️");
    out!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    out!("For SSL installation to succeed:");
    out!(
        "• The domain '{}' MUST already be pointing to this server",
        site_name
    );
    out!("• DNS propagation must be complete");
    out!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::{Command, Stdio};
    use tempfile::TempDir;

    // ===== Real-acme.sh guard =====
    // Tests that make e2sp run `acme.sh --issue` would request real
    // certificates from Let's Encrypt (for domains we do not own) wherever a
    // real acme.sh is on PATH. They are `#[ignore]`d, hold the root-test lock
    // and run only in the Docker e2e image, against the offline fake
    // (docker/common/fake-acme.sh) or Pebble; see `tests/support/mod.rs`.
    use crate::test_support::{
        StalledCa, challenge_tokens, fake_acme_or_skip, pebble_acme_or_skip, root_test_lock,
    };

    // ===== Bounded acme.sh runs =====

    /// `/bin/sh -c <script>` standing in for acme.sh.
    fn fake_acme(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[test]
    fn test_issue_args_with_and_without_force() {
        let base = [
            "--issue",
            "-d",
            "a.test",
            "--webroot",
            "/var/www/html/a.test",
            "--server",
            "letsencrypt",
        ];
        assert_eq!(issue_args("a.test", "/var/www/html/a.test", false), base);
        let mut forced = base.to_vec();
        forced.push("--force");
        assert_eq!(issue_args("a.test", "/var/www/html/a.test", true), forced);
    }

    #[test]
    fn test_acme_run_label_names_only_the_command() {
        assert_eq!(
            acme_run_label(&issue_args("a.test", "/w", true)),
            "acme.sh --issue"
        );
        assert_eq!(acme_run_label(&[]), "acme.sh");
    }

    #[test]
    fn test_run_acme_command_returns_output_whatever_the_status() {
        let out = run_acme_command(
            fake_acme("echo log; echo err >&2; exit 2"),
            &["--issue"],
            Duration::from_secs(10),
            TimeoutOutput::Show,
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(issue_output(Ok(out)), Ok("log\nerr\n".to_string()));
    }

    #[test]
    fn test_run_acme_command_times_out_with_output_and_label() {
        let started = std::time::Instant::now();
        let err = run_acme_command(
            fake_acme("echo Pending; sleep 30"),
            &["--issue", "-d", "a.test"],
            Duration::from_secs(1),
            TimeoutOutput::Show,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
        // No install hint: acme.sh ran, it just did not finish.
        assert_eq!(
            issue_output(Err(err)),
            Err("acme.sh --issue timed out after 1 s and was killed: Pending".to_string())
        );
    }

    #[test]
    fn test_run_acme_command_quiet_timeout_never_echoes_output() {
        let secret = "SAVED_CF_Token='s3cr3t'";
        let err = run_acme_command(
            fake_acme(&format!(
                "echo \"{secret}\"; echo \"{secret}\" >&2; sleep 30"
            )),
            &["--info", "-d", "a.test"],
            Duration::from_secs(1),
            TimeoutOutput::Hide,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            err.to_string(),
            "acme.sh --info timed out after 1 s and was killed"
        );
        let unusable = info_or_unusable(Err(err)).unwrap_err();
        assert!(!format!("{unusable:?}").contains("s3cr3t"), "{unusable:?}");
        let warning = registration_without_usable_acme(&unusable, &[], "a.test")
            .unwrap()
            .expect("a warning");
        assert!(!warning.contains("s3cr3t"), "{warning}");
    }

    #[test]
    fn test_acme_execution_error_start_failure_keeps_install_hint() {
        let msg = acme_execution_error(io::Error::new(io::ErrorKind::NotFound, "gone"));
        assert!(msg.starts_with("Failed to execute acme.sh: gone."), "{msg}");
        assert!(msg.contains(ACME_SH_FALLBACK_PATH), "{msg}");
    }

    #[test]
    fn test_truncated_info_is_never_read_as_not_registered() {
        let info = format!("DOMAIN_CONF=/x\n{}", "y".repeat(1 << 21));
        let script = "printf 'DOMAIN_CONF=/x\\n'; head -c 2097152 /dev/zero";
        let run = |script: &str| {
            run_acme_command(
                fake_acme(script),
                &["--info"],
                Duration::from_secs(10),
                TimeoutOutput::Hide,
            )
            .expect("ran")
        };
        assert_eq!(complete_info(info.as_bytes()).expect("complete"), info);
        let error = complete_info(&run(script).stdout).expect_err("truncated");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let text = acme_execution_error(io::Error::new(error.kind(), error.to_string()));
        assert!(!text.contains("DOMAIN_CONF") && !text.contains("Failed to execute"));
        assert!(matches!(
            info_or_unusable(Err(error)),
            Err(AcmeUnusable::Hung(_))
        ));
    }

    #[test]
    fn test_info_or_unusable_maps_timeout_to_hung() {
        let timed_out = io::Error::new(io::ErrorKind::TimedOut, "acme.sh --info timed out");
        assert_eq!(
            info_or_unusable(Err(timed_out)),
            Err(AcmeUnusable::Hung("acme.sh --info timed out".into()))
        );
    }

    #[test]
    fn test_registration_without_usable_acme_hung_warns_or_fails_closed() {
        let cause =
            AcmeUnusable::Hung("acme.sh --info timed out after 300 s and was killed".into());
        let warning = registration_without_usable_acme(&cause, &[], "example.com")
            .unwrap()
            .expect("a warning");
        assert!(
            warning.contains("acme.sh did not answer (acme.sh --info timed out after 300 s"),
            "{warning}"
        );
        let err = registration_without_usable_acme(&cause, &[ecc_registration()], "example.com")
            .unwrap_err();
        assert!(err.contains("did not answer"), "{err}");
        assert!(err.contains("acme.sh --remove -d example.com"), "{err}");
    }

    /// Removes a directory when dropped (best effort), e.g. a test's acme.sh
    /// certificate dir.
    struct RemoveDirOnDrop(PathBuf);

    impl Drop for RemoveDirOnDrop {
        /// Removes the directory, ignoring errors.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Root + fake acme.sh (`E2SP_FAKE_ACME_FAIL=hang`): a hung `--issue` is
    /// killed with its whole process group at the limit and fails like any
    /// acme.sh error; the domain conf it saved before hanging is then rolled
    /// back (`--remove`), as `spawn`/`update` do after a failed SSL step.
    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against the e2sp fake (Docker e2e image)
    fn test_acme_issue_timeout_kills_and_rolls_back_as_root() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_acme_issue_timeout_kills_and_rolls_back_as_root") {
            return;
        }
        let site = "issue-timeout.e2sp.test";
        let cert_dir = Path::new(ACME_CONFIG_HOME).join(format!("{site}_ecc"));
        assert!(!cert_dir.exists(), "leftover {}", cert_dir.display());
        let _cleanup = RemoveDirOnDrop(cert_dir.clone());
        let webroot = TempDir::new().unwrap();
        let webroot = webroot.path().to_str().unwrap();
        let before = registrations_before_run(site).unwrap();
        assert!(!before.any());

        let args = issue_args(site, webroot, false);
        let mut acme = acme_command().unwrap();
        acme.args(&args).env("E2SP_FAKE_ACME_FAIL", "hang");
        let limit = Duration::from_secs(3);
        let started = std::time::Instant::now();
        let err =
            issue_output(run_acme_command(acme, &args, limit, TimeoutOutput::Show)).unwrap_err();

        assert!(
            started.elapsed() < limit + crate::utils::bounded_process::KILL_GRACE,
            "{:?}",
            started.elapsed()
        );
        assert!(
            err.starts_with("acme.sh --issue timed out after 3 s and was killed: Pending"),
            "{err}"
        );
        let pid = fs::read_to_string(cert_dir.join("hang.pid")).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        let gone = crate::utils::bounded_process::wait_until(
            std::time::Instant::now() + Duration::from_secs(5),
            || {
                Ok(fs::read_to_string(&stat).map_or(true, |st| {
                    st.rsplit_once(") ")
                        .is_some_and(|(_, r)| r.starts_with('Z'))
                }))
            },
        )
        .unwrap();
        assert!(gone, "the fake's background sleep {} survived", pid.trim());

        // The conf saved before the hang is this run's registration: removed.
        assert_eq!(registrations(site).unwrap().len(), 1);
        assert_eq!(
            rollback_acme_registration(site, &before),
            Ok(AcmeRollbackAction::Unregister)
        );
        assert_eq!(registrations(site), Ok(vec![]));
        assert!(cert_dir.join(format!("{site}.conf.removed")).is_file());
    }

    /// The same with the real acme.sh, whose challenge request the CA never
    /// answers: killed at the limit, it leaves its HTTP-01 token in the webroot
    /// (it only removes it itself), and its registration can be rolled back.
    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against Pebble (Docker e2e image, ACME=pebble)
    fn test_pebble_issue_timeout_leaves_token_and_rolls_back_as_root() {
        let _root = root_test_lock();
        if !pebble_acme_or_skip("test_pebble_issue_timeout_leaves_token_and_rolls_back_as_root") {
            return;
        }
        let site = "pebble-timeout.e2sp.test";
        let cert_dir = Path::new(ACME_CONFIG_HOME).join(format!("{site}_ecc"));
        assert!(!cert_dir.exists(), "leftover {}", cert_dir.display());
        let _cleanup = RemoveDirOnDrop(cert_dir.clone());
        let webroot = TempDir::new().unwrap();
        let webroot = webroot.path().to_str().unwrap();
        let ca = StalledCa::start();
        let before = registrations_before_run(site).unwrap();

        let args = issue_args(site, webroot, false);
        let mut acme = acme_command().unwrap();
        acme.args(&args).env("CURL_HOME", ca.curl_home.path());
        // Enough to reach the challenge (~1 s) on a slow runner too.
        let limit = Duration::from_secs(10);
        let err =
            issue_output(run_acme_command(acme, &args, limit, TimeoutOutput::Show)).unwrap_err();

        assert!(
            err.starts_with("acme.sh --issue timed out after 10 s and was killed:"),
            "{err}"
        );
        assert!(err.contains(&format!("Verifying: {site}")), "{err}");
        assert_eq!(challenge_tokens(webroot).len(), 1);
        assert_eq!(
            rollback_acme_registration(site, &before),
            Ok(AcmeRollbackAction::Unregister)
        );
        assert_eq!(registrations(site), Ok(vec![]));
        assert!(cert_dir.join(format!("{site}.conf.removed")).is_file());
    }

    // ===== acme.sh registration rollback Tests =====

    #[test]
    fn test_acme_rollback_action_keeps_pre_existing_registration() {
        assert_eq!(
            acme_rollback_action(true, false),
            AcmeRollbackAction::KeepPreExisting
        );
        // Not even if the run made one for the other type of key.
        assert_eq!(
            acme_rollback_action(true, true),
            AcmeRollbackAction::UnregisterBesideEarlier
        );
    }

    #[test]
    fn test_acme_rollback_action_unregisters_new_registration() {
        assert_eq!(
            acme_rollback_action(false, true),
            AcmeRollbackAction::Unregister
        );
    }

    #[test]
    fn test_acme_rollback_action_nothing_when_never_registered() {
        assert_eq!(
            acme_rollback_action(false, false),
            AcmeRollbackAction::Nothing
        );
    }

    #[test]
    fn test_rollback_acme_registration_keeps_pre_existing_without_acme_sh() {
        // Returns before running acme.sh, so this is safe anywhere.
        let home = TempDir::new().unwrap();
        for registered in [false, true] {
            if registered {
                make_acme_cert_dir(home.path(), "example.com", &["example.com.conf"]);
            }
            let dirs = AcmeDir::both(home.path(), "example.com");
            let before = EarlierRegistrations::read(dirs).unwrap();
            assert_eq!(
                rollback_acme_registration("example.com", &before),
                Ok(acme_rollback_action(registered, false))
            );
        }
    }

    #[test]
    fn test_acme_tracking_note_names_the_retry_and_stop_commands() {
        let note = acme_tracking_note("example.com", &[KeyType::Rsa], "spawn");

        assert_eq!(note.lines().count(), 2);
        assert!(note.contains("acme.sh still tracks this certificate"));
        assert!(note.contains("`e2sp spawn example.com --ssl`"));
        assert!(note.contains("`e2sp delete example.com`"));
        assert!(note.contains("`acme.sh --remove -d example.com`"));

        let note = acme_tracking_note("example.com", &[KeyType::Rsa, KeyType::Ecc], "spawn");
        let both = "`acme.sh --remove -d example.com` and `acme.sh --remove -d example.com --ecc`";
        assert!(note.contains(both), "{note}");
    }

    #[test]
    fn test_saved_cert_home_is_that_of_account_conf() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = |account: Option<&str>| {
            let path = dir.path().join("account.conf");
            let _ = fs::remove_file(&path);
            if let Some(account) = account {
                fs::write(path, account).unwrap();
            }
            saved_cert_home(dir.path())
        };
        let saved = "LOG_FILE='/x'\nCERT_HOME='/srv/certs'\n";
        assert_eq!(home(Some(saved)), Path::new("/srv/certs"));
        // As acme.sh: without one it is the config home.
        for account in [
            None,
            Some(""),
            Some("CERT_HOME=''"),
            Some("#CERT_HOME='/x'"),
        ] {
            assert_eq!(home(account), dir.path(), "{account:?}");
        }
    }

    /// `activate` would wait for a writer for ever, and every other command for it.
    #[test]
    fn test_saved_cert_home_never_waits() {
        let dir = tempfile::TempDir::new().unwrap();
        let account = dir.path().join("account.conf");
        nix::unistd::mkfifo(&account, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let (done, home) = std::sync::mpsc::channel();
        let config_home = dir.path().to_path_buf();
        std::thread::spawn(move || done.send(saved_cert_home(&config_home)));
        let home = home.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(home.as_deref(), Ok(dir.path()));
    }

    /// Whichever of the two directories `--info` names, and wherever.
    #[test]
    fn test_dirs_from_info_uses_the_home_of_the_reported_conf() {
        let default = Path::new("/default");
        for name in ["example.com", "example.com_ecc"] {
            let info = format!("DOMAIN_CONF=/custom/home/{name}/example.com.conf\n");
            assert_eq!(
                dirs_from_info(&info, default, "example.com"),
                AcmeDir::both(Path::new("/custom/home"), "example.com")
            );
        }
        for info in ["", "acme.sh without --info", "DOMAIN_CONF=x.conf"] {
            assert_eq!(
                dirs_from_info(info, default, "example.com"),
                AcmeDir::both(default, "example.com")
            );
        }
    }

    // ===== acme.sh State Detection Tests =====

    /// Writes a self-signed certificate valid for `days` days at `cert_path`.
    ///
    /// Returns `false` when openssl is unavailable, so the caller can skip
    /// assertions that depend on real certificate parsing.
    fn generate_self_signed_cert(cert_path: &Path, days: u32) -> bool {
        if !command_exists("openssl") {
            return false;
        }

        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=test.local",
                "-days",
                &days.to_string(),
                "-keyout",
            ])
            .arg(cert_path.with_extension("tmpkey"))
            .arg("-out")
            .arg(cert_path)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    }

    /// [`generate_self_signed_cert`] in acme.sh's directory `cert_dir`, with its key.
    fn generate_pair(cert_dir: &Path) -> bool {
        let chain = cert_dir.join(ACME_FULLCHAIN_FILE);
        let made = generate_self_signed_cert(&chain, 90);
        if made {
            let key = chain.with_extension("tmpkey");
            fs::rename(key, cert_dir.join("example.com.key")).unwrap();
        }
        made
    }

    /// Creates an acme.sh-style certificate directory holding the given files.
    fn make_acme_cert_dir(config_home: &Path, dir_name: &str, files: &[&str]) -> PathBuf {
        let cert_dir = config_home.join(dir_name);
        fs::create_dir_all(&cert_dir).unwrap();

        for file in files {
            fs::write(cert_dir.join(file), "test-content").unwrap();
        }

        cert_dir
    }

    #[test]
    fn test_parse_domain_conf_path_from_acme_info_output() {
        let output = "DOMAIN_CONF=/root/.acme.sh/example.com_ecc/example.com.conf\n\
                      Le_Domain=example.com\n\
                      Le_Keylength=ec-256\n";

        assert_eq!(
            parse_domain_conf_path(output),
            Some(PathBuf::from(
                "/root/.acme.sh/example.com_ecc/example.com.conf"
            ))
        );
    }

    #[test]
    fn test_parse_domain_conf_path_after_acme_notice_line() {
        // acme.sh prints its ECC-detection notice on stdout before the
        // `DOMAIN_CONF` line, so the marker is not always the first line.
        let output = "[Tue Apr 14 16:55:10 UTC 2026] The domain 'example.com' seems to \
                      already have an ECC cert, let's use it.\n\
                      DOMAIN_CONF=/root/.acme.sh/example.com_ecc/example.com.conf\n\
                      Le_Keylength=ec-256\n";

        assert_eq!(
            parse_domain_conf_path(output),
            Some(PathBuf::from(
                "/root/.acme.sh/example.com_ecc/example.com.conf"
            ))
        );
    }

    #[test]
    fn test_parse_domain_conf_path_without_info_support() {
        // acme.sh releases older than 3.0.2 have no `--info` command and print
        // their usage instead, which must fall back to the default layout.
        let output = "Usage: acme.sh  command ...[parameters]....\n";

        assert!(parse_domain_conf_path(output).is_none());
    }

    #[test]
    fn test_parse_domain_conf_path_ignores_empty_value() {
        assert!(parse_domain_conf_path("DOMAIN_CONF=\nLe_Domain=example.com\n").is_none());
    }

    #[test]
    fn test_parse_domain_conf_path_trims_whitespace() {
        let output = "  DOMAIN_CONF=/root/.acme.sh/a.com/a.com.conf  \n";

        assert_eq!(
            parse_domain_conf_path(output),
            Some(PathBuf::from("/root/.acme.sh/a.com/a.com.conf"))
        );
    }

    /// Puts `dir` in `state`. Needs openssl.
    fn put_in_state(dir: &AcmeDir, state: AcmeCertificateState) {
        use AcmeCertificateState::*;
        if state == Absent {
            return;
        }
        fs::create_dir_all(&dir.path).unwrap();
        fs::write(dir.path.join("example.com.key"), "").unwrap();
        let cert = dir.path.join(ACME_FULLCHAIN_FILE);
        match state {
            Incomplete => {}
            // Unreadable counts as expired.
            Expired => fs::write(cert, "no certificate").unwrap(),
            _ => assert!(generate_pair(&dir.path), "openssl failed"),
        }
        let conf = match state {
            Restorable => dir.removed_conf(),
            _ => dir.conf(),
        };
        fs::write(conf, REMOVED_CONF).unwrap();
    }

    /// No directory hides a more useful one, whichever kind it is.
    #[test]
    fn test_most_useful_directory_of_every_pair_of_states() {
        use AcmeCertificateState::*;
        if !command_exists("openssl") {
            println!("openssl is not installed - skipping");
            return;
        }
        // In the order of use.
        let states = [Absent, Incomplete, Expired, Restorable, Ready];
        for (i, of_rsa) in states.into_iter().enumerate() {
            for (j, of_ecc) in states.into_iter().enumerate() {
                let home = TempDir::new().unwrap();
                let dirs = AcmeDir::both(home.path(), "example.com");
                put_in_state(&dirs[0], of_rsa);
                put_in_state(&dirs[1], of_ecc);
                // acme.sh prefers the RSA directory, too.
                let expected = if j > i {
                    (of_ecc, &dirs[1])
                } else {
                    (of_rsa, &dirs[0])
                };
                let found = most_useful(&dirs, TEST_WEBROOT);
                assert_eq!(found, expected, "{of_rsa:?} {of_ecc:?}");
            }
        }
    }

    /// Of two valid certificates the one that this site can renew is used, whichever
    /// kind it is, removed or active. A foreign one still goes before a new issuance.
    #[test]
    fn test_most_useful_directory_is_one_the_site_can_renew() {
        use AcmeCertificateState::*;
        const FOREIGN: &str = "/srv/elsewhere";
        if !command_exists("openssl") {
            println!("openssl is not installed - skipping");
            return;
        }
        let foreign = (Ready, FOREIGN);
        let cases = [
            ((Restorable, TEST_WEBROOT), foreign, 0),
            ((Restorable, ACME_CHALLENGE_ROOT), foreign, 0),
            (foreign, (Restorable, TEST_WEBROOT), 1),
            (foreign, (Ready, TEST_WEBROOT), 1),
            (foreign, (Ready, ACME_CHALLENGE_ROOT), 1),
            ((Ready, TEST_WEBROOT), foreign, 0),
            (foreign, foreign, 0),
            (foreign, (Expired, TEST_WEBROOT), 0),
            ((Expired, TEST_WEBROOT), foreign, 1),
            ((Incomplete, TEST_WEBROOT), foreign, 1),
            ((Absent, TEST_WEBROOT), foreign, 1),
        ];
        for (of_rsa, of_ecc, used) in cases {
            let home = TempDir::new().unwrap();
            let dirs = AcmeDir::both(home.path(), "example.com");
            for (dir, (state, webroot)) in dirs.iter().zip([of_rsa, of_ecc]) {
                put_in_state(dir, state);
                let conf = REMOVED_CONF.replace(TEST_WEBROOT, webroot);
                for path in [dir.conf(), dir.removed_conf()] {
                    if path.exists() {
                        fs::write(path, &conf).unwrap();
                    }
                }
            }
            let expected = ([of_rsa, of_ecc][used].0, &dirs[used]);
            let found = most_useful(&dirs, TEST_WEBROOT);
            assert_eq!(found, expected, "{of_rsa:?} {of_ecc:?}");
        }
    }

    #[test]
    fn test_classify_acme_cert_dir_incomplete_after_failed_issuance() {
        // Reproduces what acme.sh leaves behind when domain validation fails:
        // the domain key and its renewal conf, but no certificate. Installing
        // from this state used to fail with
        // `cat: .../fullchain.cer: No such file or directory`.
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(
            temp_dir.path(),
            "wp6.e2e.rocketlabsqa.ovh_ecc",
            &[
                "wp6.e2e.rocketlabsqa.ovh.key",
                "wp6.e2e.rocketlabsqa.ovh.conf",
            ],
        );

        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "wp6.e2e.rocketlabsqa.ovh", TEST_WEBROOT),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_classify_acme_cert_dir_incomplete_without_domain_key() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir =
            make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &[ACME_FULLCHAIN_FILE]);

        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_classify_acme_cert_dir_ready_with_valid_certificate() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(
            temp_dir.path(),
            "example.com_ecc",
            &["example.com.key", "example.com.conf"],
        );

        if !generate_pair(&cert_dir) {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Ready
        );
    }

    #[test]
    fn test_classify_acme_cert_dir_incomplete_when_unregistered() {
        // A valid key + cert whose `.conf.removed` is not a restorable acme.sh
        // conf (placeholder content). Reusing the cert would let
        // `--install-cert` write a bare conf acme.sh cannot renew.
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(
            temp_dir.path(),
            "example.com_ecc",
            &["example.com.key", "example.com.conf.removed"],
        );

        if !generate_pair(&cert_dir) {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Incomplete
        );
    }

    /// Neither one in use nor a removed one, and a FIFO holds up nobody.
    #[test]
    fn test_a_record_that_acme_sh_cannot_have_written_is_not_read() {
        let temp_dir = TempDir::new().unwrap();
        let dir = AcmeDir::both(temp_dir.path(), "example.com")[1].clone();
        fs::create_dir(&dir.path).unwrap();
        let renews = |dir| renews_for_site(AcmeCertificateState::Ready, dir, TEST_WEBROOT);
        let conf = format!("Le_Webroot='{TEST_WEBROOT}'\n");
        fs::write(dir.conf(), &conf).unwrap();
        assert!(renews(&dir));
        fs::write(dir.conf(), conf + &"#".repeat(2 * 1024 * 1024)).unwrap();
        assert!(!renews(&dir));

        nix::unistd::mkfifo(&dir.removed_conf(), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let (done, state) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            done.send(classify_acme_cert_dir(
                &dir.path,
                "example.com",
                TEST_WEBROOT,
            ))
        });
        let state = state.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(state, Ok(AcmeCertificateState::Incomplete));
    }

    // ===== Removed-registration restore Tests =====

    /// Webroot the classifier tests pass as the site's expected webroot.
    const TEST_WEBROOT: &str = "/var/www/html/example.com";

    /// A removed conf as acme.sh writes it for `example.com` at [`TEST_WEBROOT`].
    const REMOVED_CONF: &str = "Le_Domain='example.com'\nLe_Alt='no'\n\
        Le_Webroot='/var/www/html/example.com'\nLe_API='https://acme-v02.api.letsencrypt.org/directory'\n";

    /// Facts of a valid, unregistered cert dir holding `removed_conf`.
    fn unregistered_facts(removed_conf: Option<&str>) -> AcmeCertDirFacts {
        AcmeCertDirFacts {
            has_cert_and_key: true,
            expiring: false,
            matches_key: true,
            registered: false,
            removed_conf: removed_conf.map(str::to_string),
        }
    }

    #[test]
    fn test_decide_cert_dir_state_restores_matching_removed_registration() {
        assert_eq!(
            decide_cert_dir_state(
                &unregistered_facts(Some(REMOVED_CONF)),
                "example.com",
                TEST_WEBROOT
            ),
            AcmeCertificateState::Restorable
        );
    }

    /// Else every re-spawn of a site from before the move would ask Let's Encrypt,
    /// which allows five identical certificates a week.
    #[test]
    fn test_decide_cert_dir_state_restores_registration_outside_the_site() {
        let conf = REMOVED_CONF.replace(TEST_WEBROOT, ACME_CHALLENGE_ROOT);
        let facts = unregistered_facts(Some(&conf));
        assert_eq!(
            decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Restorable
        );
    }

    /// acme.sh writes into the same directory.
    #[test]
    fn test_decide_cert_dir_state_restores_registration_in_another_spelling() {
        let outside = format!("{ACME_CHALLENGE_ROOT}/");
        for webroot in [&*outside, &TEST_WEBROOT.replacen('/', "//", 1)] {
            let conf = REMOVED_CONF.replace(TEST_WEBROOT, webroot);
            let facts = unregistered_facts(Some(&conf));
            let state = decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT);
            assert_eq!(state, AcmeCertificateState::Restorable, "{webroot}");
        }
    }

    #[test]
    fn test_decide_cert_dir_state_reissues_on_webroot_mismatch() {
        assert_eq!(
            decide_cert_dir_state(
                &unregistered_facts(Some(REMOVED_CONF)),
                "example.com",
                "/srv/other/example.com"
            ),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_decide_cert_dir_state_reissues_on_domain_mismatch() {
        let conf = REMOVED_CONF.replace("Le_Domain='example.com'", "Le_Domain='other.com'");
        assert_eq!(
            decide_cert_dir_state(
                &unregistered_facts(Some(&conf)),
                "example.com",
                TEST_WEBROOT
            ),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_decide_cert_dir_state_reissues_without_readable_removed_conf() {
        assert_eq!(
            decide_cert_dir_state(&unregistered_facts(None), "example.com", TEST_WEBROOT),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_decide_cert_dir_state_reissues_on_malformed_removed_conf() {
        for conf in [
            "",
            "garbage",
            "Le_Domain=example.com\nLe_Webroot=/var/www/html/example.com\n",
            "Le_Domain='example.com'\n",
            "Le_Domain='example.com'\nLe_Webroot='/var/www/html/example.com'\nLe_Webroot='/var/www/html/example.com'\n",
        ] {
            assert_eq!(
                decide_cert_dir_state(&unregistered_facts(Some(conf)), "example.com", TEST_WEBROOT),
                AcmeCertificateState::Incomplete,
                "{conf:?}"
            );
        }
    }

    #[test]
    fn test_decide_cert_dir_state_reissues_expiring_cert_even_if_restorable() {
        let facts = AcmeCertDirFacts {
            expiring: true,
            ..unregistered_facts(Some(REMOVED_CONF))
        };
        assert_eq!(
            decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Expired
        );
    }

    #[test]
    fn test_decide_cert_dir_state_incomplete_without_cert_or_key() {
        let facts = AcmeCertDirFacts {
            has_cert_and_key: false,
            registered: true,
            ..unregistered_facts(Some(REMOVED_CONF))
        };
        assert_eq!(
            decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Incomplete
        );
    }

    #[test]
    fn test_decide_cert_dir_state_ready_when_registered() {
        let facts = AcmeCertDirFacts {
            registered: true,
            ..unregistered_facts(None)
        };
        assert_eq!(
            decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Ready
        );
    }

    #[test]
    fn test_classify_acme_cert_dir_restorable_after_remove() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &["example.com.key"]);
        fs::write(cert_dir.join("example.com.conf.removed"), REMOVED_CONF).unwrap();

        if !generate_pair(&cert_dir) {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Restorable
        );
    }

    #[test]
    fn test_restore_acme_registration_renames_removed_conf_back() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &[]);
        fs::write(cert_dir.join("example.com.conf.removed"), REMOVED_CONF).unwrap();
        let [_, ecc] = AcmeDir::both(temp_dir.path(), "example.com");

        assert_eq!(restore_acme_registration(&ecc), Ok(()));
        assert_eq!(
            fs::read_to_string(cert_dir.join("example.com.conf")).unwrap(),
            REMOVED_CONF
        );
        assert!(!cert_dir.join("example.com.conf.removed").exists());
    }

    #[test]
    fn test_restore_acme_registration_never_overwrites_a_conf() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(
            temp_dir.path(),
            "example.com_ecc",
            &["example.com.conf", "example.com.conf.removed"],
        );
        fs::write(cert_dir.join("example.com.conf"), "current").unwrap();

        let [_, ecc] = AcmeDir::both(temp_dir.path(), "example.com");
        assert!(restore_acme_registration(&ecc).is_err());
        assert_eq!(
            fs::read_to_string(cert_dir.join("example.com.conf")).unwrap(),
            "current"
        );
    }

    #[test]
    fn test_info_or_unusable_maps_each_spawn_outcome() {
        assert_eq!(
            info_or_unusable(Ok("DOMAIN_CONF=/x".into())),
            Ok("DOMAIN_CONF=/x".into())
        );
        let missing = io::Error::new(io::ErrorKind::NotFound, "no acme.sh");
        assert_eq!(info_or_unusable(Err(missing)), Err(AcmeUnusable::Missing));
        let noexec = io::Error::from_raw_os_error(libc::ENOEXEC);
        assert_eq!(
            info_or_unusable(Err(noexec)),
            Err(AcmeUnusable::Unstartable(
                io::Error::from_raw_os_error(libc::ENOEXEC).to_string()
            ))
        );
    }

    #[test]
    fn test_registration_without_usable_acme_unstartable_warns_or_fails_closed() {
        let cause = AcmeUnusable::Unstartable("Exec format error (os error 8)".into());
        let warning = registration_without_usable_acme(&cause, &[], "example.com")
            .unwrap()
            .expect("a warning");
        assert!(
            warning.contains("acme.sh could not be started (Exec format error (os error 8))"),
            "{warning}"
        );
        assert!(
            warning.contains("treating it as not registered"),
            "{warning}"
        );
        let conf = ecc_registration().conf();
        let err = registration_without_usable_acme(&cause, &[ecc_registration()], "example.com")
            .unwrap_err();
        assert!(err.contains("could not be started"), "{err}");
        assert!(err.contains(&conf.display().to_string()), "{err}");
        assert!(err.contains("acme.sh --remove -d example.com"), "{err}");
    }

    /// The ECC registration of `example.com`.
    fn ecc_registration() -> AcmeDir {
        let [_, ecc] = AcmeDir::both(Path::new(ACME_CONFIG_HOME), "example.com");
        ecc
    }

    /// The registrations below `home` that `delete` finds without acme.sh.
    fn orphans(home: &TempDir) -> Vec<PathBuf> {
        let orphans = registered(AcmeDir::both(home.path(), "example.com"));
        orphans.iter().map(AcmeDir::conf).collect()
    }

    #[test]
    fn test_registered_ignores_removed_and_other_domains() {
        let temp_dir = TempDir::new().unwrap();
        assert!(orphans(&temp_dir).is_empty());
        make_acme_cert_dir(
            temp_dir.path(),
            "example.com_ecc",
            &["example.com.conf.removed", "example.com.key"],
        );
        make_acme_cert_dir(temp_dir.path(), "other.com_ecc", &["other.com.conf"]);
        assert!(orphans(&temp_dir).is_empty());
    }

    #[test]
    fn test_registered_finds_ecc_behind_an_empty_plain_dir() {
        let temp_dir = TempDir::new().unwrap();
        make_acme_cert_dir(temp_dir.path(), "example.com", &[]);
        let dir = make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &["example.com.conf"]);
        assert_eq!(orphans(&temp_dir), [dir.join("example.com.conf")]);
    }

    #[test]
    fn test_registered_finds_both() {
        let temp_dir = TempDir::new().unwrap();
        let plain = make_acme_cert_dir(temp_dir.path(), "example.com", &["example.com.conf"]);
        assert_eq!(orphans(&temp_dir), [plain.join("example.com.conf")]);
        let ecc = make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &["example.com.conf"]);
        let confs = [plain, ecc].map(|dir| dir.join("example.com.conf"));
        assert_eq!(orphans(&temp_dir), confs);
    }

    #[test]
    fn test_registration_without_usable_acme_names_both() {
        let both = AcmeDir::both(Path::new(ACME_CONFIG_HOME), "example.com");
        let err = registration_without_usable_acme(&AcmeUnusable::Missing, &both, "example.com")
            .unwrap_err();
        for expected in [
            "/root/.acme.sh/example.com/example.com.conf and \
             /root/.acme.sh/example.com_ecc/example.com.conf register 'example.com' for renewal",
            "run `acme.sh --remove -d example.com` and `acme.sh --remove -d example.com --ecc`",
        ] {
            assert!(err.contains(expected), "{err}");
        }
    }

    /// An untrusted-fallback cause, as [`AcmeUnusable::of`] builds it.
    fn untrusted_cause() -> AcmeUnusable {
        AcmeUnusable::Untrusted(
            "refusing to run acme.sh at /root/.acme.sh/acme.sh: /root/.acme.sh/acme.sh \
            must not be group/world-writable (mode 0777)"
                .to_string(),
        )
    }

    #[test]
    fn test_acme_unusable_of_each_binary() {
        let found = AcmeBinary::Found(PathBuf::from("/usr/local/bin/acme.sh"));
        assert_eq!(AcmeUnusable::of(&found), None);
        assert_eq!(
            AcmeUnusable::of(&AcmeBinary::Missing),
            Some(AcmeUnusable::Missing)
        );
        let untrusted = AcmeBinary::Untrusted {
            fallback: PathBuf::from("/root/.acme.sh/acme.sh"),
            path: PathBuf::from("/root/.acme.sh/acme.sh"),
            reason: "must not be group/world-writable (mode 0777)".to_string(),
        };
        assert_eq!(AcmeUnusable::of(&untrusted), Some(untrusted_cause()));
    }

    #[test]
    fn test_registration_without_usable_acme_missing_without_conf() {
        assert_eq!(
            registration_without_usable_acme(&AcmeUnusable::Missing, &[], "example.com"),
            Ok(None)
        );
    }

    #[test]
    fn test_registration_without_usable_acme_missing_with_conf_fails_closed() {
        let conf = ecc_registration().conf();
        let err = registration_without_usable_acme(
            &AcmeUnusable::Missing,
            &[ecc_registration()],
            "example.com",
        )
        .unwrap_err();
        assert!(err.contains("acme.sh was not found"), "{err}");
        assert!(err.contains(ACME_SH_FALLBACK_PATH), "{err}");
        assert!(err.contains(&conf.display().to_string()), "{err}");
        assert!(err.contains("acme.sh --remove -d example.com"), "{err}");
    }

    #[test]
    fn test_registration_without_usable_acme_untrusted_without_conf_warns() {
        let warning = registration_without_usable_acme(&untrusted_cause(), &[], "example.com")
            .unwrap()
            .expect("a warning");
        assert!(
            warning.contains("refusing to run acme.sh at /root/.acme.sh/acme.sh"),
            "{warning}"
        );
        assert!(
            warning.contains("treating it as not registered"),
            "{warning}"
        );
    }

    #[test]
    fn test_registration_without_usable_acme_untrusted_with_conf_fails_closed() {
        let [rsa, _] = AcmeDir::both(Path::new(ACME_CONFIG_HOME), "example.com");
        let conf = rsa.conf();
        let err = registration_without_usable_acme(&untrusted_cause(), &[rsa], "example.com")
            .unwrap_err();
        assert!(err.contains("group/world-writable"), "{err}");
        assert!(err.contains(&conf.display().to_string()), "{err}");
        assert!(err.contains("acme.sh --remove -d example.com"), "{err}");
    }

    #[test]
    fn test_restore_acme_registration_fails_without_removed_conf() {
        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(temp_dir.path(), "example.com_ecc", &[]);

        let [_, ecc] = AcmeDir::both(temp_dir.path(), "example.com");
        let err = restore_acme_registration(&ecc).unwrap_err();
        assert!(err.contains("example.com"), "{err}");
        assert!(!cert_dir.join("example.com.conf").exists());
    }

    #[test]
    fn test_classify_acme_cert_dir_treats_unusable_certificate_as_expired() {
        if !command_exists("openssl") {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        let temp_dir = TempDir::new().unwrap();
        let cert_dir = make_acme_cert_dir(
            temp_dir.path(),
            "example.com_ecc",
            &["example.com.key", ACME_FULLCHAIN_FILE],
        );

        // `make_acme_cert_dir` writes placeholder content, so openssl cannot
        // read a validity period from the "certificate".
        assert_eq!(
            classify_acme_cert_dir(&cert_dir, "example.com", TEST_WEBROOT),
            AcmeCertificateState::Expired
        );
    }

    /// Makes a private key `name.key` and its certificate `name.cer` in `dir`.
    fn make_pair(dir: &Path, name: &str, algorithm: &[&str]) -> [PathBuf; 2] {
        let [cert, key] = ["cer", "key"].map(|end| dir.join(format!("{name}.{end}")));
        let made = Command::new("openssl")
            .args(["req", "-x509", "-nodes", "-subj", "/CN=a.test", "-newkey"])
            .args(algorithm)
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        [cert, key]
    }

    #[test]
    fn test_certificate_matches_only_its_own_key() {
        if !command_exists("openssl") {
            println!("openssl is not installed - skipping");
            return;
        }
        let dir = TempDir::new().unwrap();
        let ec = |curve: &'static str| ["ec", "-pkeyopt", curve];
        let p256 = ec("ec_paramgen_curve:prime256v1");
        let p384 = ec("ec_paramgen_curve:secp384r1");
        let pairs = [
            make_pair(dir.path(), "rsa1", &["rsa:2048"]),
            make_pair(dir.path(), "rsa2", &["rsa:2048"]),
            make_pair(dir.path(), "p256a", &p256),
            make_pair(dir.path(), "p256b", &p256),
            make_pair(dir.path(), "p384", &p384),
        ];
        for (i, [cert, _]) in pairs.iter().enumerate() {
            for (j, [_, key]) in pairs.iter().enumerate() {
                assert_eq!(certificate_matches_key(cert, key), i == j, "{i} {j}");
            }
        }
        let [cert, key] = &pairs[2];
        // As acme.sh writes it (`openssl ecparam -genkey`): parameters first.
        let old_format = dir.path().join("ecparam.key");
        let converted = Command::new("openssl")
            .args(["ec", "-param_enc", "named_curve", "-in"])
            .arg(key)
            .output()
            .unwrap();
        let params =
            b"-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n";
        fs::write(&old_format, [&params[..], &converted.stdout].concat()).unwrap();
        assert!(certificate_matches_key(cert, &old_format));
        // Of a chain, the first certificate counts.
        let chain = dir.path().join("chain.cer");
        let certs = [cert, &pairs[0][0]].map(|path| fs::read(path).unwrap());
        fs::write(&chain, certs.concat()).unwrap();
        assert!(certificate_matches_key(&chain, key));
        assert!(!certificate_matches_key(&chain, &pairs[0][1]));

        let garbage = dir.path().join("garbage");
        fs::write(&garbage, "no key").unwrap();
        for unusable in [&garbage, &dir.path().join("missing"), dir.path()] {
            assert!(!certificate_matches_key(cert, unusable), "{unusable:?}");
            assert!(!certificate_matches_key(unusable, key), "{unusable:?}");
        }
    }

    /// Nothing known is no reason for a new certificate; but one file that openssl
    /// cannot read is, whatever became of the other.
    #[test]
    fn test_public_key_tells_unknown_from_unreadable() {
        use PublicKey::*;
        let ample = Duration::from_secs(10);
        let run = |script| public_key(fake_acme(script), ample);
        assert_eq!(run("echo key; echo note >&2"), Known(b"key\n".to_vec()));
        assert_eq!(run("echo key; exit 1"), Unreadable);
        assert_eq!(run("kill -KILL $$"), Unknown);
        let hangs = public_key(fake_acme("sleep 60"), Duration::from_millis(200));
        assert_eq!(hangs, Unknown);
        let missing = public_key(Command::new("/nonexistent/e2sp-openssl"), ample);
        assert_eq!(missing, Unknown);

        let known = || Known(b"key".to_vec());
        for (cert, key, same) in [
            (known(), known(), true),
            (known(), Known(b"other".to_vec()), false),
            (known(), Unknown, true),
            (Unknown, known(), true),
            (Unknown, Unknown, true),
            (Unreadable, Unknown, false),
            (Unknown, Unreadable, false),
            (known(), Unreadable, false),
        ] {
            assert_eq!(same_public_key(&cert, &key), same, "{cert:?} {key:?}");
        }
    }

    /// Whether registered, removed or neither: only a new certificate helps.
    #[test]
    fn test_decide_cert_dir_state_reissues_if_the_key_does_not_match() {
        for registered in [false, true] {
            let facts = AcmeCertDirFacts {
                matches_key: false,
                registered,
                ..unregistered_facts(Some(REMOVED_CONF))
            };
            let state = decide_cert_dir_state(&facts, "example.com", TEST_WEBROOT);
            assert_eq!(state, AcmeCertificateState::Incomplete);
            assert!(state.forced_issuance_reason().is_some());
        }
    }

    #[test]
    fn test_is_certificate_expiring_within_window() {
        let temp_dir = TempDir::new().unwrap();
        let cert_path = temp_dir.path().join(ACME_FULLCHAIN_FILE);

        if !generate_self_signed_cert(&cert_path, 1) {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        // Valid right now, but not for another two days.
        assert!(!is_certificate_expiring(&cert_path, 0));
        assert!(is_certificate_expiring(&cert_path, 2 * 24 * 60 * 60));
    }

    #[test]
    fn test_run_expiry_check_tells_unknown_from_valid() {
        let ample = Duration::from_secs(10);
        let check = |script| run_expiry_check(fake_acme(script), ample);
        assert_eq!(check("exit 1"), CertificateExpiry::Expiring);
        assert_eq!(check("exit 0"), CertificateExpiry::Valid);
        assert_eq!(
            run_expiry_check(Command::new("/nonexistent/e2sp-openssl"), ample),
            CertificateExpiry::Unknown(
                "cannot start /nonexistent/e2sp-openssl: not found".to_string()
            )
        );
        let hung = fake_acme("sleep 30; exit 1");
        assert_eq!(
            run_expiry_check(hung, Duration::from_millis(300)),
            CertificateExpiry::Unknown(
                "openssl x509 timed out after 300 ms and was killed".to_string()
            )
        );
    }

    #[test]
    fn test_is_certificate_expiring_reads_the_leaf_of_a_full_chain() {
        // acme.sh's `fullchain.cer` holds the leaf followed by the intermediates.
        // The leaf is the one that has to decide, and misreading a chain would
        // force a needless re-issue of every certificate the tool ever reuses.
        let temp_dir = TempDir::new().unwrap();
        let leaf_path = temp_dir.path().join("leaf.pem");
        let intermediate_path = temp_dir.path().join("intermediate.pem");

        if !generate_self_signed_cert(&leaf_path, 90)
            || !generate_self_signed_cert(&intermediate_path, 3650)
        {
            println!("openssl is not installed - skipping certificate validity assertions");
            return;
        }

        let chain_path = temp_dir.path().join(ACME_FULLCHAIN_FILE);
        fs::write(
            &chain_path,
            format!(
                "{}{}",
                fs::read_to_string(&leaf_path).unwrap(),
                fs::read_to_string(&intermediate_path).unwrap()
            ),
        )
        .unwrap();

        assert!(!is_certificate_expiring(&chain_path, 0));
        // 100 days ahead the 90-day leaf is gone, even though the long-lived
        // intermediate in the same file is not.
        assert!(is_certificate_expiring(&chain_path, 100 * 24 * 60 * 60));
    }

    #[test]
    fn test_is_certificate_expiring_with_unreadable_certificate() {
        // An unparseable certificate is unusable and must be replaced, but when
        // openssl itself is missing nothing can be concluded, and the documented
        // degradation is to keep the certificate rather than force a re-issue.
        let temp_dir = TempDir::new().unwrap();
        let cert_path = temp_dir.path().join(ACME_FULLCHAIN_FILE);
        fs::write(&cert_path, "not a certificate").unwrap();

        if command_exists("openssl") {
            assert!(is_certificate_expiring(&cert_path, 0));
        } else {
            assert!(!is_certificate_expiring(&cert_path, 0));
        }
    }

    #[test]
    fn test_forced_issuance_reason_per_state() {
        // Only leftover state has to be overwritten with `--force`.
        assert!(
            AcmeCertificateState::Absent
                .forced_issuance_reason()
                .is_none()
        );
        assert!(
            AcmeCertificateState::Ready
                .forced_issuance_reason()
                .is_none()
        );
        assert!(
            AcmeCertificateState::Incomplete
                .forced_issuance_reason()
                .is_some()
        );
        assert!(
            AcmeCertificateState::Expired
                .forced_issuance_reason()
                .is_some()
        );
    }

    #[test]
    fn test_is_validation_failure_knows_every_release_wording() {
        for output in [
            // acme.sh 3.0.7
            "Invalid status, a.test:Verify error detail:Invalid response from http://a.test",
            // acme.sh 3.0.8 to 3.1.8
            "a.test: Invalid status. Verification error details: DNS problem: NXDOMAIN",
            "a.test: Invalid status, Verification error: \"error\":{}",
        ] {
            assert!(is_validation_failure(output), "{output}");
        }
        for output in [
            "",
            "Error creating new order. Le_OrderFinalize not found. {\"status\":429}",
            "Verification finished, beginning signing.\nSigning failed.",
        ] {
            assert!(!is_validation_failure(output), "{output}");
        }
    }

    #[test]
    fn test_describe_issuance_failure_for_verification_error() {
        let message = describe_issuance_failure(
            "example.com",
            "/var/www/html/example.com",
            "[Tue Apr 14 16:55:10 UTC 2026] example.com: Verify error: Invalid response",
        );

        assert!(message.contains("Domain verification failed for 'example.com'"));
        assert!(message.contains("/var/www/html/example.com"));
        assert!(message.contains("DNS has propagated"));
    }

    #[test]
    fn test_describe_issuance_failure_keeps_acme_output() {
        let message = describe_issuance_failure(
            "example.com",
            "/var/www/html/example.com",
            "[Tue Apr 14 16:55:10 UTC 2026] Domain key exists, do you want to overwrite it?",
        );

        assert!(message.contains("without producing a certificate"));
        assert!(message.contains("Domain key exists"));
    }

    #[test]
    fn test_nginx_certificate_paths() {
        let (privkey_path, fullchain_path) = nginx_certificate_paths("/etc/nginx/ssl/example.com");

        assert_eq!(privkey_path, "/etc/nginx/ssl/example.com/privkey.pem");
        assert_eq!(fullchain_path, "/etc/nginx/ssl/example.com/fullchain.pem");
    }

    // ===== generate_ssl Tests =====

    /// Tests that generate_ssl fails when SSL root is not configured
    #[test]
    fn test_generate_ssl_without_ssl_root() {
        let config = nginx::config::NginxConfig::new(
            "test.com".to_string(),
            "/var/www/html".to_string(),
            "/etc/nginx/conf.d".to_string(),
            false, // SSL disabled, so ssl_root will be None
        );

        let result = generate_ssl(&config, &config.root);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("SSL root path is not configured")
        );
    }

    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against the e2sp fake (Docker e2e image)
    fn test_generate_ssl_with_valid_config() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_generate_ssl_with_valid_config") {
            return;
        }
        let temp_dir = TempDir::new().unwrap();
        let ssl_dir = temp_dir.path().join("ssl");
        std::fs::create_dir(&ssl_dir).unwrap();

        let mut config = nginx::config::NginxConfig::new(
            "test.example.com".to_string(),
            temp_dir.path().to_str().unwrap().to_string(),
            temp_dir.path().to_str().unwrap().to_string(),
            false,
        );

        // Manually set SSL root for testing
        config.ssl_root = Some(ssl_dir.to_str().unwrap().to_string());

        // Check if acme.sh is available
        let acme_check = Command::new("which").arg("acme.sh").output();

        if acme_check.is_err() || !acme_check.unwrap().status.success() {
            // acme.sh not installed, test would fail expectedly
            let result = generate_ssl(&config, &config.root);
            assert!(result.is_err());
            assert!(result.unwrap_err().contains("acme.sh"));
        } else {
            // This would actually try to get a certificate
            // which would fail for test.example.com
            let result = generate_ssl(&config, &config.root);
            assert!(result.is_err());
            // Should fail with domain verification error
        }
    }

    #[test]
    fn test_generate_ssl_error_messages() {
        // Test that error messages are informative
        let mut config = nginx::config::NginxConfig::new(
            "test.local".to_string(),
            "/nonexistent/path".to_string(),
            "/etc/nginx/conf.d".to_string(),
            false,
        );

        // Test missing SSL root
        config.ssl_root = None;
        let result = generate_ssl(&config, &config.root);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("SSL root"));
        assert!(err.contains("not configured"));

        // Test with SSL root but invalid paths
        config.ssl_root = Some("/invalid/ssl/path".to_string());

        // Mock acme.sh not found
        if Command::new("acme.sh").output().is_err() {
            let result = generate_ssl(&config, &config.root);
            assert!(result.is_err());
            let err = result.unwrap_err();
            assert!(err.contains("acme.sh"));
            assert!(err.contains("installed"));
        }
    }

    // ===== Warning and Confirmation Tests =====

    #[test]
    fn test_print_ssl_warning_no_panic() {
        // Ensure function completes without panic for various inputs
        print_ssl_warning("example.com");
        print_ssl_warning("sub.example.com");
        print_ssl_warning("test-site.org");
        print_ssl_warning(""); // Empty domain
        print_ssl_warning("very-long-domain-name-that-exceeds-normal-length.example.com");
    }

    /// Tests that warning includes the actual domain name
    #[test]
    fn test_ssl_warning_output() {
        #![allow(unused_imports)]
        use std::io::{self, Write};
        use std::sync::Mutex;

        // Since we can't easily capture stdout in tests, we ensure no panic
        // In production code, you might use a writer trait for testability
        let test_domains = vec![
            "example.com",
            "test.local",
            "my-site.org",
            "subdomain.example.com",
        ];

        for domain in test_domains {
            // This ensures the function handles various domain formats
            print_ssl_warning(domain);
        }
    }

    // ===== Path Construction Tests =====

    #[test]
    fn test_ssl_certificate_paths() {
        let config = nginx::config::NginxConfig::new(
            "test.com".to_string(),
            "/var/www/html".to_string(),
            "/etc/nginx/conf.d".to_string(),
            true,
        );

        if let Some(ssl_root) = &config.ssl_root {
            // Test path construction that would be used in generate_ssl
            let privkey_path = format!("{}/privkey.pem", ssl_root);
            let fullchain_path = format!("{}/fullchain.pem", ssl_root);

            assert!(privkey_path.ends_with("/privkey.pem"));
            assert!(fullchain_path.ends_with("/fullchain.pem"));
            assert!(privkey_path.contains("test.com"));
            assert!(fullchain_path.contains("test.com"));
        } else {
            panic!("SSL root should be set when SSL is enabled");
        }
    }

    #[test]
    fn test_acme_command_construction() {
        // Test that commands are constructed correctly
        let site_name = "example.com";
        let webroot = "/var/www/html";

        // Test issue command arguments
        let issue_args = [
            "--issue",
            "-d",
            site_name,
            "--webroot",
            webroot,
            "--server",
            "letsencrypt",
        ];

        assert_eq!(issue_args[1], "-d");
        assert_eq!(issue_args[2], site_name);
        assert_eq!(issue_args[4], webroot);

        // Test install command arguments
        let privkey = "/etc/nginx/ssl/privkey.pem";
        let fullchain = "/etc/nginx/ssl/fullchain.pem";

        let install_args = vec![
            "--install-cert",
            "-d",
            site_name,
            "--key-file",
            privkey,
            "--fullchain-file",
            fullchain,
            "--reloadcmd",
            "sudo systemctl reload nginx",
            "--server",
            "letsencrypt",
        ];

        assert_eq!(install_args[0], "--install-cert");
        assert_eq!(install_args[2], site_name);
        assert_eq!(install_args[4], privkey);
        assert_eq!(install_args[6], fullchain);
    }

    // ===== Mock Command Tests =====

    /// Tests command execution error handling
    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against the e2sp fake (Docker e2e image)
    fn test_command_execution_errors() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_command_execution_errors") {
            return;
        }
        // Test with a command that doesn't exist
        let result = Command::new("nonexistent_command_12345")
            .arg("--test")
            .output();

        assert!(result.is_err());

        // Similar error should be caught in generate_ssl
        let config = nginx::config::NginxConfig::new(
            "test.com".to_string(),
            "/var/www/html".to_string(),
            "/etc/nginx/conf.d".to_string(),
            true,
        );

        // If acme.sh doesn't exist, generate_ssl should handle it gracefully
        let result = generate_ssl(&config, &config.root);
        if let Err(err) = result {
            // Should provide helpful error message
            assert!(!err.is_empty());
        }
    }

    // ===== Domain Validation Tests =====

    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against the e2sp fake (Docker e2e image)
    fn test_domain_name_handling() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_domain_name_handling") {
            return;
        }
        let test_domains = vec![
            ("simple.com", true),
            ("sub.domain.com", true),
            ("my-site.org", true),
            ("123.456.789.012", true), // IP address format
            ("localhost", true),
            ("test_underscore.com", true),
            ("", true), // Empty should be handled gracefully
            (
                "very-long-domain-name-with-many-subdomains.example.co.uk",
                true,
            ),
        ];

        for (domain, _should_work) in test_domains {
            let config = nginx::config::NginxConfig::new(
                domain.to_string(),
                "/var/www/html".to_string(),
                "/etc/nginx/conf.d".to_string(),
                true,
            );

            // Function should handle any domain format without panicking
            let _ = generate_ssl(&config, &config.root);
        }
    }

    // ===== Output Formatting Tests =====

    #[test]
    fn test_colored_output() {
        use colored::*;

        // Force colorization on so the assertions are deterministic regardless of
        // TTY detection or the NO_COLOR environment variable.
        colored::control::set_override(true);

        // Test that colored output works correctly
        let test_string = "Test".bright_blue();
        assert!(test_string.to_string().len() > 4); // Includes ANSI codes

        let warning = "Warning".bright_yellow();
        assert!(warning.to_string().len() > 7);

        let success = "Success".bright_green();
        assert!(success.to_string().len() > 7);

        colored::control::unset_override();
    }

    // ===== SSL Certificate Validation Tests =====

    #[test]
    #[ignore] // Requires actual certificates
    fn test_certificate_file_validation() {
        use std::fs;

        let temp_dir = TempDir::new().unwrap();
        let ssl_root = temp_dir.path().join("ssl");
        fs::create_dir(&ssl_root).unwrap();

        // Create mock certificate files
        let privkey_path = ssl_root.join("privkey.pem");
        let fullchain_path = ssl_root.join("fullchain.pem");

        // Mock PEM content (not valid certs, just for testing file handling)
        let mock_privkey = "-----BEGIN PRIVATE KEY-----\nMOCK_KEY\n-----END PRIVATE KEY-----";
        let mock_cert = "-----BEGIN CERTIFICATE-----\nMOCK_CERT\n-----END CERTIFICATE-----";

        fs::write(&privkey_path, mock_privkey).unwrap();
        fs::write(&fullchain_path, mock_cert).unwrap();

        // Verify files exist and have content
        assert!(privkey_path.exists());
        assert!(fullchain_path.exists());

        let privkey_content = fs::read_to_string(&privkey_path).unwrap();
        assert!(privkey_content.contains("BEGIN PRIVATE KEY"));

        let cert_content = fs::read_to_string(&fullchain_path).unwrap();
        assert!(cert_content.contains("BEGIN CERTIFICATE"));

        // Check permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // Set restrictive permissions on private key
            let mut perms = fs::metadata(&privkey_path).unwrap().permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&privkey_path, perms).unwrap();

            // Verify permissions
            let metadata = fs::metadata(&privkey_path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        }
    }

    // ===== Utility Function Tests =====

    /// Helper function to check if a command exists
    fn command_exists(cmd: &str) -> bool {
        Command::new("which")
            .arg(cmd)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[test]
    fn test_acme_sh_availability() {
        let has_acme = command_exists("acme.sh");

        if has_acme {
            println!("acme.sh is installed");

            // Test version command
            let version_result = Command::new("acme.sh").arg("--version").output();

            assert!(version_result.is_ok());
            if let Ok(output) = version_result {
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(stdout.contains("acme.sh") || stdout.contains("v"));
            }
        } else {
            println!("acme.sh is not installed - some tests will be skipped");
        }
    }

    #[test]
    fn test_nginx_reload_command() {
        // Test that the nginx reload command is properly formatted
        let reload_cmd = "sudo systemctl reload nginx";

        // Verify it contains necessary components
        assert!(reload_cmd.contains("nginx"));
        assert!(reload_cmd.contains("reload") || reload_cmd.contains("restart"));

        // On systems with systemctl
        if command_exists("systemctl") {
            // Check if nginx service exists (won't actually reload)
            let status = Command::new("systemctl")
                .args(["status", "nginx"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();

            if status.is_ok() {
                println!("nginx service is available via systemctl");
            }
        }
    }

    // ===== Error Recovery Tests =====

    #[test]
    #[ignore] // Runs `acme.sh --issue`: only against the e2sp fake (Docker e2e image)
    fn test_ssl_generation_error_recovery() {
        let _root = root_test_lock();
        if !fake_acme_or_skip("test_ssl_generation_error_recovery") {
            return;
        }
        // Test that partial SSL generation can be recovered from
        let temp_dir = TempDir::new().unwrap();
        let ssl_dir = temp_dir.path().join("ssl");
        fs::create_dir(&ssl_dir).unwrap();

        let mut config = nginx::config::NginxConfig::new(
            "test-recovery.com".to_string(),
            temp_dir.path().to_str().unwrap().to_string(),
            temp_dir.path().to_str().unwrap().to_string(),
            false,
        );
        config.ssl_root = Some(ssl_dir.to_str().unwrap().to_string());

        // First attempt fails
        let result1 = generate_ssl(&config, &config.root);
        assert!(result1.is_err());

        // Second attempt should also handle the state gracefully
        let result2 = generate_ssl(&config, &config.root);
        assert!(result2.is_err());

        // No panic or state corruption
    }
}
