//! The `--ssl` step of `update`: certificate, HTTPS block, and their undo.

use std::fs;
use std::io;
use std::path::Path;

use super::Host;
use super::challenge::{AddedLocations, ChallengeHost};
use super::nginx::{read_nginx_config_backup, restore_nginx_config};
use crate::cli::commands::{leftover_hint, ssl_dir_in_use_lines};
use crate::cli::outcome::{ErrorCode, RollbackStep, SiteState, StepCode, WarningCode};
use crate::cli::update_steps::StepError;
use crate::constants::{ACME_CHALLENGE_ROOT, NGINX_CONF_PREFIX};
use crate::nginx::conf_scan::config_uses_path;
use crate::nginx::dir_use::all_dir_users;
use crate::nginx::https_block::{has_tls, is_https_block_disabled};
use crate::nginx::{self, append_to_nginx_file};
use crate::utils::acme_dir::EarlierRegistrations;
use crate::utils::diag::{self, error_line};
use crate::utils::sites::{self, FileCreationError, get_sudo_user};
use crate::utils::ssl::{self, AcmeRollbackAction};
use crate::utils::term::out;
use crate::utils::wp_setup::config_has_https;

/// The programs the step runs. A trait, so that the tests can make each of them
/// fail.
pub(super) trait SslHost: ChallengeHost {
    /// See [`all_dir_users`].
    fn dir_users(&self, dir: &str) -> Result<Vec<String>, String>;
    /// See [`ssl::registrations_before_run`].
    fn registrations(&self, site_name: &str) -> Result<EarlierRegistrations, String>;
    /// See [`ssl::generate_ssl`].
    fn issue(&self, nginx_config: &nginx::config::NginxConfig) -> Result<(), String>;
    /// See [`ssl::rollback_acme_registration`].
    fn unregister(
        &self,
        site_name: &str,
        before: &EarlierRegistrations,
    ) -> Result<AcmeRollbackAction, String>;
}

impl SslHost for Host {
    fn dir_users(&self, dir: &str) -> Result<Vec<String>, String> {
        all_dir_users(dir)
    }

    fn registrations(&self, site_name: &str) -> Result<EarlierRegistrations, String> {
        ssl::registrations_before_run(site_name)
    }

    fn issue(&self, nginx_config: &nginx::config::NginxConfig) -> Result<(), String> {
        ssl::generate_ssl(nginx_config, ACME_CHALLENGE_ROOT)
    }

    fn unregister(
        &self,
        site_name: &str,
        before: &EarlierRegistrations,
    ) -> Result<AcmeRollbackAction, String> {
        ssl::rollback_acme_registration(site_name, before)
    }
}

/// Refuses a site that has SSL already, before anything is changed.
///
/// # Arguments
///
/// * `host` - Runs acme.sh and nginx.
/// * `nginx_config` - The site; see [`update_with_ssl`].
///
/// # Returns
///
/// How acme.sh tracks the site already.
///
/// # Errors
///
/// Already printed: [`refuse_existing_ssl`], [`acme_registration_before_update`].
pub(super) fn check_ssl_fits(
    host: &impl SslHost,
    nginx_config: &nginx::config::NginxConfig,
) -> Result<EarlierRegistrations, StepError> {
    refuse_existing_ssl(host, nginx_config, &nginx_config.ssl_dir())?;
    out!("Attempting to enable SSL for this site...");
    acme_registration_before_update(host, &nginx_config.site_name)
}

/// Adds SSL/HTTPS support to an existing HTTP-only site.
///
/// Issues a Let's Encrypt certificate, installs it into the site's SSL
/// directory, and appends the HTTPS server block to the site's Nginx config.
/// Nginx is **not** reloaded here: [`super::update_site`] validates and reloads once
/// every requested sub-step has run.
///
/// # Arguments
///
/// * `host` - Runs acme.sh and nginx.
/// * `nginx_config` - The site's Nginx configuration; must be built with SSL
///   enabled so `ssl_root` is set, and with the site's resolved PHP version
///   (see [`super::update_site`]) so the HTTPS block matches the HTTP block.
/// * `before` - From [`check_ssl_fits`].
/// * `locations` - From [`serve_challenges`](super::challenge::serve_challenges),
///   which must have succeeded; taken back after a failure if possible.
///
/// # Errors
///
/// Already printed, see Rollback Behavior: `ssl_failed` without a
/// certificate; `filesystem_failed` if the directory or the config cannot be
/// changed; `nginx_config_failed` if `nginx -t` rejects the HTTPS block. If the
/// block could not be taken out again the failure is `ConfigLeftModified`, and
/// [`super::nginx::finish_update`] retries the restore.
///
/// # Process Flow
///
/// 1. **Pre-flight**: [`check_ssl_fits`], then
///    [`serve_challenges`](super::challenge::serve_challenges), called before.
/// 2. **Certificate**: creates `/etc/nginx/ssl/{site_name}/` (mode 750), issues
///    and installs the certificate via [`ssl::generate_ssl`], then hands the
///    directory to `{sudo_user}:root` (a failure here is reported, not fatal).
/// 3. **Nginx**: backs up the current config (right before editing it, so
///    nothing written during issuance is lost on rollback), appends exactly one
///    HTTPS server block (`listen 443 ssl http2`, certificate paths, TLS 1.2/1.3
///    settings, the same site locations and PHP-FPM handler) and validates it
///    with `nginx -t`.
///
/// The HTTP block is left untouched: no HTTP → HTTPS redirect and no security
/// headers are added, so the site stays reachable on both ports.
///
/// # Files Modified
///
/// ```text
/// /etc/nginx/conf.d/{site_name}.conf     # HTTPS server block appended
/// /etc/nginx/ssl/{site_name}/
/// ├── privkey.pem                        # Private key (installed by acme.sh)
/// └── fullchain.pem                      # Certificate chain (installed by acme.sh)
/// ```
///
/// # Rollback Behavior
///
/// - Issuance fails → the SSL directory created by this step is removed.
/// - Backup read, append, or post-append `nginx -t` fails → the Nginx config is
///   restored from the backup (when it was taken), then the SSL directory is
///   removed so a later `update --ssl` is not blocked by leftover certificate
///   files. If the restore itself fails, the certificates are kept because the
///   config still references them.
/// - Whenever the SSL directory is removed, the acme.sh registration is
///   removed too (`acme.sh --remove`, best effort) if this update created it.
///   A registration that predates the update is kept (acme.sh still tracks it,
///   with this update's install paths and reload command): re-run
///   `update --ssl` to reuse it, or run `e2sp delete` /
///   `acme.sh --remove -d <site> [--ecc]` to stop renewals. acme.sh keeps the
///   certificate files either way.
/// - Last, the challenge locations are taken back, but only if acme.sh has no
///   registration: else they stay, as its renewals may need them.
///
/// # Prerequisites
///
/// - DNS for the domain points to this server and port 80 is reachable
///   (HTTP-01 challenge)
/// - acme.sh is installed for root (see [`ssl::generate_ssl`])
///
/// # See Also
///
/// * [`ExistingSsl::find`] - Detects an existing HTTPS block
/// * [`super::nginx::NginxHost::check`] - Validates Nginx syntax
pub(super) fn update_with_ssl(
    host: &impl SslHost,
    nginx_config: &nginx::config::NginxConfig,
    before: &EarlierRegistrations,
    locations: &mut AddedLocations,
) -> Result<(), StepError> {
    let site_name = &nginx_config.site_name;

    // Invariant: update_site builds the config with SSL enabled, so ssl_root is Some
    let ssl_root = nginx_config.ssl_root.as_ref().unwrap();

    if let Err(mut error) = create_ssl_directory(ssl_root) {
        error.state = error.state.max(locations.take_back(host, nginx_config));
        return Err(error);
    }
    if let Err(e) = host.issue(nginx_config) {
        error_line(&format!("✗ SSL generation failed: {e}"));
        locations.report_doubt();
        remove_ssl_directory(ssl_root);
        let state = undo_registration(host, nginx_config, before, locations);
        return Err(StepError::undone(ErrorCode::SslFailed, state));
    }
    out!("✓ SSL certificates generated and installed successfully");
    hand_over_ssl_directory(ssl_root);

    let Ok(original_nginx_config) = read_nginx_config_backup(nginx_config) else {
        // Config untouched, so only the installed certificates need undoing
        remove_ssl_directory(ssl_root);
        let state = undo_registration(host, nginx_config, before, locations);
        return Err(StepError::undone(ErrorCode::FilesystemFailed, state));
    };
    if let Err(code) = add_https_block(host, nginx_config) {
        // A failed restore keeps the certs (the config uses them): keep acme.sh's too
        let restored = rollback_https_update(nginx_config, ssl_root, &original_nginx_config)
            .map(|()| undo_registration(host, nginx_config, before, locations));
        return Err(StepError::after_restore(code, restored));
    }

    out!("✓ SSL successfully enabled for site '{}'", site_name);
    Ok(())
}

/// Appends the HTTPS block and checks the result.
///
/// # Errors
///
/// `filesystem_failed` or `nginx_config_failed`; the caller must restore the
/// backup.
fn add_https_block(
    host: &impl SslHost,
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), ErrorCode> {
    append_https_block(nginx_config).map_err(|()| ErrorCode::FilesystemFailed)?;
    validate_https_block(host).map_err(|()| ErrorCode::NginxConfigFailed)
}

/// Removes the acme.sh registration of a failed step, then, if there is none, the
/// challenge locations it added: never the other way round.
///
/// # Arguments
///
/// * `host` - Runs acme.sh and nginx.
/// * `nginx_config` - The site being updated; its HTTPS block and SSL directory are
///   gone.
/// * `before`, `locations` - See [`update_with_ssl`].
///
/// # Returns
///
/// What the step has left ([`undone_state`]). Locations that stay for a
/// registration from before the update do not count: they do no harm.
fn undo_registration(
    host: &impl SslHost,
    nginx_config: &nginx::config::NginxConfig,
    before: &EarlierRegistrations,
    locations: &mut AddedLocations,
) -> SiteState {
    let released = release_acme_registration(host, &nginx_config.site_name, before);
    let state = undone_state(&nginx_config.ssl_dir(), released.is_ok());
    if let Ok(AcmeRollbackAction::Unregister | AcmeRollbackAction::Nothing) = released {
        return state.max(locations.take_back(host, nginx_config));
    }
    if locations.are_there() {
        error_line(
            "  The new lines for ACME challenges stay in the Nginx config: acme.sh may need them to renew the certificate.",
        );
    }
    state
}

/// What a failed step left, apart from the config, after its undo.
///
/// # Arguments
///
/// * `ssl_root` - The SSL directory it created. Looked up on the disk.
/// * `released` - Whether nothing of this step is left in acme.sh.
///
/// # Returns
///
/// `RolledBack` only if the directory is certainly gone, too; else `Partial`.
fn undone_state(ssl_root: &str, released: bool) -> SiteState {
    let gone = fs::symlink_metadata(ssl_root).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
    if gone && released {
        SiteState::RolledBack
    } else {
        SiteState::Partial
    }
}

/// What a site's config already has of SSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExistingSsl {
    /// e2sp's HTTPS block, commented out.
    Disabled,
    /// TLS that e2sp did not write, or does not recognise any more: edited, on
    /// another port, with another certificate.
    Block,
    /// No HTTPS block, but e2sp's marker of one or a mention of the site's SSL
    /// directory, maybe in a comment.
    Mention,
}

impl ExistingSsl {
    /// Looks for it (pure).
    ///
    /// # Arguments
    ///
    /// * `config` - The site's Nginx config.
    /// * `ssl_root` - Its SSL directory.
    fn find(config: &str, ssl_root: &str) -> Option<Self> {
        let mentions =
            || config_has_https(config) || config_uses_path(config, ssl_root, NGINX_CONF_PREFIX);
        if is_https_block_disabled(config) {
            Some(Self::Disabled)
        } else if has_tls(config) {
            Some(Self::Block)
        } else if mentions() {
            Some(Self::Mention)
        } else {
            None
        }
    }

    /// Why `--ssl` is refused, and what to do (pure). The directory may only be
    /// removed once the config does not name it any more.
    ///
    /// # Arguments
    ///
    /// * `site_name` - The site.
    /// * `ssl_root` - Its SSL directory.
    fn refusal(self, site_name: &str, ssl_root: &str) -> [String; 2] {
        let (found, remedy) = match self {
            Self::Disabled => (
                "has e2sp's HTTPS block, but commented out".to_string(),
                "Enable that block again (or remove it), run".to_string(),
            ),
            Self::Block => (
                "has an HTTPS block that e2sp does not recognise".to_string(),
                format!(
                    "If that block was edited or uses a certificate other than {ssl_root}/fullchain.pem: restore it (or remove it), run"
                ),
            ),
            Self::Mention => (
                format!(
                    "has no HTTPS block, but e2sp's marker of one or a reference to {ssl_root}"
                ),
                "Take those lines out of the config (comments too), run".to_string(),
            ),
        };
        [
            format!(
                "✗ SSL seems to already exist for site '{site_name}' (its config {found}). Cannot update."
            ),
            format!("  {remedy} `sudo nginx -t && sudo systemctl reload nginx`, then retry."),
        ]
    }

    /// The error of the refused step (pure). Without an HTTPS block, `--ssl` is
    /// what the site still needs: it belongs into the command that is printed for
    /// a skipped `--setup` ([`crate::cli::update_steps::StepFailure::AlreadyPresent`] keeps it out).
    fn error(self) -> StepError {
        match self {
            Self::Disabled => StepError::https_not_working(),
            Self::Block => StepError::already_enabled(),
            Self::Mention => StepError::unchanged(ErrorCode::AlreadyEnabled),
        }
    }
}

/// Refuses `update --ssl` when SSL was (partially) set up already, before
/// anything is changed.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `nginx_config` - The site being updated.
/// * `ssl_root` - The site's SSL directory.
///
/// # Errors
///
/// Already reported: `https_not_working` or `already_enabled` if the config has
/// something of SSL ([`ExistingSsl`]); `filesystem_failed` if the config cannot be read; or see
/// [`refuse_ssl_directory`].
fn refuse_existing_ssl(
    host: &impl SslHost,
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
) -> Result<(), StepError> {
    let site_name = &nginx_config.site_name;
    let config = read_nginx_config_backup(nginx_config)
        .map_err(|()| StepError::unchanged(ErrorCode::FilesystemFailed))?;
    if let Some(existing) = ExistingSsl::find(&config, ssl_root) {
        let lines = existing.refusal(site_name, ssl_root);
        lines.iter().for_each(|line| error_line(line));
        return Err(existing.error());
    }
    refuse_ssl_directory(host, site_name, ssl_root)
}

/// Refuses an SSL directory that is there although the site's config does not
/// name it: a killed `--ssl` leaves one, maybe empty, and a restore keeps it.
/// Anything at the path counts, a dangling symlink too.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `site_name` - The site being updated.
/// * `ssl_root` - Its SSL directory.
///
/// # Errors
///
/// Already reported: `files_in_use` if any other config uses it, or that cannot
/// be checked; `leftovers_found` if none does, and only then with the command
/// that removes it; `filesystem_failed` if the path cannot be looked up.
fn refuse_ssl_directory(
    host: &impl SslHost,
    site_name: &str,
    ssl_root: &str,
) -> Result<(), StepError> {
    match fs::symlink_metadata(ssl_root) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            error_line(&format!(
                "✗ Cannot check whether the SSL directory '{ssl_root}' already exists: {e}"
            ));
            return Err(StepError::unchanged(ErrorCode::FilesystemFailed));
        }
    }
    let (code, lines) = match ssl_dir_in_use_lines(&host.dir_users(ssl_root)) {
        Some(why) => {
            let headline = format!(
                "✗ SSL cannot be enabled for site '{site_name}': its SSL directory '{ssl_root}' already exists. Cannot update."
            );
            let lines = std::iter::once(headline).chain(why).collect();
            (ErrorCode::FilesInUse, lines)
        }
        None => {
            let certificates = ssl::check_if_ssl_files_exist(ssl_root);
            let lines = unused_directory_lines(site_name, ssl_root, certificates);
            (ErrorCode::LeftoversFound, lines)
        }
    };
    lines.iter().for_each(|line| error_line(line));
    Err(StepError::unchanged(code))
}

/// Message for an SSL directory that no Nginx config uses (pure).
///
/// # Arguments
///
/// * `site_name` - The site being updated.
/// * `ssl_root` - Its SSL directory.
/// * `certificates` - It has certificate files.
fn unused_directory_lines(site_name: &str, ssl_root: &str, certificates: bool) -> Vec<String> {
    if certificates {
        return vec![
            format!(
                "✗ SSL seems to already exist for site '{site_name}': certificate files are in '{ssl_root}' but its config has no HTTPS block. Cannot update."
            ),
            format!(
                "  If they are left over (e.g. kept by a restored update), remove them, then retry: sudo rm -r {ssl_root}"
            ),
        ];
    }
    vec![
        format!(
            "✗ SSL cannot be enabled for site '{site_name}': '{ssl_root}' already exists, without certificate files. Cannot update."
        ),
        format!(
            "  No Nginx config uses it. If it is left over (e.g. from an update that was killed), remove it, then retry: sudo rm -r {ssl_root}"
        ),
    ]
}

/// Checks whether acme.sh tracks the site before `update --ssl` runs it, so a
/// failure only unregisters what this update registered.
///
/// # Arguments
///
/// * `host` - Runs acme.sh.
/// * `site_name` - The site being updated.
///
/// # Errors
///
/// `ssl_failed` if acme.sh could not be run (reported); nothing was changed yet.
fn acme_registration_before_update(
    host: &impl SslHost,
    site_name: &str,
) -> Result<EarlierRegistrations, StepError> {
    host.registrations(site_name).map_err(|e| {
        error_line(&format!("✗ SSL generation failed: {e}"));
        StepError::unchanged(ErrorCode::SslFailed)
    })
}

/// Rolls back the acme.sh registration after a failed `update --ssl`, best
/// effort (see [`ssl::rollback_acme_registration`]); for a
/// registration that predates the update, explains what acme.sh still does.
///
/// # Arguments
///
/// * `host` - Runs acme.sh.
/// * `site_name` - The site being updated.
/// * `before` - From [`acme_registration_before_update`].
///
/// # Returns
///
/// What was done, so whether acme.sh has a registration now. An earlier one is not
/// of this update; it is not recorded as taken back either.
///
/// # Errors
///
/// One of this update may be left (reported).
fn release_acme_registration(
    host: &impl SslHost,
    site_name: &str,
    before: &EarlierRegistrations,
) -> Result<AcmeRollbackAction, String> {
    let released = host.unregister(site_name, before);
    let step = StepCode::AcmeRegistration;
    match &released {
        Ok(AcmeRollbackAction::KeepPreExisting) => {
            ssl::print_acme_tracking_note(site_name, before, "update");
        }
        Ok(AcmeRollbackAction::UnregisterBesideEarlier) => {
            diag::record_undone(RollbackStep::done(step));
            ssl::print_acme_tracking_note(site_name, before, "update");
        }
        Ok(AcmeRollbackAction::Unregister | AcmeRollbackAction::Nothing) => {
            diag::record_undone(RollbackStep::done(step));
        }
        Err(cause) => diag::record_undone(RollbackStep::failed(step, cause)),
    }
    released
}

/// Creates the site's SSL directory.
///
/// After a later failure it is removed recursively. That can only delete what
/// this step created because:
/// - `ssl_root` is `/etc/nginx/ssl/{site_name}` with a site name already
///   validated as an RFC 1035 domain, so it cannot traverse elsewhere;
/// - [`sites::create_directory_if_not_exists`] refuses a path that already
///   exists (a directory, file, or symlink), so the directory is always new;
/// - `std::fs::remove_dir_all` removes symlinks inside it without following
///   them.
///
/// # Errors
///
/// `filesystem_failed` (already reported).
fn create_ssl_directory(ssl_root: &str) -> Result<(), StepError> {
    if let Err(e) = sites::create_directory_if_not_exists(ssl_root, Some(0o750)) {
        error_line(&format!("✗ Failed to create SSL directory: {e}"));
        if let Some(hint) = leftover_hint(&e) {
            error_line(&hint);
        }
        return Err(directory_error(&e));
    }
    out!("✓ SSL directory created successfully");
    Ok(())
}

/// The step's error for an SSL directory that was not created (pure): it is
/// `partial` only if this run's own directory could not be removed again.
fn directory_error(error: &FileCreationError) -> StepError {
    let code = ErrorCode::FilesystemFailed;
    match error {
        FileCreationError::Leftover { .. } => StepError::partial(code),
        _ => StepError::unchanged(code),
    }
}

/// Hands the SSL directory to `{sudo_user}:root`, matching what `spawn` does.
///
/// A failure is only a warning: Nginx's master process runs as root and can
/// still read the certificates, so HTTPS works either way.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory.
fn hand_over_ssl_directory(ssl_root: &str) {
    let current_user = get_sudo_user();
    if let Err(e) = sites::set_path_owner_recursive(Some(&current_user), Some("root"), ssl_root) {
        let text = format!(
            "✗ Failed to set SSL directory ownership: {e}\n  \
             HTTPS still works; fix it with: sudo chown -R {current_user}:root {ssl_root}"
        );
        let code = WarningCode::SslOwnershipFailed;
        diag::warn(code, Some(Path::new(ssl_root)), &text);
    }
}

/// Appends the HTTPS server block to the site's config, exactly once.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file receives the HTTPS block;
///   must have `ssl_root` set.
///
/// # Returns
///
/// * `Ok(())` - The block was appended
/// * `Err(())` - Appending failed (already reported); the caller must restore
///   the backup
fn append_https_block(nginx_config: &nginx::config::NginxConfig) -> Result<(), ()> {
    let https_config = nginx_config.generate_config(nginx::config::NginxProtocol::Https);
    if let Err(e) = append_to_nginx_file(&nginx_config.nginx_config_file_path, &https_config) {
        error_line(&format!(
            "✗ Failed to update Nginx configuration file for HTTPS: {e}"
        ));
        return Err(());
    }
    out!("✓ Nginx configuration file updated for HTTPS successfully");
    Ok(())
}

/// Checks the configuration with `nginx -t` right after the HTTPS append.
///
/// # Arguments
///
/// * `host` - Runs nginx.
///
/// # Returns
///
/// * `Ok(())` - Nginx accepts the configuration
/// * `Err(())` - Validation failed (already reported); the caller must restore
///   the backup
fn validate_https_block(host: &impl SslHost) -> Result<(), ()> {
    host.check().map_err(|e| {
        error_line(&format!(
            "✗ Nginx configuration validation failed after SSL update: {e}"
        ));
    })
}

/// Undoes a failed HTTPS append: restores the Nginx config, then drops the
/// installed certificates.
///
/// The SSL directory is removed only once the config no longer references it;
/// if the restore fails the certificates are kept so the half-written config
/// is not made worse by pointing at missing files. The acme.sh registration
/// is left to the caller (`update_with_ssl`).
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is restored.
/// * `ssl_root` - The site's SSL directory, created by this update.
/// * `original_nginx_config` - The config contents read before the append.
///
/// # Returns
///
/// * `Ok(())` - The config was restored
/// * `Err(())` - The restore failed (reported); the SSL directory was kept
fn rollback_https_update(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
    original_nginx_config: &str,
) -> Result<(), ()> {
    if restore_nginx_config(nginx_config, original_nginx_config).is_err() {
        error_line(&format!("  SSL files kept in '{ssl_root}'."));
        return Err(());
    }
    remove_ssl_directory(ssl_root);
    Ok(())
}

/// What [`remove_ssl_directory`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SslDirCleanup {
    /// The directory existed and was removed.
    Removed,
    /// There was no directory to remove.
    Absent,
    /// Removal failed (already reported).
    Failed,
}

/// Removes the SSL directory created by `update_with_ssl`, reporting and
/// recording the outcome.
///
/// Recursive (a symlink is removed, never followed), because after installation
/// the directory holds the certificate files, which `std::fs::remove_dir` would
/// refuse to delete. acme.sh's own certificate state is left intact.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory.
///
/// # Returns
///
/// Whether the directory was removed, absent, or could not be removed.
fn remove_ssl_directory(ssl_root: &str) -> SslDirCleanup {
    let step = StepCode::SslDirectory;
    match sites::remove_directory_if_present(ssl_root) {
        Ok(true) => {
            out!("✓ SSL directory '{}' removed", ssl_root);
            diag::record_undone(RollbackStep::done(step));
            SslDirCleanup::Removed
        }
        Ok(false) => {
            out!("  No SSL directory to remove at '{}'", ssl_root);
            diag::record_undone(RollbackStep::done(step));
            SslDirCleanup::Absent
        }
        Err(e) => {
            error_line(&format!("✗ Failed to remove SSL directory: {e}"));
            error_line("  Remove it manually before retrying `update --ssl`.");
            diag::record_undone(RollbackStep::failed(step, &e.to_string()));
            SslDirCleanup::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ORIGINAL_CONFIG, config_in, nginx_writable_tmp};
    use super::*;
    use crate::cli::update::challenge::serve_challenges;
    use crate::cli::update::nginx::NginxHost;
    use crate::cli::update_steps::StepFailure;
    use crate::constants::NGINX_HTTPS_CONFIG_MARKER;
    use crate::nginx::ReloadError;
    use crate::nginx::config::ConfigCheckError;
    use crate::utils::acme_dir::AcmeDir;
    use std::cell::Cell;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// A [`FileCreationError::Leftover`] for `path`.
    fn leftover_error(path: &str) -> FileCreationError {
        FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("disk full".into())),
            path: path.into(),
            reason: "I/O error".into(),
        }
    }

    /// Creates a non-empty SSL directory under `tmp`, like an installed cert.
    fn make_ssl_dir(tmp: &TempDir) -> std::path::PathBuf {
        let ssl_root = tmp.path().join("ssl");
        fs::create_dir(&ssl_root).expect("create ssl dir");
        fs::write(ssl_root.join("privkey.pem"), "key").expect("write key");
        fs::write(ssl_root.join("fullchain.pem"), "cert").expect("write cert");
        ssl_root
    }

    #[test]
    fn test_remove_ssl_directory_deletes_non_empty_directory() {
        let tmp = TempDir::new().expect("create temp dir");
        let ssl_root = make_ssl_dir(&tmp);

        let cleanup = remove_ssl_directory(ssl_root.to_str().expect("utf-8 path"));

        assert_eq!(cleanup, SslDirCleanup::Removed);
        assert!(!ssl_root.exists());
    }

    #[test]
    fn test_remove_ssl_directory_on_missing_directory_does_not_fail() {
        let tmp = TempDir::new().expect("create temp dir");
        let ssl_root = tmp.path().join("missing");

        let cleanup = remove_ssl_directory(ssl_root.to_str().expect("utf-8 path"));

        assert_eq!(cleanup, SslDirCleanup::Absent);
        assert!(tmp.path().exists());
    }

    #[test]
    fn test_rollback_https_update_restores_config_and_removes_ssl_dir() {
        // Under /tmp: the restore goes through overwrite_nginx_file, which only
        // writes inside its allowed Nginx directories (macOS defaults to /var/folders)
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, "half-written https block")
            .expect("write config");
        let ssl_root = make_ssl_dir(&tmp);

        let result = rollback_https_update(&config, ssl_root.to_str().unwrap(), ORIGINAL_CONFIG);

        assert_eq!(result, Ok(()));
        let restored = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert_eq!(restored, ORIGINAL_CONFIG);
        assert!(!ssl_root.exists());
    }

    #[test]
    fn test_rollback_https_update_keeps_ssl_dir_when_restore_fails() {
        let tmp = TempDir::new().expect("create temp dir");
        // The config's parent directory does not exist, so the restore write fails
        let config = config_in(&tmp.path().join("missing-conf-dir"));
        let ssl_root = make_ssl_dir(&tmp);

        let result = rollback_https_update(&config, ssl_root.to_str().unwrap(), ORIGINAL_CONFIG);

        assert_eq!(result, Err(()));
        assert!(ssl_root.join("privkey.pem").exists());
        assert!(ssl_root.join("fullchain.pem").exists());
    }

    #[test]
    fn test_append_https_block_appends_exactly_one_block() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(append_https_block(&config), Ok(()));

        let content = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert!(content.starts_with(ORIGINAL_CONFIG));
        // One block = one opening + one closing marker
        assert_eq!(content.matches(NGINX_HTTPS_CONFIG_MARKER).count(), 2);
        assert_eq!(content.matches("listen 443").count(), 1);
    }

    #[test]
    fn test_append_https_block_to_missing_file_fails() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());

        assert_eq!(append_https_block(&config), Err(()));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
    }

    #[test]
    fn test_refuse_existing_ssl_distinguishes_https_block_from_leftover_files() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let ssl_root = make_ssl_dir(&tmp).to_string_lossy().into_owned();
        let empty_dir = tmp.path().join("no-ssl").to_string_lossy().into_owned();
        fs::write(&config.nginx_config_file_path, "server {}").unwrap();
        assert_eq!(refuse_existing_ssl(&working(), &config, &empty_dir), Ok(()));
        assert_eq!(
            refuse_existing_ssl(&working(), &config, &ssl_root),
            Err(StepError::unchanged(ErrorCode::LeftoversFound))
        );
        let https = "server {}\nserver { listen 443 ssl; ssl_certificate /x/fullchain.pem; }";
        fs::write(&config.nginx_config_file_path, https).unwrap();
        assert_eq!(
            refuse_existing_ssl(&working(), &config, &empty_dir),
            Err(StepError::already_enabled())
        );
        // Block and files: the block wins (SSL is set up).
        assert_eq!(
            refuse_existing_ssl(&working(), &config, &ssl_root),
            Err(StepError::already_enabled())
        );
    }

    #[test]
    fn existing_ssl_is_a_block_or_a_mention_of_the_directory() {
        const DIR: &str = "/etc/nginx/ssl/x.com";
        use ExistingSsl::{Block, Disabled, Mention};
        let marker = format!("server {{}}\n{NGINX_HTTPS_CONFIG_MARKER}\n# server {{}}\n");
        let disabled = format!("{marker}#   listen 443 ssl;\n");
        for (config, expected) in [
            ("server { listen 80; }", None),
            ("# listen 443 ssl; ssl_certificate /etc/other.pem", None),
            ("# /etc/nginx/ssl/x.com.old/fullchain.pem", None),
            (&*disabled, Some(Disabled)),
            (&*marker, Some(Mention)),
            ("server { listen 8443 ssl; }", Some(Block)),
            ("server { ssl_certificate /etc/other.pem; }", Some(Block)),
            ("# /etc/nginx/ssl/x.com/fullchain.pem", Some(Mention)),
            ("server { root ssl/x.com; }", Some(Mention)),
        ] {
            assert_eq!(ExistingSsl::find(config, DIR), expected, "{config}");
        }
        for (existing, code, failure) in [
            (
                Disabled,
                ErrorCode::HttpsNotWorking,
                StepFailure::AlreadyPresent,
            ),
            (
                Block,
                ErrorCode::AlreadyEnabled,
                StepFailure::AlreadyPresent,
            ),
            (
                Mention,
                ErrorCode::AlreadyEnabled,
                StepFailure::ConfigIntact,
            ),
        ] {
            let text = existing.refusal("x.com", DIR).join("\n");
            assert_eq!(text.contains(DIR), existing != Disabled, "{text}");
            assert_eq!(text.contains("commented out"), existing == Disabled);
            assert_eq!(text.contains("no HTTPS block"), existing == Mention);
            assert!(!text.contains("emove it and"), "{text}");
            let error = existing.error();
            assert_eq!((error.code, error.failure), (code, failure));
            assert_eq!(error.state, SiteState::Unchanged);
        }
    }

    /// The directory is in use: nobody may be told to remove it.
    #[test]
    fn a_config_that_uses_the_certificates_is_never_a_leftover() {
        let tmp = TempDir::new().unwrap();
        let config = config_in(tmp.path());
        let ssl_root = make_ssl_dir(&tmp).to_string_lossy().into_owned();
        for text in [
            format!("server {{ listen 8443 ssl; ssl_certificate {ssl_root}/fullchain.pem; }}"),
            format!("server {{ location /ca {{ alias {ssl_root}/; }} }}"),
        ] {
            fs::write(&config.nginx_config_file_path, text).unwrap();
            let refused = refuse_existing_ssl(&working(), &config, &ssl_root).unwrap_err();
            assert_eq!(refused.code, ErrorCode::AlreadyEnabled);
            let lines = diag::take_error_lines().join("\n");
            assert!(!lines.contains("rm -r"), "{lines}");
        }
        // Nobody can tell whether it is in use.
        fs::remove_file(&config.nginx_config_file_path).unwrap();
        let refused = refuse_existing_ssl(&working(), &config, &ssl_root);
        let expected = StepError::unchanged(ErrorCode::FilesystemFailed);
        assert_eq!(refused, Err(expected));
        diag::take_error_lines();
    }

    #[test]
    fn test_remove_ssl_directory_reports_an_absent_one() {
        let tmp = TempDir::new().unwrap();
        let absent = tmp.path().join("ssl");
        assert_eq!(
            remove_ssl_directory(absent.to_str().unwrap()),
            SslDirCleanup::Absent
        );
    }

    /// What [`FakeHost`] answers in place of a program.
    type Answer<T, E> = Box<dyn Fn() -> Result<T, E>>;

    /// acme.sh and nginx, as one test wants them.
    struct FakeHost {
        /// Answer to [`SslHost::dir_users`].
        dir_users: Result<Vec<String>, String>,
        /// Whether [`SslHost::registrations`] finds one.
        registered: Result<bool, String>,
        /// Runs once the certificate files are there.
        issue: Answer<(), String>,
        /// Runs as `nginx -t`.
        check_nginx: Answer<(), ConfigCheckError>,
        /// Answer to [`SslHost::unregister`].
        unregister: Result<AcmeRollbackAction, String>,
        /// How often that was asked.
        unregistered: Cell<u32>,
    }

    impl SslHost for FakeHost {
        fn dir_users(&self, _: &str) -> Result<Vec<String>, String> {
            self.dir_users.clone()
        }

        fn registrations(&self, site_name: &str) -> Result<EarlierRegistrations, String> {
            let home = TempDir::new().unwrap();
            let [rsa, ecc] = AcmeDir::both(home.path(), site_name);
            if self.registered.clone()? {
                fs::create_dir(&ecc.path).unwrap();
                fs::write(ecc.conf(), "").unwrap();
            }
            EarlierRegistrations::read([rsa, ecc])
        }

        fn issue(&self, config: &nginx::config::NginxConfig) -> Result<(), String> {
            let ssl_root = Path::new(config.ssl_root.as_ref().unwrap());
            fs::write(ssl_root.join("fullchain.pem"), "cert").unwrap();
            (self.issue)()
        }

        fn unregister(
            &self,
            _: &str,
            _: &EarlierRegistrations,
        ) -> Result<AcmeRollbackAction, String> {
            self.unregistered.set(self.unregistered.get() + 1);
            self.unregister.clone()
        }
    }

    impl NginxHost for FakeHost {
        fn check(&self) -> Result<(), ConfigCheckError> {
            (self.check_nginx)()
        }

        fn reload(&self) -> Result<(), ReloadError> {
            unreachable!("only at the end of an update")
        }

        fn reload_quietly(&self) -> Result<(), ReloadError> {
            Ok(())
        }
    }

    impl ChallengeHost for FakeHost {
        fn make_challenge_dir(&self) -> Result<(), String> {
            Ok(())
        }

        fn check_served(
            &self,
            _: &nginx::config::NginxConfig,
        ) -> Result<(), crate::utils::challenge_check::NotServed> {
            Ok(())
        }
    }

    /// No earlier registration.
    fn none() -> EarlierRegistrations {
        EarlierRegistrations::read([]).unwrap()
    }

    /// A host on which everything works.
    fn working() -> FakeHost {
        FakeHost {
            dir_users: Ok(vec![]),
            registered: Ok(false),
            issue: Box::new(|| Ok(())),
            check_nginx: Box::new(|| Ok(())),
            unregister: Ok(AcmeRollbackAction::Unregister),
            unregistered: Cell::new(0),
        }
    }

    /// A site without SSL in `tmp`: its config in `conf.d`, its SSL directory
    /// to be `ssl`.
    fn http_site(tmp: &TempDir) -> nginx::config::NginxConfig {
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        let mut config = config_in(&conf_d);
        config.ssl_root = Some(tmp.path().join("ssl").to_str().unwrap().to_string());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).unwrap();
        config
    }

    /// [`update_with_ssl`] on [`http_site`]. Asserts that a failure is reported
    /// and that an undone step left neither HTTPS block nor SSL directory.
    fn ssl_step(host: &FakeHost, tmp: &TempDir) -> Result<(), StepError> {
        let config = http_site(tmp);
        let result = check_ssl_fits(host, &config)
            .and_then(|registered| update_with_ssl(host, &config, &registered, &mut unchanged()));
        let lines = diag::take_error_lines();
        assert_eq!(result.is_err(), !lines.is_empty(), "{lines:?}");
        if result.is_err_and(|e| e.state == SiteState::RolledBack) {
            assert!(!tmp.path().join("ssl").exists());
            if let Ok(content) = fs::read_to_string(&config.nginx_config_file_path) {
                assert_eq!(content, ORIGINAL_CONFIG);
            }
        }
        result
    }

    /// No challenge locations had to be added.
    fn unchanged() -> AddedLocations {
        AddedLocations::default()
    }

    /// nginx refuses the HTTPS block.
    fn invalid() -> Result<(), ConfigCheckError> {
        Err(ConfigCheckError::Invalid("injected".into()))
    }

    #[test]
    fn ssl_step_adds_certificate_and_block() {
        let tmp = nginx_writable_tmp();
        let host = working();
        assert_eq!(ssl_step(&host, &tmp), Ok(()));
        let config = fs::read_to_string(tmp.path().join("conf.d/example.com.conf")).unwrap();
        assert!(config.contains(NGINX_HTTPS_CONFIG_MARKER));
        assert!(tmp.path().join("ssl/fullchain.pem").exists());
        assert_eq!(host.unregistered.get(), 0);
    }

    /// `recovery` must know whose registration it is.
    #[test]
    fn the_check_tells_whether_the_site_was_registered_before() {
        for registered in [false, true] {
            let tmp = nginx_writable_tmp();
            let host = FakeHost {
                registered: Ok(registered),
                ..working()
            };
            let config = http_site(&tmp);
            let found = check_ssl_fits(&host, &config);
            assert_eq!(found.map(|before| before.any()), Ok(registered));
            let https = "server { listen 8443 ssl; }";
            fs::write(&config.nginx_config_file_path, https).unwrap();
            let refused = Err(StepError::already_enabled());
            assert_eq!(check_ssl_fits(&host, &config), refused);
        }
        diag::take_error_lines();
    }

    #[test]
    fn ssl_step_failures_before_the_first_change_leave_nothing() {
        let tmp = nginx_writable_tmp();
        let unknown = FakeHost {
            registered: Err("no acme.sh".into()),
            ..working()
        };
        let expected = StepError::unchanged(ErrorCode::SslFailed);
        assert_eq!(ssl_step(&unknown, &tmp), Err(expected));
        assert!(!tmp.path().join("ssl").exists());

        // It appears after the check: someone else's, which stays.
        let tmp = nginx_writable_tmp();
        let config = http_site(&tmp);
        fs::create_dir(tmp.path().join("ssl")).unwrap();
        let expected = StepError::unchanged(ErrorCode::FilesystemFailed);
        assert_eq!(
            update_with_ssl(&working(), &config, &none(), &mut unchanged()),
            Err(expected)
        );
        let lines = diag::take_error_lines().join("\n");
        assert!(!lines.contains("emove"), "nobody checked its use: {lines}");
        assert!(tmp.path().join("ssl").exists());
    }

    /// Without a certificate nothing needs the locations that were added before.
    #[test]
    fn a_directory_that_cannot_be_created_takes_the_locations_back() {
        let tmp = nginx_writable_tmp();
        let config = http_site(&tmp);
        let old = include_str!("../../../tests/support/legacy/http.conf.template")
            .replace("!{{site_name}}!", &config.site_name)
            .replace("!{{site_path}}!", &config.root)
            .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.5-fpm.sock");
        fs::write(&config.nginx_config_file_path, &old).unwrap();
        let mut added = unchanged();
        assert_eq!(serve_challenges(&working(), &config, &mut added), Ok(()));
        let on_disk = || fs::read_to_string(&config.nginx_config_file_path).unwrap();
        assert!(added.are_there() && on_disk() != old);
        fs::create_dir(tmp.path().join("ssl")).unwrap();

        let ended = update_with_ssl(&working(), &config, &none(), &mut added);

        let expected = StepError::undone(ErrorCode::FilesystemFailed, SiteState::RolledBack);
        assert_eq!(ended, Err(expected));
        assert_eq!(on_disk(), old);
        diag::take_error_lines();
        diag::take_undone();
    }

    /// A killed `--ssl` leaves the directory, maybe still empty.
    #[test]
    fn anything_at_the_ssl_path_is_a_leftover_if_nothing_uses_it() {
        let make: [fn(&Path); 4] = [
            |path| {
                fs::create_dir(path).unwrap();
                fs::write(path.join("privkey.pem"), "").unwrap();
            },
            |path| fs::create_dir(path).unwrap(),
            |path| fs::write(path, "").unwrap(),
            |path| std::os::unix::fs::symlink("/nonexistent/x", path).unwrap(),
        ];
        for (index, make) in make.iter().enumerate() {
            let tmp = TempDir::new().unwrap();
            let ssl = tmp.path().join("ssl");
            make(&ssl);
            let ssl = ssl.to_str().unwrap();
            let refused = refuse_ssl_directory(&working(), "x.com", ssl);
            let expected = StepError::unchanged(ErrorCode::LeftoversFound);
            assert_eq!(refused, Err(expected));
            let lines = diag::take_error_lines();
            let has_none = lines[0].contains("without certificate files");
            assert_eq!(has_none, index > 0, "{lines:?}");
            assert!(
                lines[1].ends_with(&format!("sudo rm -r {ssl}")),
                "{lines:?}"
            );
        }
    }

    #[test]
    fn the_leftover_message_says_whether_there_are_certificates() {
        let headline = |found| unused_directory_lines("x.com", "/s/x.com", found)[0].clone();
        assert!(headline(true).contains("certificate files are in '/s/x.com'"));
        assert!(headline(false).contains("without certificate files"));
    }

    /// Removing it would break nginx for every site.
    #[test]
    fn a_directory_that_is_or_may_be_in_use_is_never_to_be_removed() {
        let tmp = TempDir::new().unwrap();
        let ssl = make_ssl_dir(&tmp);
        let ssl = ssl.to_str().unwrap();
        for (dir_users, text) in [
            (
                Ok(vec!["/etc/nginx/a".into(), "/b".into()]),
                "  - /etc/nginx/a\n  - /b\n",
            ),
            (
                Err("no nginx".to_string()),
                "cannot be checked whether another Nginx config uses it: no nginx\n",
            ),
        ] {
            let host = FakeHost {
                dir_users,
                ..working()
            };
            let refused = refuse_ssl_directory(&host, "x.com", ssl);
            let expected = StepError::unchanged(ErrorCode::FilesInUse);
            assert_eq!(refused, Err(expected));
            let lines = diag::take_error_lines().join("\n");
            assert!(
                lines.contains(text) && lines.contains("Do not remove it"),
                "{lines}"
            );
            assert!(!lines.contains("rm -r"), "{lines}");
        }
    }

    #[test]
    fn a_free_ssl_path_passes_and_an_unknown_one_does_not() {
        let tmp = TempDir::new().unwrap();
        let host = FakeHost {
            dir_users: Err("asked".into()),
            ..working()
        };
        let check = |name: &str| {
            let path = tmp.path().join(name);
            refuse_ssl_directory(&host, "x.com", path.to_str().unwrap())
        };
        assert_eq!(check("none"), Ok(()));
        fs::write(tmp.path().join("file"), "").unwrap();
        // Neither there nor certainly absent.
        let expected = StepError::unchanged(ErrorCode::FilesystemFailed);
        assert_eq!(check("file/ssl"), Err(expected));
        diag::take_error_lines();
    }

    #[test]
    fn only_a_directory_left_by_this_run_is_partial() {
        let code = ErrorCode::FilesystemFailed;
        let exists = FileCreationError::DirectoryCreationFailed("exists".into());
        assert_eq!(directory_error(&exists), StepError::unchanged(code));
        let left = leftover_error("/etc/nginx/ssl/x.com");
        assert_eq!(directory_error(&left), StepError::partial(code));
    }

    /// Each later failure, and how it ends if acme.sh forgets the site, knew it
    /// before, or cannot unregister it.
    #[test]
    fn ssl_step_failures_are_rolled_back_if_acme_forgets_the_site() {
        /// Makes the host fail; gets the path of the config.
        type Break = fn(&mut FakeHost, PathBuf);
        let failures: [(ErrorCode, &str, Break); 4] = [
            (ErrorCode::SslFailed, "/tmp", |host, _| {
                host.issue = Box::new(|| Err("injected".into()));
            }),
            // The config is gone when it is read again.
            (ErrorCode::FilesystemFailed, "/tmp", |host, config| {
                host.issue = Box::new(move || {
                    fs::remove_file(&config).unwrap();
                    Ok(())
                });
            }),
            // Outside the directories nginx files may be written to.
            (ErrorCode::FilesystemFailed, "/var/tmp", |host, _| {
                host.check_nginx = Box::new(|| panic!("the append fails"));
            }),
            (ErrorCode::NginxConfigFailed, "/tmp", |host, _| {
                host.check_nginx = Box::new(invalid);
            }),
        ];
        for (code, parent, make_fail) in failures {
            for (unregister, state) in [
                (Ok(AcmeRollbackAction::Unregister), SiteState::RolledBack),
                (
                    Ok(AcmeRollbackAction::KeepPreExisting),
                    SiteState::RolledBack,
                ),
                (
                    Ok(AcmeRollbackAction::UnregisterBesideEarlier),
                    SiteState::RolledBack,
                ),
                (Err("injected".to_string()), SiteState::Partial),
            ] {
                let tmp = TempDir::new_in(parent).unwrap();
                let mut host = FakeHost {
                    unregister,
                    ..working()
                };
                make_fail(&mut host, tmp.path().join("conf.d/example.com.conf"));
                let expected = StepError::undone(code, state);
                assert_eq!(ssl_step(&host, &tmp), Err(expected), "in {parent}");
                assert_eq!(host.unregistered.get(), 1, "{code:?} in {parent}");
            }
        }
    }

    /// What was taken back, in this order; not what was there before the run.
    #[test]
    fn ssl_step_records_what_it_took_back() {
        use StepCode::{AcmeRegistration, NginxConfig, SslDirectory};
        let done = RollbackStep::done;
        diag::take_undone();
        for (unregister, issued, expected) in [
            (
                Ok(AcmeRollbackAction::Unregister),
                false,
                vec![done(SslDirectory), done(AcmeRegistration)],
            ),
            (
                Ok(AcmeRollbackAction::Nothing),
                true,
                vec![
                    done(NginxConfig),
                    done(SslDirectory),
                    done(AcmeRegistration),
                ],
            ),
            (
                Ok(AcmeRollbackAction::KeepPreExisting),
                false,
                vec![done(SslDirectory)],
            ),
            (
                Ok(AcmeRollbackAction::UnregisterBesideEarlier),
                false,
                vec![done(SslDirectory), done(AcmeRegistration)],
            ),
            (
                Err("injected".into()),
                false,
                vec![
                    done(SslDirectory),
                    RollbackStep::failed(AcmeRegistration, "injected"),
                ],
            ),
        ] {
            let host = FakeHost {
                issue: Box::new(move || issued.then_some(()).ok_or("injected".into())),
                check_nginx: Box::new(invalid),
                unregister,
                ..working()
            };
            assert!(ssl_step(&host, &nginx_writable_tmp()).is_err());
            assert_eq!(diag::take_undone(), expected);
        }
        assert_eq!(ssl_step(&working(), &nginx_writable_tmp()), Ok(()));
        assert_eq!(diag::take_undone(), []);
    }

    #[test]
    fn a_directory_that_stays_is_recorded_with_the_cause() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("file");
        fs::write(&file, "").unwrap();
        diag::take_undone();
        let below_a_file = file.join("ssl");
        let cleanup = remove_ssl_directory(below_a_file.to_str().unwrap());
        assert_eq!(cleanup, SslDirCleanup::Failed);
        let undone = diag::take_undone();
        assert!(undone[0].step() == StepCode::SslDirectory && !undone[0].is_ok());
        // Gone is what was wanted.
        remove_ssl_directory(tmp.path().join("none").to_str().unwrap());
        let gone = RollbackStep::done(StepCode::SslDirectory);
        assert_eq!(diag::take_undone(), [gone]);
        diag::take_error_lines();
    }

    /// The config still names the certificate: it stays, and so does its
    /// registration.
    #[test]
    fn ssl_step_keeps_the_certificate_if_the_config_cannot_be_restored() {
        let tmp = nginx_writable_tmp();
        let (conf_d, away) = (tmp.path().join("conf.d"), tmp.path().join("away"));
        let host = FakeHost {
            check_nginx: Box::new(move || {
                fs::rename(&conf_d, &away).unwrap();
                invalid()
            }),
            ..working()
        };
        let expected = StepError::after_restore(ErrorCode::NginxConfigFailed, Err(()));
        let config = http_site(&tmp);
        assert_eq!(
            update_with_ssl(&host, &config, &none(), &mut unchanged()),
            Err(expected)
        );
        let lines = diag::take_error_lines();
        let kept = format!("  SSL files kept in '{}'.", config.ssl_root.unwrap());
        assert!(lines.contains(&kept), "{lines:?}");
        assert!(tmp.path().join("ssl/fullchain.pem").exists());
        assert_eq!(host.unregistered.get(), 0);
    }

    #[test]
    fn undone_needs_the_directory_gone_and_the_registration_released() {
        let tmp = TempDir::new().unwrap();
        let there = tmp.path().to_str().unwrap();
        let gone = tmp.path().join("gone");
        let gone = gone.to_str().unwrap();
        assert_eq!(undone_state(gone, true), SiteState::RolledBack);
        assert_eq!(undone_state(gone, false), SiteState::Partial);
        assert_eq!(undone_state(there, true), SiteState::Partial);
    }
}
