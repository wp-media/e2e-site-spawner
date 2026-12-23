//! The `--ssl` step of `update`: certificate, HTTPS block, and their undo.

use std::fs;

use super::{read_nginx_config_backup, restore_nginx_config};
use crate::cli::commands::leftover_hint;
use crate::cli::update_steps::StepFailure;
use crate::nginx::config::validate_nginx_configuration;
use crate::nginx::{self, append_to_nginx_file, check_if_https_in_nginx_config_file};
use crate::utils::sites::{self, FileCreationError, get_sudo_user};
use crate::utils::ssl;
use crate::utils::term::{err, out};

/// Adds SSL/HTTPS support to an existing HTTP-only site.
///
/// Issues a Let's Encrypt certificate, installs it into the site's SSL
/// directory, and appends the HTTPS server block to the site's Nginx config.
/// Nginx is **not** reloaded here: [`super::update_site`] validates and reloads once
/// every requested sub-step has run.
///
/// # Arguments
///
/// * `nginx_config` - The site's Nginx configuration; must be built with SSL
///   enabled so `ssl_root` is set, and with the site's resolved PHP version
///   (see [`super::update_site`]) so the HTTPS block matches the HTTP block.
///
/// # Returns
///
/// * `Ok(())` - The certificate is installed and the HTTPS block appended and
///   validated (Nginx config changed, reload pending)
/// * `Err(StepFailure::ConfigIntact)` - SSL enablement failed and was already
///   reported; the config is unchanged or was restored, see Rollback Behavior
/// * `Err(StepFailure::ConfigLeftModified)` - The HTTPS block could not be
///   rolled back; [`super::finish_update`] retries the restore
///
/// # Process Flow
///
/// 1. **Pre-flight**: refuses if certificate files or an HTTPS block already
///    exist.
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
///   `acme.sh --remove -d <site>` to stop renewals. acme.sh keeps the
///   certificate files either way.
///
/// # Prerequisites
///
/// - DNS for the domain points to this server and port 80 is reachable
///   (HTTP-01 challenge)
/// - acme.sh is installed for root (see [`ssl::generate_ssl`])
///
/// # See Also
///
/// * [`check_if_https_in_nginx_config_file`] - Detects an existing HTTPS block
/// * [`validate_nginx_configuration`] - Validates Nginx syntax
pub(super) fn update_with_ssl(
    nginx_config: &nginx::config::NginxConfig,
) -> Result<(), StepFailure> {
    let site_name = &nginx_config.site_name;

    // Invariant: update_site builds the config with SSL enabled, so ssl_root is Some
    let ssl_root = nginx_config.ssl_root.as_ref().unwrap();

    refuse_existing_ssl(nginx_config, ssl_root)?;

    out!("Attempting to enable SSL for this site...");

    let registered_before = acme_registration_before_update(site_name)?;
    issue_ssl_certificate(nginx_config, ssl_root, registered_before)
        .map_err(|()| StepFailure::ConfigIntact)?;
    hand_over_ssl_directory(ssl_root);

    let Ok(original_nginx_config) = read_nginx_config_backup(nginx_config) else {
        // Config untouched, so only the installed certificates need undoing
        remove_ssl_directory(ssl_root);
        release_acme_registration(site_name, registered_before);
        return Err(StepFailure::ConfigIntact);
    };
    if append_https_block(nginx_config).is_err() || validate_https_block().is_err() {
        let rolled_back = rollback_https_update(nginx_config, ssl_root, &original_nginx_config);
        // A failed restore keeps the certs (the config uses them): keep acme.sh's too
        if rolled_back.is_ok() {
            release_acme_registration(site_name, registered_before);
        }
        return Err(StepFailure::after_restore(rolled_back));
    }

    out!("✓ SSL successfully enabled for site '{}'", site_name);
    Ok(())
}

/// Refuses `update --ssl` when SSL was (partially) set up already, before
/// anything is changed.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
/// * `ssl_root` - The site's SSL directory.
///
/// # Errors
///
/// Already reported: [`StepFailure::AlreadyPresent`] when the config has an
/// HTTPS block; [`StepFailure::ConfigIntact`] when only certificate files
/// exist (e.g. kept by a restore), naming the directory to remove.
fn refuse_existing_ssl(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
) -> Result<(), StepFailure> {
    let site_name = &nginx_config.site_name;
    if check_if_https_in_nginx_config_file(&nginx_config.nginx_config_file_path) {
        err!(
            "✗ SSL seems to already exist for site '{site_name}' (its config has an HTTPS block). Cannot update."
        );
        err!(
            "  If that block is commented out, edited or uses a certificate other than {ssl_root}/fullchain.pem: restore it (or remove it and {ssl_root}), run `sudo nginx -t && sudo systemctl reload nginx`, then retry."
        );
        return Err(StepFailure::AlreadyPresent);
    }
    if ssl::check_if_ssl_files_exist(ssl_root) {
        err!(
            "✗ SSL seems to already exist for site '{site_name}': certificate files are in '{ssl_root}' but its config has no HTTPS block. Cannot update."
        );
        err!(
            "  If they are left over (e.g. kept by a restored update), remove them, then retry: sudo rm -r {ssl_root}"
        );
        return Err(StepFailure::ConfigIntact);
    }
    Ok(())
}

/// Checks whether acme.sh tracks the site before `update --ssl` runs it, so a
/// failure only unregisters what this update registered.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
///
/// # Returns
///
/// * `Ok(bool)` - Whether acme.sh already tracked the domain
/// * `Err(StepFailure::ConfigIntact)` - acme.sh could not be run (reported);
///   nothing was changed yet
fn acme_registration_before_update(site_name: &str) -> Result<bool, StepFailure> {
    ssl::is_registered_with_acme(site_name).map_err(|e| {
        err!("✗ SSL generation failed: {}", e);
        StepFailure::ConfigIntact
    })
}

/// Rolls back the acme.sh registration after a failed `update --ssl`, best
/// effort (see [`ssl::rollback_acme_registration_best_effort`]); for a
/// registration that predates the update, explains what acme.sh still does.
///
/// # Arguments
///
/// * `site_name` - The site being updated.
/// * `registered_before` - From [`acme_registration_before_update`].
fn release_acme_registration(site_name: &str, registered_before: bool) {
    if ssl::rollback_acme_registration_best_effort(site_name, registered_before)
        == Ok(ssl::AcmeRollbackAction::KeepPreExisting)
    {
        ssl::print_acme_tracking_note(site_name, "update");
    }
}

/// Creates the SSL directory and issues + installs the certificate into it.
///
/// On issuance failure the directory is removed again, and the acme.sh
/// registration too if this update created it. That recursive removal
/// can only delete what this step created because:
/// - `ssl_root` is `/etc/nginx/ssl/{site_name}` with a site name already
///   validated as an RFC 1035 domain, so it cannot traverse elsewhere;
/// - [`sites::create_directory_if_not_exists`] refuses a path that already
///   exists (a directory, file, or symlink), so the directory is always new;
/// - `std::fs::remove_dir_all` removes symlinks inside it without following
///   them.
///
/// # Arguments
///
/// * `nginx_config` - The site to issue the certificate for.
/// * `ssl_root` - The site's SSL directory (`/etc/nginx/ssl/{site_name}`).
/// * `registered_before` - From [`acme_registration_before_update`].
///
/// # Returns
///
/// * `Ok(())` - `privkey.pem` and `fullchain.pem` are installed in `ssl_root`
/// * `Err(())` - Directory creation or issuance failed (already reported)
fn issue_ssl_certificate(
    nginx_config: &nginx::config::NginxConfig,
    ssl_root: &str,
    registered_before: bool,
) -> Result<(), ()> {
    if let Err(e) = sites::create_directory_if_not_exists(ssl_root, Some(0o750)) {
        err!("✗ Failed to create SSL directory: {}", e);
        if let Some(hint) = ssl_directory_hint(&e, ssl_root) {
            err!("{hint}");
        }
        return Err(());
    }
    out!("✓ SSL directory created successfully");

    if let Err(e) = ssl::generate_ssl(nginx_config) {
        err!("✗ SSL generation failed: {}", e);
        remove_ssl_directory(ssl_root);
        release_acme_registration(&nginx_config.site_name, registered_before);
        return Err(());
    }
    out!("✓ SSL certificates generated and installed successfully");
    Ok(())
}

/// What to do about an SSL directory `update --ssl` could not create.
///
/// # Arguments
///
/// * `error` - Why it could not be created.
/// * `ssl_root` - The directory.
///
/// # Returns
///
/// [`leftover_hint`] for this run's own directory; a hint about an earlier
/// attempt if anything else is there (a dangling symlink too); else `None`.
fn ssl_directory_hint(error: &FileCreationError, ssl_root: &str) -> Option<String> {
    leftover_hint(error).or_else(|| {
        fs::symlink_metadata(ssl_root).is_ok().then(|| {
            format!(
                "  '{ssl_root}' is likely left over from an earlier attempt; inspect it and remove it manually before retrying."
            )
        })
    })
}

/// Hands the SSL directory to `{sudo_user}:root`, matching what `spawn` does.
///
/// Failure is reported but not fatal: Nginx's master process runs as root and
/// can still read the certificates, so HTTPS works either way.
///
/// # Arguments
///
/// * `ssl_root` - The site's SSL directory.
fn hand_over_ssl_directory(ssl_root: &str) {
    let current_user = get_sudo_user();
    if let Err(e) = sites::set_path_owner_recursive(Some(&current_user), Some("root"), ssl_root) {
        err!("✗ Failed to set SSL directory ownership: {}", e);
        err!(
            "  HTTPS still works; fix it with: sudo chown -R {}:root {}",
            current_user,
            ssl_root
        );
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
        err!(
            "✗ Failed to update Nginx configuration file for HTTPS: {}",
            e
        );
        return Err(());
    }
    out!("✓ Nginx configuration file updated for HTTPS successfully");
    Ok(())
}

/// Checks the configuration with `nginx -t` right after the HTTPS append.
///
/// # Returns
///
/// * `Ok(())` - Nginx accepts the configuration
/// * `Err(())` - Validation failed (already reported); the caller must restore
///   the backup
fn validate_https_block() -> Result<(), ()> {
    validate_nginx_configuration().map_err(|e| {
        err!(
            "✗ Nginx configuration validation failed after SSL update: {}",
            e
        );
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
        err!("  SSL files kept in '{}'.", ssl_root);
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

/// Removes the SSL directory created by `update_with_ssl`, reporting the
/// outcome.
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
    match sites::remove_directory_if_present(ssl_root) {
        Ok(true) => {
            out!("✓ SSL directory '{}' removed", ssl_root);
            SslDirCleanup::Removed
        }
        Ok(false) => {
            out!("  No SSL directory to remove at '{}'", ssl_root);
            SslDirCleanup::Absent
        }
        Err(e) => {
            err!("✗ Failed to remove SSL directory: {e}");
            err!("  Remove it manually before retrying `update --ssl`.");
            SslDirCleanup::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ORIGINAL_CONFIG, config_in, nginx_writable_tmp};
    use super::*;
    use crate::constants::NGINX_HTTPS_CONFIG_MARKER;
    use std::path::Path;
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
    fn test_ssl_directory_hint_tells_own_leftover_from_an_earlier_one() {
        let tmp = TempDir::new().expect("create temp dir");
        let path = tmp.path().join("x.com").to_string_lossy().into_owned();
        let exists = FileCreationError::DirectoryCreationFailed("exists".into());
        assert_eq!(ssl_directory_hint(&exists, &path), None);

        std::os::unix::fs::symlink(tmp.path().join("missing"), &path).expect("symlink");
        let earlier = ssl_directory_hint(&exists, &path).expect("a dangling symlink counts");
        assert!(earlier.contains("from an earlier attempt"), "{earlier}");

        let own = ssl_directory_hint(&leftover_error(&path), &path).expect("hint");
        assert!(own.starts_with("  Remove '"), "{own}");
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
        assert_eq!(refuse_existing_ssl(&config, &empty_dir), Ok(()));
        assert_eq!(
            refuse_existing_ssl(&config, &ssl_root),
            Err(StepFailure::ConfigIntact)
        );
        // What `check_if_https_in_nginx_config_file` looks for.
        let https = "server {}\nserver { listen 443 ssl; ssl_certificate /x/fullchain.pem; }";
        fs::write(&config.nginx_config_file_path, https).unwrap();
        assert_eq!(
            refuse_existing_ssl(&config, &empty_dir),
            Err(StepFailure::AlreadyPresent)
        );
        // Block and files: the block wins (SSL is set up).
        assert_eq!(
            refuse_existing_ssl(&config, &ssl_root),
            Err(StepFailure::AlreadyPresent)
        );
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
}
