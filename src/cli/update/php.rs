//! The PHP version of an `update`: which one it writes, and the `--php` step.

use super::nginx::{read_nginx_config_backup, restore_nginx_config};
use crate::cli::commands::check_fpm_available;
use crate::cli::outcome::{CommandError, ErrorCode, SiteState};
use crate::cli::update_steps::StepError;
use crate::nginx::config::{ConfigCheckError, NginxConfig};
use crate::nginx::overwrite_nginx_file;
use crate::nginx::php_fpm::{PhpFpmConfigError, detect_php_version, set_php_version};
use crate::utils::diag::error_line;
use crate::utils::php::PhpVersion;
use crate::utils::term::out;

/// Resolves the PHP version an `update` writes and preflights its socket.
///
/// Runs before any mutation or certificate issuance.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `ssl` - `--ssl` was passed (its HTTPS block uses the resolved version).
/// * `setup` - `--setup` was passed (WP-CLI runs with that version's PHP
///   CLI; it writes no socket, so it adds no FPM preflight).
/// * `current_config` - The site's current Nginx config text.
///
/// # Returns
///
/// The resolved version every config change of this update will use.
///
/// # Errors
///
/// Printed: `php_undetectable` when `--ssl` or `--setup` needs the site's
/// version but it cannot be detected (see [`resolve_php_version`]),
/// `php_unavailable` when a version that will be written has no live PHP-FPM
/// socket.
pub(super) fn resolve_update_php(
    requested: Option<PhpVersion>,
    ssl: bool,
    setup: bool,
    current_config: &str,
) -> Result<PhpVersion, CommandError> {
    let detected = detect_php_version(current_config);
    let target = resolve_php_version(requested, &detected, ssl || setup)
        .map_err(|e| CommandError::refusal(ErrorCode::PhpUndetectable, &[format!("✗ {e}")]))?;
    if fpm_preflight_needed(requested, &detected, ssl) {
        check_fpm_available(target)?;
    }
    Ok(target)
}

/// Picks the PHP version an `update` writes (pure; no I/O).
///
/// Fails closed: `--ssl` or `--setup` without `--php` on a site whose
/// version cannot be detected is refused instead of guessing a default,
/// because the HTTPS block would be appended to a live config and a real
/// certificate issued, or WP-CLI would run with a mismatched PHP CLI.
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any; always wins.
/// * `detected` - The version detected in the site's current config.
/// * `required` - The version is used (`--ssl` writes it into a new block,
///   `--setup` runs that PHP CLI), so it must not be guessed.
///
/// # Returns
///
/// The version to use. When nothing uses it, an undetectable version
/// resolves to [`PhpVersion::default_version`].
///
/// # Errors
///
/// The user-facing reason (see [`undetectable_php_message`]) when the
/// version is `required` and detection failed.
fn resolve_php_version(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    required: bool,
) -> Result<PhpVersion, String> {
    match (requested, detected) {
        (Some(version), _) => Ok(version),
        (None, Ok(version)) => Ok(*version),
        (None, Err(_)) if !required => Ok(PhpVersion::default_version()),
        (None, Err(e)) => Err(undetectable_php_message(e)),
    }
}

/// Explains why `--ssl` / `--setup` cannot pick the site's PHP version, with a remedy
/// that actually works for that failure (pure).
///
/// `--php X.Y` helps only for [`PhpFpmConfigError::Inconsistent`]:
/// `set_php_version` unifies mixed sockets, but refuses configs with no
/// `fastcgi_pass` or a non-socket one, so those need a manual fix.
///
/// # Arguments
///
/// * `error` - Why detection failed.
///
/// # Returns
///
/// The message, without the leading `✗`.
fn undetectable_php_message(error: &PhpFpmConfigError) -> String {
    let hint = match error {
        PhpFpmConfigError::Inconsistent(_) => "pass --php X.Y to choose one",
        PhpFpmConfigError::NoFastcgiPass | PhpFpmConfigError::Unrecognized(_) => {
            "point every fastcgi_pass at a PHP-FPM socket (unix:/var/run/php/phpX.Y-fpm.sock) by hand first; --php cannot rewrite this config"
        }
    };
    format!("Cannot detect the site's PHP version ({error}); {hint}")
}

/// Whether switching the site to `target` would change its config (pure).
///
/// # Arguments
///
/// * `detected` - The version detected in the site's current config.
/// * `target` - The requested version.
///
/// # Returns
///
/// `false` only when every `fastcgi_pass` already uses `target`.
fn php_switch_needed(detected: &Result<PhpVersion, PhpFpmConfigError>, target: PhpVersion) -> bool {
    !matches!(detected, Ok(current) if *current == target)
}

/// Whether `update` must check the PHP-FPM socket before mutating (pure).
///
/// # Arguments
///
/// * `requested` - The `--php` value, if any.
/// * `detected` - The version detected in the site's current config.
/// * `ssl` - `--ssl` was passed (its HTTPS block always names a socket).
///
/// # Returns
///
/// `true` when a socket path will be written: always for `--ssl`, and for
/// `--php` unless the site already uses that version.
fn fpm_preflight_needed(
    requested: Option<PhpVersion>,
    detected: &Result<PhpVersion, PhpFpmConfigError>,
    ssl: bool,
) -> bool {
    ssl || requested.is_some_and(|target| php_switch_needed(detected, target))
}

/// Switches every `fastcgi_pass` of the site to `target`, validating with
/// `nginx -t` and restoring the original file on failure.
///
/// The target socket was already preflighted by [`super::update_site`]. Nginx is not
/// reloaded here; [`super::update_site`] reloads once after all steps.
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
/// * `target` - The PHP-FPM version to switch to.
/// * `validate` - Runs `nginx -t`.
///
/// # Returns
///
/// * `Ok(true)` - The config was rewritten and passes `nginx -t`
/// * `Ok(false)` - The site already uses `target`; nothing changed
///
/// # Errors
///
/// Already reported. `filesystem_failed` (config not read or not written) or
/// `php_undetectable` (no `fastcgi_pass` that can be rewritten), with nothing
/// changed; `nginx_config_failed` if `nginx -t` rejects the result, with the
/// original config restored, or else `ConfigLeftModified`:
/// [`super::nginx::finish_update`] retries it.
pub(super) fn update_with_php(
    nginx_config: &NginxConfig,
    target: PhpVersion,
    validate: impl FnOnce() -> Result<(), ConfigCheckError>,
) -> Result<bool, StepError> {
    let site_name = &nginx_config.site_name;
    let file_failed = |()| StepError::unchanged(ErrorCode::FilesystemFailed);
    let original = read_nginx_config_backup(nginx_config).map_err(file_failed)?;
    if !php_switch_needed(&detect_php_version(&original), target) {
        out!("✓ Site '{site_name}' already uses PHP {target}; nothing to change");
        return Ok(false);
    }
    let rewritten = set_php_version(&original, target).map_err(|e| {
        error_line(&format!(
            "✗ Cannot switch site '{site_name}' to PHP {target}: {e}"
        ));
        StepError::unchanged(ErrorCode::PhpUndetectable)
    })?;
    write_nginx_config(nginx_config, &rewritten).map_err(file_failed)?;
    if let Err(e) = validate() {
        error_line(&format!(
            "✗ Nginx configuration validation failed after the PHP switch: {e}"
        ));
        let code = ErrorCode::NginxConfigFailed;
        let restored = restore_nginx_config(nginx_config, &original);
        let restored = restored.map(|()| SiteState::RolledBack);
        return Err(StepError::after_restore(code, restored));
    }
    out!("✓ Site '{site_name}' switched to PHP {target}");
    Ok(true)
}

/// Atomically replaces the site's Nginx config with `content`.
///
/// # Arguments
///
/// * `nginx_config` - The site whose config file is replaced.
/// * `content` - The new full config text.
///
/// # Returns
///
/// * `Ok(())` - The new content is in place
/// * `Err(())` - The write failed (already reported); the file is unchanged
fn write_nginx_config(nginx_config: &NginxConfig, content: &str) -> Result<(), ()> {
    overwrite_nginx_file(&nginx_config.nginx_config_file_path, content).map_err(|e| {
        error_line(&format!("✗ Failed to write Nginx configuration file: {e}"));
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{ORIGINAL_CONFIG, config_in, nginx_writable_tmp};
    use super::*;
    use crate::cli::outcome::{RollbackStep, StepCode};
    use crate::cli::update_steps::ver;
    use crate::utils::diag::{take_error_lines, take_undone};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    #[test]
    fn test_resolve_php_version_requested_wins_over_detected() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &Ok(ver("8.1")), ssl),
                Ok(ver("8.3"))
            );
            let missing = Err(PhpFpmConfigError::NoFastcgiPass);
            assert_eq!(
                resolve_php_version(Some(ver("8.3")), &missing, ssl),
                Ok(ver("8.3"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_uses_detected_when_not_requested() {
        for ssl in [false, true] {
            assert_eq!(
                resolve_php_version(None, &Ok(ver("8.1")), ssl),
                Ok(ver("8.1"))
            );
        }
    }

    #[test]
    fn test_resolve_php_version_without_ssl_tolerates_undetected_version() {
        // Nothing writes the version (e.g. --wp alone), so no need to fail
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert_eq!(
            resolve_php_version(None, &undetected, false),
            Ok(PhpVersion::default_version())
        );
    }

    #[test]
    fn test_resolve_php_version_fails_closed_for_ssl_on_every_detection_error() {
        let errors = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
            PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]),
        ];
        for e in errors {
            let message = resolve_php_version(None, &Err(e.clone()), true).expect_err("must fail");
            assert!(
                message.starts_with("Cannot detect the site's PHP version ("),
                "{message}"
            );
            assert!(message.contains(&e.to_string()), "{message}");
            assert!(!message.contains("default"), "{message}");
        }
    }

    #[test]
    fn test_resolve_php_version_fails_closed_when_setup_needs_it() {
        // `--setup` passes `required = true` like `--ssl`: never a default guess.
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        assert!(resolve_php_version(None, &undetected, true).is_err());
        assert_eq!(
            resolve_php_version(Some(ver("8.4")), &undetected, true),
            Ok(ver("8.4"))
        );
    }

    #[test]
    fn test_undetectable_php_message_suggests_php_only_when_it_helps() {
        let mixed = PhpFpmConfigError::Inconsistent(vec![ver("8.1"), ver("8.5")]);
        assert!(undetectable_php_message(&mixed).ends_with("; pass --php X.Y to choose one"));
        let unfixable = [
            PhpFpmConfigError::NoFastcgiPass,
            PhpFpmConfigError::Unrecognized("fastcgi_pass 127.0.0.1:9000;".to_string()),
        ];
        for e in unfixable {
            let message = undetectable_php_message(&e);
            assert!(!message.contains("pass --php"), "{message}");
            assert!(
                message.contains("--php cannot rewrite this config"),
                "{message}"
            );
            assert!(
                message.contains("127.0.0.1:9000") || matches!(e, PhpFpmConfigError::NoFastcgiPass)
            );
        }
    }

    /// `--php X.Y` is the advertised remedy only where `set_php_version`
    /// accepts the config; this pins that assumption.
    #[test]
    fn test_set_php_version_supports_exactly_the_hinted_remedy() {
        let sock = |v: &str| format!("fastcgi_pass unix:/var/run/php/php{v}-fpm.sock;\n");
        let mixed = format!("{}{}", sock("8.1"), sock("8.5"));
        assert_eq!(
            set_php_version(&mixed, ver("8.3")),
            Ok(format!("{}{}", sock("8.3"), sock("8.3")))
        );
        assert!(set_php_version("server {}\n", ver("8.3")).is_err());
        assert!(set_php_version("fastcgi_pass 127.0.0.1:9000;\n", ver("8.3")).is_err());
    }

    #[test]
    fn test_php_switch_needed() {
        assert!(!php_switch_needed(&Ok(ver("8.5")), ver("8.5")));
        assert!(php_switch_needed(&Ok(ver("8.1")), ver("8.5")));
        assert!(php_switch_needed(
            &Err(PhpFpmConfigError::NoFastcgiPass),
            ver("8.5")
        ));
        let mixed = Err(PhpFpmConfigError::Inconsistent(vec![
            ver("8.1"),
            ver("8.5"),
        ]));
        assert!(php_switch_needed(&mixed, ver("8.5")));
    }

    #[test]
    fn test_fpm_preflight_needed_for_every_written_socket() {
        let same = Ok(ver("8.5"));
        let other = Ok(ver("8.1"));
        let undetected = Err(PhpFpmConfigError::NoFastcgiPass);
        // --ssl always writes a socket path
        assert!(fpm_preflight_needed(None, &same, true));
        assert!(fpm_preflight_needed(None, &undetected, true));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &same, true));
        // --php writes only when it differs from the current version
        assert!(fpm_preflight_needed(Some(ver("8.5")), &other, false));
        assert!(fpm_preflight_needed(Some(ver("8.5")), &undetected, false));
        assert!(!fpm_preflight_needed(Some(ver("8.5")), &same, false));
        // --wp alone writes nothing
        assert!(!fpm_preflight_needed(None, &other, false));
    }

    #[test]
    fn test_write_nginx_config_replaces_existing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());
        fs::write(&config.nginx_config_file_path, ORIGINAL_CONFIG).expect("write config");

        assert_eq!(
            write_nginx_config(&config, "server { listen 81; }\n"),
            Ok(())
        );
        let written = fs::read_to_string(&config.nginx_config_file_path).expect("read config");
        assert_eq!(written, "server { listen 81; }\n");
    }

    #[test]
    fn test_write_nginx_config_never_creates_a_missing_file() {
        let tmp = TempDir::new_in("/tmp").expect("create temp dir");
        let config = config_in(tmp.path());

        assert_eq!(write_nginx_config(&config, ORIGINAL_CONFIG), Err(()));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
    }

    /// [`update_with_php`] to 8.3 on a config with `content`: its result and
    /// what the config then holds. `validate` gets the config's directory.
    fn php_step(
        content: &str,
        validate: impl FnOnce(&Path) -> Result<(), ConfigCheckError>,
    ) -> (Result<bool, StepError>, String) {
        let tmp = nginx_writable_tmp();
        let conf_d = tmp.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        let config = config_in(&conf_d);
        fs::write(&config.nginx_config_file_path, content).unwrap();
        let result = update_with_php(&config, ver("8.3"), || validate(tmp.path()));
        // A failed restore: see below.
        let moved = tmp.path().join("away/example.com.conf");
        let after = fs::read_to_string(&config.nginx_config_file_path)
            .or_else(|_| fs::read_to_string(moved));
        (result, after.unwrap())
    }

    /// A config on PHP `version`.
    fn on_php(version: &str) -> String {
        format!("server {{\n    fastcgi_pass unix:/var/run/php/php{version}-fpm.sock;\n}}\n")
    }

    #[test]
    fn php_step_switches_or_has_nothing_to_do() {
        let switched = php_step(&on_php("8.5"), |_| Ok(()));
        assert_eq!(switched, (Ok(true), on_php("8.3")));
        let same = php_step(&on_php("8.3"), |_| panic!("nothing to check"));
        assert_eq!(same, (Ok(false), on_php("8.3")));
    }

    #[test]
    fn php_step_failures_have_their_code_and_state() {
        let invalid = || Err(ConfigCheckError::Invalid("injected".into()));
        let tcp = "server {\n    fastcgi_pass 127.0.0.1:9000;\n}\n";
        let not_rewritten = php_step(tcp, |_| panic!("nothing to check"));
        let refused = StepError::unchanged(ErrorCode::PhpUndetectable);
        assert_eq!(not_rewritten, (Err(refused), tcp.to_string()));

        let undone = php_step(&on_php("8.5"), |_| invalid());
        let code = ErrorCode::NginxConfigFailed;
        let rolled_back = StepError::undone(code, SiteState::RolledBack);
        assert_eq!(undone, (Err(rolled_back), on_php("8.5")));

        // The directory is gone, so nothing can be written there.
        let stuck = php_step(&on_php("8.5"), |tmp| {
            fs::rename(tmp.join("conf.d"), tmp.join("away")).unwrap();
            invalid()
        });
        let left = StepError::after_restore(code, Err(()));
        assert_eq!(stuck, (Err(left), on_php("8.3")));
        take_error_lines();
    }

    /// The record of what was taken back: nothing without a change.
    #[test]
    fn php_step_records_its_restore() {
        let config = StepCode::NginxConfig;
        let invalid = || Err(ConfigCheckError::Invalid("injected".into()));
        take_undone();
        let _ = php_step(&on_php("8.5"), |_| Ok(()));
        let _ = php_step("server {}", |_| panic!("nothing to check"));
        assert_eq!(take_undone(), []);
        let _ = php_step(&on_php("8.5"), |_| invalid());
        assert_eq!(take_undone(), [RollbackStep::done(config)]);
        let _ = php_step(&on_php("8.5"), |tmp| {
            fs::rename(tmp.join("conf.d"), tmp.join("away")).unwrap();
            invalid()
        });
        let undone = take_undone();
        assert_eq!(undone.len(), 1);
        assert!(undone[0].step() == config && !undone[0].is_ok());
        take_error_lines();
    }

    #[test]
    fn php_step_without_a_usable_config_file_changes_nothing() {
        let tmp = nginx_writable_tmp();
        let config = config_in(tmp.path());
        let step = || update_with_php(&config, ver("8.3"), || panic!("nothing to check"));
        let expected = Err(StepError::unchanged(ErrorCode::FilesystemFailed));
        assert_eq!(step(), expected, "missing");
        // Read through the symlink, but never written.
        let target = tmp.path().join("target");
        fs::write(&target, on_php("8.5")).unwrap();
        std::os::unix::fs::symlink(&target, &config.nginx_config_file_path).unwrap();
        assert_eq!(step(), expected, "symlink");
        assert_eq!(fs::read_to_string(target).unwrap(), on_php("8.5"));
        take_error_lines();
    }

    #[test]
    fn an_undetectable_version_is_refused_before_the_socket_is_checked() {
        let refused = resolve_update_php(None, true, false, "server {}").unwrap_err();
        assert_eq!(refused.code(), ErrorCode::PhpUndetectable);
        assert_eq!(refused.state(), SiteState::Unchanged);
        // `--wp` alone needs neither version nor socket.
        let version = resolve_update_php(None, false, false, "server {}");
        assert_eq!(version, Ok(PhpVersion::default_version()));
    }
}
