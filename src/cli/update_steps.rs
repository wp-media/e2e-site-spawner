//! The sub-steps `update` can run and how they left Nginx (pure data).
//!
//! Shared by [`crate::cli::update::update_site`], which runs the steps
//! (`UpdateStep::run` lives there, next to the I/O it calls), and
//! [`crate::cli::setup::update`], which plans an `update --setup` re-run
//! from their outcomes. Keeping them here makes that dependency one-way.

use crate::cli::outcome::{ErrorCode, SiteState};
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;

/// Whether a successful `update` sub-step modified the site's Nginx config.
///
/// Lets [`crate::cli::update::update_site`] decide if Nginx must be
/// validated and reloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NginxChange {
    /// The step left the Nginx config untouched (e.g. WordPress install).
    Unchanged,
    /// The step rewrote the Nginx config; a reload is needed to apply it.
    Changed,
}

/// One sub-step `update` can run, with what it needs to run.
///
/// Adding a step means adding a variant, its [`UpdateStep::nginx_change`] arm,
/// its `UpdateStep::run` arm (in `cli::update`), and its place in
/// [`UpdateStep::requested`]; the compiler flags every match to update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UpdateStep {
    /// Switch every `fastcgi_pass` to this PHP-FPM version (`--php`).
    Php(PhpVersion),
    /// Install WordPress, downloaded from this archive URL, into a static
    /// site (`--wp`).
    WordPress(DownloadUrl),
    /// Issue a certificate and append the HTTPS block (`--ssl`).
    Ssl,
}

impl UpdateStep {
    /// Lists the steps the user asked for, in execution order.
    ///
    /// # Arguments
    ///
    /// * `wordpress` - The archive URL when `--wp` was passed.
    /// * `ssl` - `--ssl` was passed.
    /// * `php` - The `--php` value, if any.
    ///
    /// # Returns
    ///
    /// The requested steps: PHP first (so the HTTPS block appended later uses
    /// the new version), then WordPress, then SSL.
    pub(super) fn requested(
        wordpress: Option<DownloadUrl>,
        ssl: bool,
        php: Option<PhpVersion>,
    ) -> Vec<Self> {
        php.map(Self::Php)
            .into_iter()
            .chain(wordpress.map(Self::WordPress))
            .chain(ssl.then_some(Self::Ssl))
            .collect()
    }

    /// The `update` flag that requests this step (e.g. `--php 8.5`).
    pub(super) fn flag(&self) -> String {
        match self {
            Self::Php(version) => format!("--php {version}"),
            Self::WordPress(_) => "--wp".to_string(),
            Self::Ssl => "--ssl".to_string(),
        }
    }

    /// Whether this step must be skipped because an earlier `--php` step failed.
    ///
    /// The SSL step writes the resolved PHP version into the HTTPS block; if
    /// the HTTP block could not be switched, the two would disagree.
    ///
    /// # Arguments
    ///
    /// * `php_failed` - A preceding [`UpdateStep::Php`] step failed.
    ///
    /// # Returns
    ///
    /// `true` for [`UpdateStep::Ssl`] after a failed PHP switch.
    pub(super) fn blocked_by_php_failure(&self, php_failed: bool) -> bool {
        php_failed && *self == Self::Ssl
    }

    /// How a successful run of this step affects the Nginx config.
    ///
    /// # Returns
    ///
    /// [`NginxChange::Changed`] for steps that rewrite the site's config (a
    /// PHP switch to the version already in use is reported as unchanged by
    /// `UpdateStep::run` in `cli::update`).
    pub(super) fn nginx_change(&self) -> NginxChange {
        match self {
            Self::Php(_) | Self::Ssl => NginxChange::Changed,
            Self::WordPress(_) => NginxChange::Unchanged,
        }
    }
}
/// How a failed `update` sub-step left the site's Nginx config. The failure
/// itself has always been reported already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepFailure {
    /// The config holds what it held before the step (never written, or
    /// restored), or the step was skipped.
    ConfigIntact,
    /// The step wrote the config and could not restore it;
    /// `cli::update::finish_update` must retry restoring the pre-update
    /// config.
    ConfigLeftModified,
    /// The step's feature already exists (refused before any change, so the
    /// config is intact); repeating the flag can never succeed.
    AlreadyPresent,
}

impl StepFailure {
    /// Classifies a failed step from the result of its own restore attempt.
    ///
    /// # Arguments
    ///
    /// * `restored` - Result of `cli::update::restore_nginx_config` (or a
    ///   rollback built on it).
    ///
    /// # Returns
    ///
    /// [`StepFailure::ConfigIntact`] if the restore succeeded,
    /// [`StepFailure::ConfigLeftModified`] otherwise.
    pub(super) fn after_restore(restored: Result<(), ()>) -> Self {
        match restored {
            Ok(()) => Self::ConfigIntact,
            Err(()) => Self::ConfigLeftModified,
        }
    }
}

/// Why a sub-step failed, and what it left. Already printed, through
/// [`crate::utils::diag::error_line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StepError {
    /// What happened to the Nginx config: drives the final restore and the
    /// re-run hints.
    pub(super) failure: StepFailure,
    /// Stable code.
    pub(super) code: ErrorCode,
    /// What the step left behind.
    pub(super) state: SiteState,
}

impl StepError {
    /// The feature exists already; refused, nothing was changed.
    pub(super) fn already_enabled() -> Self {
        Self {
            failure: StepFailure::AlreadyPresent,
            code: ErrorCode::AlreadyEnabled,
            state: SiteState::Unchanged,
        }
    }

    /// The step failed with `code` before it changed anything.
    pub(super) fn unchanged(code: ErrorCode) -> Self {
        Self::undone(code, SiteState::Unchanged)
    }

    /// The step failed with `code` and left something, but not in the config.
    pub(super) fn partial(code: ErrorCode) -> Self {
        Self::undone(code, SiteState::Partial)
    }

    /// The step failed with `code` and the config is as before it.
    ///
    /// # Arguments
    ///
    /// * `code` - Stable code.
    /// * `state` - What is left apart from the config.
    pub(super) fn undone(code: ErrorCode, state: SiteState) -> Self {
        Self {
            failure: StepFailure::ConfigIntact,
            code,
            state,
        }
    }

    /// The step failed with `code` after it wrote the config.
    ///
    /// # Arguments
    ///
    /// * `code` - Stable code.
    /// * `restored` - Whether the config could be restored, and if so, what is
    ///   left apart from it.
    pub(super) fn after_restore(code: ErrorCode, restored: Result<SiteState, ()>) -> Self {
        Self {
            failure: StepFailure::after_restore(restored.map(|_| ())),
            code,
            state: restored.unwrap_or(SiteState::Partial),
        }
    }
}

/// Result of one `update` sub-step as far as Nginx cares: the impact on
/// success, or how the step failed ([`StepError::failure`]).
pub(super) type UpdateStepOutcome = Result<NginxChange, StepFailure>;

/// Where `cli::update::finish_update` left Nginx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NginxApply {
    /// No step changed the config; Nginx was left alone.
    NotNeeded,
    /// The combined config passed `nginx -t` and Nginx was reloaded.
    Reloaded,
    /// The combined config is valid and on disk, but the reload failed: this
    /// update's Nginx changes are not live yet.
    ReloadFailed,
    /// The pre-update config was written back (not reloaded): every change of
    /// this update to the config file is undone; files the successful steps
    /// created are kept. After `--php` with `--ssl` Nginx may still run the
    /// new PHP version (`cli::update::RunningNginx`).
    Restored,
    /// Writing the pre-update config back failed (reported as CRITICAL).
    RestoreFailed,
}

impl NginxApply {
    /// Whether this update's Nginx changes (if any) are live as intended.
    pub(super) fn succeeded(self) -> bool {
        matches!(self, Self::NotNeeded | Self::Reloaded)
    }

    /// Maps a pre-update restore result.
    ///
    /// # Arguments
    ///
    /// * `restored` - Result of `cli::update::restore_pre_update_config`.
    pub(super) fn after_restore(restored: Result<(), ()>) -> Self {
        match restored {
            Ok(()) => Self::Restored,
            Err(()) => Self::RestoreFailed,
        }
    }
}

/// Parses a known-good version literal for tests.
#[cfg(test)]
pub(super) fn ver(s: &str) -> PhpVersion {
    PhpVersion::parse(s).expect("valid test version")
}

/// The `--wp` step with the default (wordpress.org) archive URL, for tests.
#[cfg(test)]
pub(super) fn wp_step() -> UpdateStep {
    UpdateStep::WordPress(DownloadUrl::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_update_step_nginx_change_mapping() {
        assert_eq!(wp_step().nginx_change(), NginxChange::Unchanged);
        assert_eq!(UpdateStep::Ssl.nginx_change(), NginxChange::Changed);
    }

    #[test]
    fn test_requested_steps_follow_flags_in_order() {
        assert_eq!(UpdateStep::requested(None, false, None), vec![]);
        assert_eq!(
            UpdateStep::requested(Some(DownloadUrl::default()), false, None),
            vec![wp_step()]
        );
        assert_eq!(
            UpdateStep::requested(None, true, None),
            vec![UpdateStep::Ssl]
        );
        assert_eq!(
            UpdateStep::requested(Some(DownloadUrl::default()), true, None),
            vec![wp_step(), UpdateStep::Ssl]
        );
    }

    #[test]
    fn test_php_step_nginx_change_is_changed() {
        assert_eq!(
            UpdateStep::Php(ver("8.3")).nginx_change(),
            NginxChange::Changed
        );
    }

    #[test]
    fn test_requested_wordpress_step_carries_its_url() {
        let mirror = DownloadUrl::parse("https://mirror.test/wp.tar.gz").expect("valid URL");
        assert_eq!(
            UpdateStep::requested(Some(mirror.clone()), false, None),
            vec![UpdateStep::WordPress(mirror)]
        );
    }

    #[test]
    fn test_requested_steps_put_php_first() {
        let php = Some(ver("8.3"));
        assert_eq!(
            UpdateStep::requested(None, false, php),
            vec![UpdateStep::Php(ver("8.3"))]
        );
        assert_eq!(
            UpdateStep::requested(None, true, php),
            vec![UpdateStep::Php(ver("8.3")), UpdateStep::Ssl]
        );
        assert_eq!(
            UpdateStep::requested(Some(DownloadUrl::default()), true, php),
            vec![UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl]
        );
    }

    #[test]
    fn test_only_ssl_is_blocked_by_a_failed_php_switch() {
        assert!(UpdateStep::Ssl.blocked_by_php_failure(true));
        assert!(!UpdateStep::Ssl.blocked_by_php_failure(false));
        assert!(!wp_step().blocked_by_php_failure(true));
        assert!(!UpdateStep::Php(ver("8.3")).blocked_by_php_failure(true));
    }

    #[test]
    fn test_step_failure_after_restore() {
        assert_eq!(
            StepFailure::after_restore(Ok(())),
            StepFailure::ConfigIntact
        );
        assert_eq!(
            StepFailure::after_restore(Err(())),
            StepFailure::ConfigLeftModified
        );
    }

    #[test]
    fn step_errors_say_what_is_left() {
        let code = ErrorCode::SslFailed;
        for (error, failure, state) in [
            (
                StepError::unchanged(code),
                StepFailure::ConfigIntact,
                SiteState::Unchanged,
            ),
            (
                StepError::undone(code, SiteState::RolledBack),
                StepFailure::ConfigIntact,
                SiteState::RolledBack,
            ),
            (
                StepError::partial(code),
                StepFailure::ConfigIntact,
                SiteState::Partial,
            ),
            (
                StepError::after_restore(code, Ok(SiteState::RolledBack)),
                StepFailure::ConfigIntact,
                SiteState::RolledBack,
            ),
            (
                StepError::after_restore(code, Err(())),
                StepFailure::ConfigLeftModified,
                SiteState::Partial,
            ),
        ] {
            let expected = StepError {
                failure,
                code,
                state,
            };
            assert_eq!(error, expected);
        }
        let present = StepError {
            failure: StepFailure::AlreadyPresent,
            code: ErrorCode::AlreadyEnabled,
            state: SiteState::Unchanged,
        };
        assert_eq!(StepError::already_enabled(), present);
    }

    #[test]
    fn test_update_step_flag() {
        let steps = [UpdateStep::Php(ver("8.5")), wp_step(), UpdateStep::Ssl];
        let flags: Vec<String> = steps.iter().map(|s| s.flag()).collect();
        assert_eq!(flags, ["--php 8.5", "--wp", "--ssl"]);
    }

    #[test]
    fn test_nginx_apply_success_and_restore_mapping() {
        assert!(NginxApply::NotNeeded.succeeded() && NginxApply::Reloaded.succeeded());
        for apply in [
            NginxApply::ReloadFailed,
            NginxApply::Restored,
            NginxApply::RestoreFailed,
        ] {
            assert!(!apply.succeeded(), "{apply:?}");
        }
        assert_eq!(NginxApply::after_restore(Ok(())), NginxApply::Restored);
        assert_eq!(
            NginxApply::after_restore(Err(())),
            NginxApply::RestoreFailed
        );
    }
}
