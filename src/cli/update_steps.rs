//! The sub-steps `update` can run, and the records of what became of each part
//! of the run (pure data).
//!
//! Shared by [`crate::cli::update::update_site`], which runs the parts and
//! records them, and the two parts that depend on what happened before them:
//! [`crate::cli::https_urls`] and [`crate::cli::setup::update`]. Keeping them
//! here makes that dependency one-way.

use crate::cli::outcome::{ErrorCode, RollbackStep, SiteState, StepCode};
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;

/// One sub-step `update` can run, with what it needs to run.
///
/// Adding a step means adding a variant, its [`UpdateStep::changes_config`] arm,
/// its `SiteUpdate::run_step` arm (in `cli::update`), and its place in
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
    /// the new version), then SSL, then WordPress (see
    /// [`UpdateStep::changes_config`]).
    pub(super) fn requested(
        wordpress: Option<DownloadUrl>,
        ssl: bool,
        php: Option<PhpVersion>,
    ) -> Vec<Self> {
        php.map(Self::Php)
            .into_iter()
            .chain(ssl.then_some(Self::Ssl))
            .chain(wordpress.map(Self::WordPress))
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

    /// Whether this step can change the site's Nginx config; Nginx must then be
    /// validated and reloaded, before the steps that do not.
    pub(super) fn changes_config(&self) -> bool {
        match self {
            Self::Php(_) | Self::Ssl => true,
            Self::WordPress(_) => false,
        }
    }
}

/// How a failed `update` sub-step left the site's Nginx config. The failure
/// itself has always been reported already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepFailure {
    /// The config holds what it held before the step (never written, or
    /// restored), but for new locations for ACME challenges, which Nginx has loaded
    /// and which stay if a registration may need them.
    ConfigIntact,
    /// The step wrote the config and could not restore it;
    /// `cli::update::nginx::finish_update` must retry restoring the pre-update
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
    /// * `restored` - Result of `cli::update::nginx::restore_nginx_config` (or a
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

/// Why a part of `update` failed, and what it left. Already printed, through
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

    /// HTTPS is set up already, but does not work; refused, nothing was changed.
    pub(super) fn https_not_working() -> Self {
        Self {
            code: ErrorCode::HttpsNotWorking,
            ..Self::already_enabled()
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

/// How one part of an `update` ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepOutcome {
    /// It changed something, and the change is still there.
    Changed,
    /// Nothing had to be changed.
    Unchanged,
    /// It worked, but its change of the config was taken back at the end.
    Undone,
    /// Wanted, but not done. No failure of its own.
    Skipped,
    /// It failed.
    Failed(StepError),
}

impl StepOutcome {
    /// Its error, if it failed.
    pub(super) fn error(self) -> Option<StepError> {
        match self {
            Self::Failed(error) => Some(error),
            _ => None,
        }
    }

    /// Whether the `--wp` step that ended like this may have written the site's
    /// `wp-config.php`: also if a later part of it failed. It does nothing
    /// before it knows that there is none.
    pub(super) fn may_have_added_wordpress(self) -> bool {
        match self {
            Self::Changed => true,
            Self::Failed(error) => error.state == SiteState::Partial,
            Self::Unchanged | Self::Undone | Self::Skipped => false,
        }
    }

    /// Whether it failed or was not done.
    pub(super) fn is_missing(self) -> bool {
        matches!(self, Self::Failed(_) | Self::Skipped)
    }
}

/// A part of an `update` that has a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UpdatePart {
    /// A requested step.
    Step(UpdateStep),
    /// The check and reload of Nginx, before the steps (`--ssl` on a site with
    /// HTTPS) or after them; recorded only if one failed, and only once
    /// ([`Records::push_nginx_failure`]).
    NginxReload,
    /// The switch of the WordPress URLs to `https://`.
    WordpressUrls,
    /// `--setup`.
    Setup,
}

/// What became of one part of an `update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StepRecord {
    /// Which part.
    pub(super) part: UpdatePart,
    /// How it ended.
    pub(super) outcome: StepOutcome,
    /// The error lines printed meanwhile
    /// ([`crate::utils::diag::take_error_lines`]): why it failed or was
    /// skipped. Never a password.
    pub(super) lines: Vec<String>,
}

impl StepRecord {
    /// What this part has left.
    ///
    /// Files stay whatever happens to the config: WordPress, and the
    /// certificates of an HTTPS block that was taken back.
    pub(super) fn state(&self) -> SiteState {
        match self.outcome {
            StepOutcome::Failed(error) => error.state,
            StepOutcome::Unchanged | StepOutcome::Skipped => SiteState::Unchanged,
            StepOutcome::Undone if self.part == UpdatePart::Step(UpdateStep::Ssl) => {
                SiteState::Partial
            }
            StepOutcome::Undone => SiteState::RolledBack,
            StepOutcome::Changed => SiteState::Partial,
        }
    }

    /// Whether its change of the site's config is on the disk.
    fn changed_config(&self) -> bool {
        self.outcome == StepOutcome::Changed
            && matches!(&self.part, UpdatePart::Step(step) if step.changes_config())
    }
}

/// Everything an `update` did, in execution order: the only source for the
/// final Nginx action, the re-run hints, the exit code, the error and the steps
/// in the document.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Records {
    /// What became of each part.
    parts: Vec<StepRecord>,
    /// What was taken back, or was to be, whichever part did it.
    rollback: Vec<RollbackStep>,
}

impl Records {
    /// Adds the record of the part that ended last.
    pub(super) fn push(&mut self, part: UpdatePart, outcome: StepOutcome, lines: Vec<String>) {
        self.parts.push(StepRecord {
            part,
            outcome,
            lines,
        });
    }

    /// Adds what was taken back since the last call.
    pub(super) fn add_undone(&mut self, steps: Vec<RollbackStep>) {
        self.rollback.extend(steps);
    }

    /// Whether any part so far failed or was not done.
    pub(super) fn any_missing(&self) -> bool {
        self.iter().any(|record| record.outcome.is_missing())
    }

    /// Everything that was taken back, in order.
    pub(super) fn rollback(&self) -> &[RollbackStep] {
        &self.rollback
    }

    /// Whether the last restore of the config failed: a person must repair it.
    pub(super) fn config_is_broken(&self) -> bool {
        let mut restores = self.rollback.iter().rev();
        restores
            .find(|undone| undone.step() == StepCode::NginxConfig)
            .is_some_and(|last| !last.is_ok())
    }

    /// Records that Nginx could not load the config. There is at most one such
    /// record per run: a second failure (before and after the steps) joins the
    /// first, with the lines of both, its own code and the worse state.
    ///
    /// # Arguments
    ///
    /// * `error`, `lines` - Of the failure.
    pub(super) fn push_nginx_failure(&mut self, error: StepError, lines: Vec<String>) {
        let mut all = self.parts.iter_mut();
        let Some(first) = all.find(|record| record.part == UpdatePart::NginxReload) else {
            return self.push(UpdatePart::NginxReload, StepOutcome::Failed(error), lines);
        };
        let state = first.state().max(error.state);
        first.outcome = StepOutcome::Failed(StepError { state, ..error });
        first.lines.extend(lines);
    }

    /// All records, in order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &StepRecord> {
        self.parts.iter()
    }

    /// The records of what failed, with the errors.
    pub(super) fn failures(&self) -> impl Iterator<Item = (&StepRecord, StepError)> {
        self.iter()
            .filter_map(|record| Some((record, record.outcome.error()?)))
    }

    /// The requested steps and how they ended.
    pub(super) fn steps(&self) -> impl Iterator<Item = (&UpdateStep, StepOutcome)> {
        self.iter().filter_map(|record| match &record.part {
            UpdatePart::Step(step) => Some((step, record.outcome)),
            _ => None,
        })
    }

    /// How the `--php` step ended, if there was one.
    pub(super) fn php(&self) -> Option<StepOutcome> {
        self.outcome_of(|step| matches!(step, UpdateStep::Php(_)))
    }

    /// How the `--wp` step ended, if there was one.
    pub(super) fn wordpress(&self) -> Option<StepOutcome> {
        self.outcome_of(|step| matches!(step, UpdateStep::WordPress(_)))
    }

    /// How the `--ssl` step ended, if there was one.
    pub(super) fn ssl(&self) -> Option<StepOutcome> {
        self.outcome_of(|step| *step == UpdateStep::Ssl)
    }

    /// How the step chosen by `is_it` ended.
    fn outcome_of(&self, is_it: impl Fn(&UpdateStep) -> bool) -> Option<StepOutcome> {
        self.steps()
            .find(|(step, _)| is_it(step))
            .map(|(_, outcome)| outcome)
    }

    /// Whether a requested step changed the site's config, and the change is
    /// still there.
    pub(super) fn config_changed(&self) -> bool {
        self.iter().any(StepRecord::changed_config)
    }

    /// The step that left the config modified, if any
    /// ([`StepFailure::ConfigLeftModified`]). At most one can: `--ssl` does not
    /// run after a failed `--php`.
    pub(super) fn left_modified(&mut self) -> Option<(&mut StepError, &mut Vec<String>)> {
        self.parts
            .iter_mut()
            .find_map(|record| match &mut record.outcome {
                StepOutcome::Failed(error) if error.failure == StepFailure::ConfigLeftModified => {
                    Some((error, &mut record.lines))
                }
                _ => None,
            })
    }

    /// Marks every change of the config as undone, once the pre-update config
    /// is back.
    pub(super) fn undo_config_changes(&mut self) {
        let changed = self
            .parts
            .iter_mut()
            .filter(|record| record.changed_config());
        changed.for_each(|record| record.outcome = StepOutcome::Undone);
    }

    /// What the whole run has left: the worst of all parts.
    pub(super) fn state(&self) -> SiteState {
        let states = self.iter().map(StepRecord::state);
        states.max().unwrap_or(SiteState::Unchanged)
    }

    /// Records of `steps` that ended with `outcomes`, without lines, for tests.
    #[cfg(test)]
    pub(super) fn of(steps: &[UpdateStep], outcomes: &[StepOutcome]) -> Self {
        assert_eq!(steps.len(), outcomes.len());
        let mut records = Self::default();
        for (step, outcome) in steps.iter().zip(outcomes) {
            records.push(UpdatePart::Step(step.clone()), *outcome, vec![]);
        }
        records
    }
}

/// Whether Nginx must load the config at the end of an `update` although no step
/// changed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reload {
    /// Yes, also if a step failed, and without a word if it works: an earlier
    /// run may have ended between its change and its reload.
    Quietly,
    /// No: it was reloaded before the steps, or that failed and is reported.
    Done,
    /// Yes, whatever failed: WordPress is about to rely on the HTTPS block that
    /// is on the disk.
    Always,
}

/// Where `cli::update::nginx::finish_update` left Nginx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NginxApply {
    /// Nginx was left alone at the end: no step changed the config, and the
    /// reload was done or tried before the steps ([`Reload::Done`]).
    NotNeeded,
    /// The config passed `nginx -t` and Nginx was reloaded, whether or not a
    /// step changed anything.
    Reloaded,
    /// No step changed the config, but Nginx cannot load it again: `nginx -t`
    /// fails. It may still run an older one.
    CheckFailed,
    /// The config is valid and on disk, but the reload failed: this update's
    /// Nginx changes, or those of an earlier run, may not be live.
    ReloadFailed,
    /// The pre-update config was written back (not reloaded): every change of
    /// this update to the config file is undone; files the successful steps
    /// created are kept. After `--php` with `--ssl` Nginx may still run the
    /// new PHP version (`cli::update::nginx::RunningNginx`).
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
    /// * `restored` - Result of `cli::update::nginx::restore_pre_update_config`.
    pub(super) fn after_restore(restored: Result<(), ()>) -> Self {
        match restored {
            Ok(()) => Self::Restored,
            Err(()) => Self::RestoreFailed,
        }
    }
}

/// A step that failed with an intact config, for tests.
#[cfg(test)]
pub(super) const FAILED: StepOutcome = StepOutcome::Failed(StepError {
    failure: StepFailure::ConfigIntact,
    code: ErrorCode::FilesystemFailed,
    state: SiteState::Unchanged,
});

/// A step that could not restore the config, for tests.
#[cfg(test)]
pub(super) const LEFT_MODIFIED: StepOutcome = StepOutcome::Failed(StepError {
    failure: StepFailure::ConfigLeftModified,
    code: ErrorCode::NginxConfigFailed,
    state: SiteState::Partial,
});

/// A step whose feature exists already, for tests.
#[cfg(test)]
pub(super) const PRESENT: StepOutcome = StepOutcome::Failed(StepError {
    failure: StepFailure::AlreadyPresent,
    code: ErrorCode::AlreadyEnabled,
    state: SiteState::Unchanged,
});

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
        assert!(!wp_step().changes_config());
        assert!(UpdateStep::Ssl.changes_config());
    }

    #[test]
    fn a_wordpress_step_that_left_something_may_have_added_it() {
        let failed = |error| StepOutcome::Failed(error);
        let code = ErrorCode::FilesystemFailed;
        for (outcome, added) in [
            (StepOutcome::Changed, true),
            (failed(StepError::partial(code)), true),
            (failed(StepError::unchanged(code)), false),
            (PRESENT, false),
            (StepOutcome::Unchanged, false),
            (StepOutcome::Skipped, false),
        ] {
            assert_eq!(outcome.may_have_added_wordpress(), added, "{outcome:?}");
        }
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
            vec![UpdateStep::Ssl, wp_step()]
        );
    }

    #[test]
    fn test_php_step_nginx_change_is_changed() {
        assert!(UpdateStep::Php(ver("8.3")).changes_config());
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
            vec![UpdateStep::Php(ver("8.3")), UpdateStep::Ssl, wp_step()]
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
        let not_working = StepError {
            code: ErrorCode::HttpsNotWorking,
            ..present
        };
        assert_eq!(StepError::https_not_working(), not_working);
    }

    #[test]
    fn test_update_step_flag() {
        let steps = [UpdateStep::Php(ver("8.5")), wp_step(), UpdateStep::Ssl];
        let flags: Vec<String> = steps.iter().map(|s| s.flag()).collect();
        assert_eq!(flags, ["--php 8.5", "--wp", "--ssl"]);
    }

    /// `--php 8.3 --wp --ssl` that ended with `outcomes`.
    fn records(outcomes: [StepOutcome; 3]) -> Records {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl];
        Records::of(&steps, &outcomes)
    }

    #[test]
    fn records_find_each_step_and_every_failure() {
        use StepOutcome::*;
        let mut all = records([Changed, FAILED, Skipped]);
        all.push(UpdatePart::NginxReload, FAILED, vec!["x".into()]);
        assert_eq!(all.php(), Some(Changed));
        assert_eq!(all.wordpress(), Some(FAILED));
        assert_eq!(all.ssl(), Some(Skipped));
        assert_eq!(all.steps().count(), 3);
        let failed: Vec<&UpdatePart> = all.failures().map(|(record, _)| &record.part).collect();
        let wordpress = UpdatePart::Step(wp_step());
        assert_eq!(failed, [&wordpress, &UpdatePart::NginxReload]);
        let none = Records::default();
        assert_eq!(
            (none.php(), none.wordpress(), none.ssl()),
            (None, None, None)
        );
    }

    #[test]
    fn nginx_has_one_record_with_every_failure() {
        use SiteState::{Partial, RolledBack, Unchanged};
        let (reload, config) = (ErrorCode::NginxReloadFailed, ErrorCode::NginxConfigFailed);
        for (first, second, state) in [
            (Partial, Unchanged, Partial),
            (Unchanged, Partial, Partial),
            (Unchanged, RolledBack, RolledBack),
        ] {
            let mut all = Records::default();
            all.push_nginx_failure(StepError::undone(reload, first), vec!["1".into()]);
            all.push(UpdatePart::Setup, FAILED, vec!["other".into()]);
            all.push_nginx_failure(StepError::undone(config, second), vec!["2".into()]);
            let records: Vec<&StepRecord> = all.iter().collect();
            let expected = StepRecord {
                part: UpdatePart::NginxReload,
                outcome: StepOutcome::Failed(StepError::undone(config, state)),
                lines: vec!["1".into(), "2".into()],
            };
            assert_eq!(records.len(), 2);
            assert_eq!(*records[0], expected);
            assert_eq!(records[1].lines, ["other"]);
        }
    }

    #[test]
    fn only_a_failed_or_skipped_part_is_missing() {
        use StepOutcome::*;
        assert!(FAILED.is_missing() && Skipped.is_missing());
        for there in [Changed, Unchanged, Undone] {
            assert!(!there.is_missing(), "{there:?}");
            assert_eq!(there.error(), None);
        }
        assert_eq!(Skipped.error(), None);
    }

    /// WordPress changes no config, so nothing of it is ever undone.
    #[test]
    fn a_restore_undoes_only_changes_of_the_config() {
        use StepOutcome::*;
        let mut all = records([Changed; 3]);
        assert!(all.config_changed());
        all.undo_config_changes();
        assert_eq!(all, records([Undone, Changed, Undone]));
        assert!(!all.config_changed());
        for others in [[Unchanged, Changed, Skipped], [FAILED, Changed, PRESENT]] {
            let mut all = records(others);
            assert!(!all.config_changed(), "{others:?}");
            all.undo_config_changes();
            assert_eq!(all, records(others));
        }
    }

    /// Only the last attempt counts, and only of the config.
    #[test]
    fn the_config_is_broken_if_its_last_restore_failed() {
        let failed = |step| RollbackStep::failed(step, "x");
        let (config, ssl) = (StepCode::NginxConfig, StepCode::SslDirectory);
        for (steps, broken) in [
            (vec![], false),
            (vec![RollbackStep::done(config)], false),
            (vec![RollbackStep::done(config), failed(ssl)], false),
            (vec![failed(config)], true),
            (vec![failed(config), RollbackStep::done(ssl)], true),
            (vec![failed(config), RollbackStep::done(config)], false),
            (vec![RollbackStep::done(config), failed(config)], true),
        ] {
            let mut records = Records::default();
            // In two parts, as the steps report them.
            let (first, rest) = steps.split_at(steps.len() / 2);
            records.add_undone(first.to_vec());
            records.add_undone(rest.to_vec());
            assert_eq!(records.rollback(), steps);
            assert_eq!(records.config_is_broken(), broken, "{steps:?}");
        }
    }

    #[test]
    fn the_step_that_left_the_config_modified_is_found() {
        use StepOutcome::*;
        assert!(
            records([FAILED, Changed, PRESENT])
                .left_modified()
                .is_none()
        );
        let mut all = records([LEFT_MODIFIED, FAILED, Skipped]);
        all.left_modified().unwrap().1.push("more".into());
        let lines: Vec<usize> = all.iter().map(|record| record.lines.len()).collect();
        assert_eq!(lines, [1, 0, 0]);
    }

    #[test]
    fn the_state_is_the_worst_of_all_parts() {
        use SiteState::{Partial, RolledBack, Unchanged as Nothing};
        use StepOutcome::*;
        let rolled_back = Failed(StepError::undone(ErrorCode::SslFailed, RolledBack));
        for (outcomes, state) in [
            ([Changed, FAILED, FAILED], Partial),
            ([Undone, FAILED, FAILED], RolledBack),
            ([Unchanged, FAILED, Skipped], Nothing),
            // Files stay after a restore.
            ([FAILED, Changed, FAILED], Partial),
            ([Undone, FAILED, Undone], Partial),
            ([Unchanged, FAILED, rolled_back], RolledBack),
            ([LEFT_MODIFIED, FAILED, Skipped], Partial),
        ] {
            assert_eq!(records(outcomes).state(), state, "{outcomes:?}");
        }
        assert_eq!(Records::default().state(), Nothing);
    }

    #[test]
    fn test_nginx_apply_success_and_restore_mapping() {
        assert!(NginxApply::NotNeeded.succeeded() && NginxApply::Reloaded.succeeded());
        for apply in [
            NginxApply::CheckFailed,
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
