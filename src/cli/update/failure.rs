//! What a failed `update` tells about itself: its error, made from everything
//! that failed (pure). Contract: `docs/plans/json-output.md`, J5.2 "Combining".

use super::RunningNginx;
use crate::cli::outcome::{CommandError, ErrorCode, SiteState};
use crate::cli::update_steps::{NginxApply, NginxChange, UpdateStep, UpdateStepOutcome};

/// One thing of an `update` that failed. Already printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Failure {
    /// Stable code.
    pub(super) code: ErrorCode,
    /// What it left behind.
    pub(super) state: SiteState,
    /// The printed error lines ([`crate::utils::diag::take_error_lines`]).
    pub(super) lines: Vec<String>,
}

/// The code of the final Nginx result, if that is a failure of its own.
///
/// # Arguments
///
/// * `apply` - Where Nginx was left.
/// * `step_left_modified` - A step could not restore the config, which is why
///   it was restored at the end: that step has failed already.
///
/// # Returns
///
/// `None` if nothing failed, or only that step did.
fn nginx_code(apply: NginxApply, step_left_modified: bool) -> Option<ErrorCode> {
    match apply {
        NginxApply::NotNeeded | NginxApply::Reloaded => None,
        NginxApply::ReloadFailed => Some(ErrorCode::NginxReloadFailed),
        NginxApply::Restored | NginxApply::RestoreFailed if step_left_modified => None,
        NginxApply::Restored | NginxApply::RestoreFailed => Some(ErrorCode::NginxConfigFailed),
    }
}

/// What the final restore of the config left: `Partial` if it failed, or if the
/// running Nginx may have the new PHP version although the config has not.
fn nginx_state(apply: NginxApply, running: RunningNginx) -> SiteState {
    match (apply, running) {
        (NginxApply::RestoreFailed, _) | (NginxApply::Restored, RunningNginx::MaybeNewPhp) => {
            SiteState::Partial
        }
        _ => SiteState::Unchanged,
    }
}

/// Adds the final Nginx result to the failures of the steps.
///
/// # Arguments
///
/// * `failures` - Of the steps, in order.
/// * `apply`, `step_left_modified` - See [`nginx_code`].
/// * `running` - What Nginx may run by now.
/// * `lines` - What was printed meanwhile. If the result is no failure of its
///   own they belong to the last step that failed.
pub(super) fn add_nginx_result(
    failures: &mut Vec<Failure>,
    apply: NginxApply,
    step_left_modified: bool,
    running: RunningNginx,
    lines: Vec<String>,
) {
    let state = nginx_state(apply, running);
    match nginx_code(apply, step_left_modified) {
        Some(code) => failures.push(Failure { code, state, lines }),
        None => {
            if let Some(step) = failures.last_mut() {
                step.state = step.state.max(state);
                step.lines.extend(lines);
            }
        }
    }
}

/// What the steps that worked have left, once Nginx's final result is known.
///
/// Files stay whatever happened: WordPress, and the certificates of an HTTPS
/// block that was taken back.
///
/// # Arguments
///
/// * `steps` - The requested steps.
/// * `outcomes` - Their outcomes, in the same order.
/// * `apply` - Where Nginx was left.
pub(super) fn state_of_done_steps(
    steps: &[UpdateStep],
    outcomes: &[UpdateStepOutcome],
    apply: NginxApply,
) -> SiteState {
    let left = |(step, outcome): (&UpdateStep, &UpdateStepOutcome)| match (step, outcome) {
        (_, Err(_)) => SiteState::Unchanged, // Its own failure says what it left.
        (UpdateStep::WordPress(_), Ok(_)) => SiteState::Partial,
        (_, Ok(NginxChange::Unchanged)) => SiteState::Unchanged,
        (UpdateStep::Php(_), Ok(NginxChange::Changed)) if apply == NginxApply::Restored => {
            SiteState::RolledBack
        }
        (_, Ok(NginxChange::Changed)) => SiteState::Partial,
    };
    steps
        .iter()
        .zip(outcomes)
        .map(left)
        .max()
        .unwrap_or(SiteState::Unchanged)
}

/// The error of a failed `update`.
///
/// # Arguments
///
/// * `failures` - Everything that failed, in order.
/// * `done` - What everything that worked has left.
///
/// # Returns
///
/// `code`: that of the only failure, else `update_failed`. `message`: the first
/// line of the first one; `details`: all other lines. `state`: the worst.
pub(super) fn combined(failures: Vec<Failure>, done: SiteState) -> CommandError {
    let code = match failures.as_slice() {
        [only] => only.code,
        _ => ErrorCode::UpdateFailed,
    };
    let state = failures
        .iter()
        .map(|failure| failure.state)
        .fold(done, SiteState::max);
    let lines: Vec<String> = failures
        .into_iter()
        .flat_map(|failure| failure.lines)
        .collect();
    CommandError::new(code, state, &lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::SiteState::{Partial, RolledBack, Unchanged};
    use crate::cli::update_steps::NginxApply::*;
    use crate::cli::update_steps::{StepFailure, ver, wp_step};

    /// A failure with one line of text.
    fn failure(code: ErrorCode, state: SiteState, line: &str) -> Failure {
        let lines = vec![line.to_string()];
        Failure { code, state, lines }
    }

    #[test]
    fn nginx_fails_on_its_own_unless_a_step_left_the_config_modified() {
        for (apply, code) in [
            (NotNeeded, None),
            (Reloaded, None),
            (ReloadFailed, Some(ErrorCode::NginxReloadFailed)),
            (Restored, Some(ErrorCode::NginxConfigFailed)),
            (RestoreFailed, Some(ErrorCode::NginxConfigFailed)),
        ] {
            assert_eq!(nginx_code(apply, false), code, "{apply:?}");
        }
        for apply in [Restored, RestoreFailed] {
            assert_eq!(nginx_code(apply, true), None, "{apply:?}");
        }
    }

    #[test]
    fn a_restore_leaves_nothing_only_if_it_worked_and_nginx_has_the_old_php() {
        for (apply, old_php, maybe_new_php) in [
            (NotNeeded, Unchanged, Unchanged),
            (Reloaded, Unchanged, Unchanged),
            (ReloadFailed, Unchanged, Unchanged),
            (Restored, Unchanged, Partial),
            (RestoreFailed, Partial, Partial),
        ] {
            assert_eq!(nginx_state(apply, RunningNginx::PreUpdate), old_php);
            assert_eq!(nginx_state(apply, RunningNginx::MaybeNewPhp), maybe_new_php);
        }
    }

    #[test]
    fn the_nginx_result_is_added_or_belongs_to_the_failed_step() {
        let step = failure(ErrorCode::NginxConfigFailed, RolledBack, "✗ step");
        let add = |mut failures: Vec<Failure>, apply, left_modified| {
            let lines = vec!["✗ nginx".to_string()];
            let running = RunningNginx::PreUpdate;
            add_nginx_result(&mut failures, apply, left_modified, running, lines);
            failures
        };
        let own = failure(ErrorCode::NginxReloadFailed, Unchanged, "✗ nginx");
        let both = add(vec![step.clone()], ReloadFailed, false);
        assert_eq!(both, [step.clone(), own]);
        let one = Failure {
            state: Partial,
            lines: vec!["✗ step".into(), "✗ nginx".into()],
            ..step
        };
        let step = failure(ErrorCode::NginxConfigFailed, RolledBack, "✗ step");
        assert_eq!(add(vec![step], RestoreFailed, true), [one]);
        assert_eq!(add(vec![], Reloaded, false), []);
    }

    #[test]
    fn done_steps_leave_what_the_final_restore_does_not_undo() {
        let steps = [UpdateStep::Php(ver("8.3")), wp_step(), UpdateStep::Ssl];
        let changed = Ok(NginxChange::Changed);
        let unchanged = Ok(NginxChange::Unchanged);
        let failed = Err(StepFailure::ConfigIntact);
        for (outcomes, apply, state) in [
            // The PHP version alone, by what became of the config.
            ([changed, failed, failed], Reloaded, Partial),
            ([changed, failed, failed], ReloadFailed, Partial),
            ([changed, failed, failed], RestoreFailed, Partial),
            ([changed, failed, failed], Restored, RolledBack),
            ([unchanged, failed, failed], NotNeeded, Unchanged),
            // Files stay after a restore.
            ([failed, unchanged, failed], Restored, Partial),
            ([failed, unchanged, failed], NotNeeded, Partial),
            ([changed, failed, changed], Restored, Partial),
            ([failed; 3], Restored, Unchanged),
        ] {
            let left = state_of_done_steps(&steps, &outcomes, apply);
            assert_eq!(left, state, "{outcomes:?} {apply:?}");
        }
        assert_eq!(state_of_done_steps(&[], &[], ReloadFailed), Unchanged);
    }

    #[test]
    fn one_failure_gives_its_code_and_several_their_own() {
        let ssl = || failure(ErrorCode::SslFailed, RolledBack, "✗ no certificate\n  why");
        let php = || failure(ErrorCode::PhpUndetectable, Unchanged, "✗ no version");
        assert_eq!(
            combined(vec![ssl()], Unchanged),
            CommandError::new(ErrorCode::SslFailed, RolledBack, "✗ no certificate\n  why")
        );
        assert_eq!(
            combined(vec![php(), ssl()], Unchanged),
            CommandError::new(
                ErrorCode::UpdateFailed,
                RolledBack,
                "no version\n✗ no certificate\n  why"
            )
        );
        // What the other steps left counts as well.
        assert_eq!(combined(vec![php()], Partial).state(), Partial);
        assert_eq!(combined(vec![php()], Unchanged).state(), Unchanged);
        // Never expected, but then nothing is known.
        assert_eq!(combined(vec![], Partial).code(), ErrorCode::UpdateFailed);
    }
}
