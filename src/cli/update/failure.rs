//! The error of a failed `update`, made from its records (pure). Contract:
//! `docs/plans/json-output.md`, J5.2 "Combining".

use crate::cli::outcome::{CommandError, ErrorCode};
use crate::cli::update_steps::{Records, StepError, StepRecord};

/// The error of an `update`, if any part failed; else it succeeded.
///
/// # Arguments
///
/// * `records` - Of the whole run.
///
/// # Returns
///
/// `code`: that of the only failure, else `update_failed`. `message`: the first
/// line of the first one; `details`: all other lines of the failures. `state`:
/// what the whole run has left.
pub(super) fn update_error(records: &Records) -> Option<CommandError> {
    let failures: Vec<(&StepRecord, StepError)> = records.failures().collect();
    let code = match failures.as_slice() {
        [] => return None,
        [(_, only)] => only.code,
        _ => ErrorCode::UpdateFailed,
    };
    let lines: Vec<&str> = failures
        .iter()
        .flat_map(|(record, _)| &record.lines)
        .map(String::as_str)
        .collect();
    Some(CommandError::new(code, records.state(), &lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::SiteState::{Partial, RolledBack, Unchanged};
    use crate::cli::update_steps::{StepOutcome, UpdatePart, UpdateStep, ver, wp_step};

    /// `--ssl` that failed, was undone and said why in two lines.
    fn ssl() -> StepRecord {
        StepRecord {
            part: UpdatePart::Step(UpdateStep::Ssl),
            outcome: StepOutcome::Failed(StepError::undone(ErrorCode::SslFailed, RolledBack)),
            lines: vec!["✗ no certificate".into(), "  why".into()],
        }
    }

    /// `--php` that ended with `outcome` after one error line.
    fn php(outcome: StepOutcome) -> StepRecord {
        StepRecord {
            part: UpdatePart::Step(UpdateStep::Php(ver("8.3"))),
            outcome,
            lines: vec!["✗ no version".into()],
        }
    }

    /// The error of a run with these records.
    fn error_of<const N: usize>(all: [StepRecord; N]) -> Option<CommandError> {
        let mut records = Records::default();
        for record in all {
            records.push(record.part, record.outcome, record.lines);
        }
        update_error(&records)
    }

    #[test]
    fn one_failure_gives_its_code_and_several_their_own() {
        let refused = || StepOutcome::Failed(StepError::unchanged(ErrorCode::PhpUndetectable));
        assert_eq!(
            error_of([ssl()]),
            Some(CommandError::new(
                ErrorCode::SslFailed,
                RolledBack,
                "✗ no certificate\n  why"
            ))
        );
        assert_eq!(
            error_of([php(refused()), ssl()]),
            Some(CommandError::new(
                ErrorCode::UpdateFailed,
                RolledBack,
                "no version\n✗ no certificate\n  why"
            ))
        );
        // What the other steps left counts as well.
        let mut added = php(StepOutcome::Changed);
        added.part = UpdatePart::Step(wp_step());
        let state = |other| error_of([other, php(refused())]).map(|error| error.state());
        assert_eq!(state(added), Some(Partial));
        assert_eq!(state(php(StepOutcome::Unchanged)), Some(Unchanged));
    }

    /// Only the lines of failures get into the error.
    #[test]
    fn what_did_not_fail_is_no_error() {
        use StepOutcome::{Changed, Skipped, Undone};
        assert_eq!(error_of([]), None);
        assert_eq!(error_of([php(Changed)]), None);
        for other in [Changed, StepOutcome::Unchanged, Undone, Skipped] {
            let error = error_of([php(other), ssl()]).unwrap();
            assert_eq!(error.code(), ErrorCode::SslFailed, "{other:?}");
            let alone = error_of([ssl()]).unwrap();
            let lines = |error: &CommandError| format!("{error:?}").contains("no version");
            assert!(!lines(&error) && !lines(&alone), "{error:?}");
        }
    }
}
