//! How a `--setup` of `update` ended, and what the `--json` document says about
//! it (pure): one [`SetupEnd`] decides code, state,
//! `installed` and which logins are reported. Contract:
//! `docs/plans/json-output.md`, J5.3.

use crate::cli::outcome::{ErrorCode, SiteState, UserReport};
use crate::cli::update_steps::{StepError, StepOutcome};
use crate::utils::wp_cli::WpCliError;
use crate::utils::wp_setup::{NonAdminState, SetupFailure, SetupStep, non_admin_state};

use super::PreparedSetup;

/// How the setup of an existing site ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli) enum SetupEnd {
    /// Every step is done.
    Finished,
    /// Every step is done, but the login could not be printed (never with
    /// `--json`).
    LoginLost,
    /// Not tried, because a step of the update or Nginx failed. The site was
    /// checked before, or its WordPress is new: it is not installed.
    Skipped,
    /// The check right before the first step refused, with this code.
    Refused(ErrorCode),
    /// It is proven that `core install` never started.
    NeverStarted,
    /// `core install` found WordPress installed and did nothing.
    FoundInstalled,
    /// `core install` failed after it had started, or may have.
    InstallUnknown,
    /// The first step failed after it had started, or may have, or the site could not
    /// be opened. It is closed ([`crate::utils::wp_guard`]): a repeat finishes it.
    StillClosed,
    /// WordPress is installed, but a later step failed; what became of the
    /// second user, if the profile has one.
    Unfinished(Option<NonAdminState>),
}

/// Whether the users of a setup exist (`users[].created`; `None`: unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Created {
    /// The administrator.
    pub(super) admin: Option<bool>,
    /// The second user.
    pub(super) non_admin: Option<bool>,
}

impl SetupEnd {
    /// The end of a setup whose step `plan[failed]` failed because of `source`.
    ///
    /// # Arguments
    ///
    /// * `plan` - The whole plan; its first step is `core install`.
    /// * `failed` - Index of the failed step.
    /// * `source` - Why it failed.
    pub(super) fn of_failure(plan: &[SetupStep], failed: usize, source: &SetupFailure) -> Self {
        if failed > 0 {
            return Self::Unfinished(non_admin_state(plan, failed));
        }
        match source {
            SetupFailure::AlreadyInstalled => Self::FoundInstalled,
            SetupFailure::Command(error) if never_started(error) => Self::NeverStarted,
            SetupFailure::Command(_)
            | SetupFailure::OutputTruncated
            | SetupFailure::NotOpened(_)
            | SetupFailure::Mismatch { .. } => Self::InstallUnknown,
        }
    }

    /// Code and state, if it failed: `Unchanged` only if it is proven that this
    /// run's `core install` never started or did nothing.
    pub(super) fn failure(self) -> Option<(ErrorCode, SiteState)> {
        let (failed, installed) = (
            ErrorCode::WordpressSetupFailed,
            ErrorCode::WordpressAlreadyInstalled,
        );
        match self {
            Self::Finished | Self::Skipped => None,
            Self::Refused(code) => Some((code, SiteState::Unchanged)),
            Self::NeverStarted => Some((failed, SiteState::Unchanged)),
            Self::FoundInstalled => Some((installed, SiteState::Unchanged)),
            Self::InstallUnknown | Self::StillClosed | Self::Unfinished(_) | Self::LoginLost => {
                Some((failed, SiteState::Partial))
            }
        }
    }

    /// The record of the part `--setup`.
    pub(in crate::cli) fn outcome(self) -> StepOutcome {
        match self.failure() {
            Some((code, state)) => StepOutcome::Failed(StepError::undone(code, state)),
            None if self == Self::Skipped => StepOutcome::Skipped,
            None => StepOutcome::Changed,
        }
    }

    /// Whether WordPress is installed now; `None` if unknown.
    fn installed(self) -> Option<bool> {
        match self {
            Self::Finished | Self::LoginLost | Self::Unfinished(_) | Self::FoundInstalled => {
                Some(true)
            }
            Self::Refused(ErrorCode::WordpressAlreadyInstalled) => Some(true),
            Self::Skipped | Self::NeverStarted => Some(false),
            Self::Refused(_) | Self::InstallUnknown | Self::StillClosed => None,
        }
    }

    /// Which users exist. `None` only if it is proven that this run created
    /// none and its passwords are nobody's: they would be lost otherwise.
    fn created(self) -> Option<Created> {
        let (admin, non_admin) = match self {
            Self::Finished | Self::LoginLost => (Some(true), Some(true)),
            Self::Unfinished(state) => (Some(true), state.and_then(exists)),
            Self::InstallUnknown | Self::StillClosed => (None, Some(false)),
            Self::Skipped | Self::Refused(_) | Self::NeverStarted | Self::FoundInstalled => {
                return None;
            }
        };
        Some(Created { admin, non_admin })
    }
}

/// `created` of a second user in `state`.
fn exists(state: NonAdminState) -> Option<bool> {
    match state {
        NonAdminState::Created => Some(true),
        NonAdminState::Unknown => None,
        NonAdminState::NotCreated => Some(false),
    }
}

/// Whether `error` proves that the command never ran. `Spawn` does not: it is
/// also returned when a command that ran could not be fed or waited for.
fn never_started(error: &WpCliError) -> bool {
    match error {
        WpCliError::NotFound(_)
        | WpCliError::Insecure(_)
        | WpCliError::InsecureParent { .. }
        | WpCliError::Io(_) => true,
        WpCliError::Spawn(_)
        | WpCliError::Failed { .. }
        | WpCliError::TimedOut { .. }
        | WpCliError::Unexpected { .. } => false,
    }
}

/// A setup that ended, with everything the document says about it.
#[derive(Debug)]
pub(in crate::cli) struct EndedSetup {
    /// What was, or was to be, applied.
    pub(super) setup: PreparedSetup,
    /// How it ended.
    pub(super) end: SetupEnd,
    /// The commands after which a refused setup works ([`super::incomplete`]).
    pub(super) recovery: Vec<String>,
}

impl EndedSetup {
    /// See [`SetupEnd::outcome`].
    pub(in crate::cli) fn outcome(&self) -> StepOutcome {
        self.end.outcome()
    }

    /// The commands after which a repeat works, for `error.recovery`; mostly none.
    pub(in crate::cli) fn recovery(&self) -> &[String] {
        &self.recovery
    }

    /// Whether WordPress is installed now; `None` if unknown.
    pub(in crate::cli) fn installed(&self) -> Option<bool> {
        match self.end {
            // Nothing was done about what an earlier run had left.
            SetupEnd::Skipped | SetupEnd::NeverStarted if self.setup.interrupted => None,
            end => end.installed(),
        }
    }

    /// Name of the requested profile.
    pub(in crate::cli) fn profile_name(&self) -> &str {
        self.setup.profile_name()
    }

    /// The users with their passwords, for the document only; empty if this run
    /// certainly created none ([`SetupEnd::created`]).
    pub(in crate::cli) fn users(&self) -> Vec<UserReport> {
        let created = self.end.created();
        created.map_or_else(Vec::new, |created| self.setup.users_if(created))
    }

    /// Lines for stderr if the document is lost: how to replace each generated
    /// password that is, or may be, in use. Never a password.
    pub(in crate::cli) fn lost_document_lines(&self) -> Vec<String> {
        if self.end == SetupEnd::StillClosed {
            // A repeat sets new passwords, and nobody can use the old ones.
            return Vec::new();
        }
        let users = self.users();
        let what = match self.end {
            SetupEnd::InstallUnknown => {
                "  If WordPress is installed, its generated passwords are lost."
            }
            _ => "  WordPress is installed, but its generated passwords are lost.",
        };
        let mut lines = self.setup.lost_password_lines(&users, what);
        let to_create = matches!(
            self.end,
            SetupEnd::Unfinished(Some(NonAdminState::Unknown | NonAdminState::NotCreated))
        );
        // Without a lost password there is nothing to say.
        if self.end == SetupEnd::InstallUnknown && !lines.is_empty() {
            let what = "  If the user is missing or has no admin rights, run the commands above that create it and set its role, with a new password.";
            lines.push(what.to_string());
        }
        if to_create {
            let what =
                "  If you create the second user by hand, choose a new password for it as well.";
            lines.push(what.to_string());
        }
        lines
    }
}

#[cfg(test)]
impl EndedSetup {
    /// [`PreparedSetup::for_tests`] that ended with `end`.
    pub(in crate::cli) fn for_tests(end: SetupEnd) -> Self {
        let setup = PreparedSetup::for_tests();
        Self {
            setup,
            end,
            recovery: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::PasswordSource;
    use crate::utils::setup_profile::{Secret, SetupProfile, resolve};
    use crate::utils::wp_cli::ParentFault;
    use crate::utils::wp_setup::{Scheme, SiteUrl, plan_setup};
    use std::time::Duration;

    /// The plan of the default profile.
    fn plan() -> Vec<SetupStep> {
        let setup = resolve(&SetupProfile::default(), "example.com").unwrap();
        plan_setup(&setup, &SiteUrl::new(Scheme::Http, "example.com"))
    }

    /// Index of the step that creates the second user.
    fn user_step(plan: &[SetupStep]) -> usize {
        let label = "create user non-admin";
        plan.iter().position(|s| s.cli.label == label).unwrap()
    }

    /// Every way a command can fail, and whether that proves that it never ran.
    fn command_errors() -> [(WpCliError, bool); 8] {
        let text = || "x".to_string();
        [
            (WpCliError::NotFound(text()), true),
            (WpCliError::Insecure(text()), true),
            (
                WpCliError::InsecureParent {
                    dir: "/x".into(),
                    fault: ParentFault::OwnerOrMode,
                    message: text(),
                },
                true,
            ),
            (WpCliError::Io(text()), true),
            (WpCliError::Spawn(text()), false),
            (
                WpCliError::Failed {
                    label: text(),
                    status: 1,
                    stderr: text(),
                },
                false,
            ),
            (
                WpCliError::TimedOut {
                    label: text(),
                    after: Duration::from_secs(1),
                    stderr: text(),
                },
                false,
            ),
            (
                WpCliError::Unexpected {
                    label: text(),
                    output: text(),
                },
                false,
            ),
        ]
    }

    /// `(installed, [(username, created)])` as the document has it.
    fn reported(end: SetupEnd) -> (Option<bool>, Vec<(String, Option<bool>)>) {
        let ended = EndedSetup::for_tests(end);
        let users = ended.users().into_iter();
        let users = users.map(|user| (user.username, user.created)).collect();
        (ended.installed(), users)
    }

    /// Both users of the default profile with their `created`.
    fn both(admin: Option<bool>, second: Option<bool>) -> Vec<(String, Option<bool>)> {
        vec![("test".into(), admin), ("non-admin".into(), second)]
    }

    /// The credentials rule: whatever does not prove that `core install` never
    /// ran keeps the logins.
    #[test]
    fn logins_are_left_out_only_if_core_install_provably_did_nothing() {
        let plan = plan();
        for (error, never_ran) in command_errors() {
            let source = SetupFailure::Command(error);
            let end = SetupEnd::of_failure(&plan, 0, &source);
            let expected = if never_ran {
                (Some(false), vec![])
            } else {
                (None, both(None, Some(false)))
            };
            assert_eq!(reported(end), expected, "{source:?}");
            // `core install` worked: nothing about a later step matters.
            let end = SetupEnd::of_failure(&plan, 1, &source);
            let expected = (Some(true), both(Some(true), Some(false)));
            assert_eq!(reported(end), expected, "{source:?}");
        }
        let mismatch = SetupFailure::Mismatch {
            expected: "a".into(),
            actual: "b".into(),
        };
        for source in [SetupFailure::OutputTruncated, mismatch] {
            let end = SetupEnd::of_failure(&plan, 0, &source);
            assert_eq!(end, SetupEnd::InstallUnknown, "{source:?}");
        }
        let not_opened = SetupFailure::NotOpened("x".to_string());
        let end = SetupEnd::of_failure(&plan, 0, &not_opened);
        assert_eq!(end, SetupEnd::InstallUnknown);
        let end = SetupEnd::of_failure(&plan, 0, &SetupFailure::AlreadyInstalled);
        assert_eq!(reported(end), (Some(true), vec![]));
    }

    #[test]
    fn the_second_user_follows_the_failed_step() {
        let plan = plan();
        let at = user_step(&plan);
        let later = [plan.clone(), plan.clone()].concat();
        let source = SetupFailure::OutputTruncated;
        for (failed, created) in [(at - 1, Some(false)), (at, None), (at + 1, Some(true))] {
            let end = SetupEnd::of_failure(&later, failed, &source);
            let expected = (Some(true), both(Some(true), created));
            assert_eq!(reported(end), expected, "{failed}");
        }
    }

    /// The table of the plan: outcome, `installed` and `users` of each end.
    #[test]
    fn each_end_has_its_row() {
        use ErrorCode::{
            NotWordpress, SetupPreflightFailed, WordpressAlreadyInstalled, WordpressSetupFailed,
        };
        let failed = |code, state| StepOutcome::Failed(StepError::undone(code, state));
        let unchanged = |code| failed(code, SiteState::Unchanged);
        let partial = failed(WordpressSetupFailed, SiteState::Partial);
        let (yes, no) = (Some(true), Some(false));
        for (end, outcome, installed, users) in [
            (
                SetupEnd::Finished,
                StepOutcome::Changed,
                yes,
                both(yes, yes),
            ),
            (SetupEnd::LoginLost, partial, yes, both(yes, yes)),
            (SetupEnd::Skipped, StepOutcome::Skipped, no, vec![]),
            (
                SetupEnd::Refused(WordpressAlreadyInstalled),
                unchanged(WordpressAlreadyInstalled),
                yes,
                vec![],
            ),
            (
                SetupEnd::Refused(SetupPreflightFailed),
                unchanged(SetupPreflightFailed),
                None,
                vec![],
            ),
            (
                SetupEnd::Refused(NotWordpress),
                unchanged(NotWordpress),
                None,
                vec![],
            ),
            (
                SetupEnd::NeverStarted,
                unchanged(WordpressSetupFailed),
                no,
                vec![],
            ),
            (
                SetupEnd::FoundInstalled,
                unchanged(WordpressAlreadyInstalled),
                yes,
                vec![],
            ),
            (SetupEnd::InstallUnknown, partial, None, both(None, no)),
            (SetupEnd::StillClosed, partial, None, both(None, no)),
            (
                SetupEnd::Unfinished(Some(NonAdminState::Unknown)),
                partial,
                yes,
                both(yes, None),
            ),
        ] {
            assert_eq!(end.outcome(), outcome, "{end:?}");
            assert_eq!(reported(end), (installed, users), "{end:?}");
        }
    }

    /// Its password is in the profile, so nothing is lost.
    #[test]
    fn a_lost_document_without_a_generated_password_says_nothing() {
        let profile = SetupProfile {
            admin_password: Some(Secret::new("Prof-pass-word-1".to_string())),
            ..SetupProfile::default()
        };
        let mut ended = EndedSetup::for_tests(SetupEnd::InstallUnknown);
        ended.setup.resolved = resolve(&profile, "example.com").unwrap();
        assert_eq!(ended.lost_document_lines(), [""; 0]);
    }

    /// Exactly the passwords that are, or may be, in use need a new one.
    #[test]
    fn a_lost_document_names_a_command_per_password_in_use() {
        let resets = |end| {
            let ended = EndedSetup::for_tests(end);
            let lines = ended.lost_document_lines();
            for user in ended.users() {
                assert_eq!(user.password_source, PasswordSource::Generated);
                let shown = lines.iter().any(|l| l.contains(user.password.expose()));
                assert!(!shown, "{end:?}");
            }
            let of = |login: &str| {
                let comment = format!("    # set a new password for {login}");
                lines.contains(&comment)
            };
            let found = (of("test"), of("non-admin"));
            (found, lines)
        };
        let unfinished = |state| SetupEnd::Unfinished(Some(state));
        for (end, expected, says) in [
            (
                SetupEnd::Finished,
                (true, true),
                "WordPress is installed, but",
            ),
            (
                SetupEnd::InstallUnknown,
                (true, false),
                "If WordPress is installed,",
            ),
            (
                unfinished(NonAdminState::Created),
                (true, true),
                "is installed, but",
            ),
            (
                unfinished(NonAdminState::Unknown),
                (true, true),
                "create the second user",
            ),
            (
                unfinished(NonAdminState::NotCreated),
                (true, false),
                "create the second user",
            ),
        ] {
            let (found, lines) = resets(end);
            assert_eq!(found, expected, "{end:?}");
            assert!(lines.join("\n").contains(says), "{end:?}: {lines:?}");
            let by_hand = lines.iter().any(|l| l.contains("second user"));
            let to_create = says.contains("second user");
            assert_eq!(by_hand, to_create, "{end:?}");
            let incomplete = lines
                .iter()
                .any(|l| l.contains("missing or has no admin rights"));
            assert_eq!(incomplete, end == SetupEnd::InstallUnknown, "{end:?}");
        }
        for end in [
            SetupEnd::Skipped,
            SetupEnd::StillClosed,
            SetupEnd::NeverStarted,
            SetupEnd::FoundInstalled,
            SetupEnd::Refused(ErrorCode::NotWordpress),
        ] {
            assert_eq!(resets(end).1, [""; 0], "{end:?}");
        }
    }

    #[test]
    fn nobody_knows_what_an_interrupted_setup_has_installed() {
        for (end, of_a_new_site) in [
            (SetupEnd::Skipped, Some(false)),
            (SetupEnd::NeverStarted, Some(false)),
            (SetupEnd::StillClosed, None),
        ] {
            let mut ended = EndedSetup::for_tests(end);
            assert_eq!(ended.installed(), of_a_new_site, "{end:?}");
            ended.setup.interrupted = true;
            assert_eq!(ended.installed(), None, "{end:?}");
        }
    }
}
