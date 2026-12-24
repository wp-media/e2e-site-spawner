//! The order in which a site is moved, and what a failure leads to (pure).
//!
//! acme.sh must never put its files where the config on the disk does not look, or a
//! renewal fails weeks later without a word. So the config changes first and the
//! registrations last, and after a failure the config is only taken back while no
//! registration needs it. Between any two steps the run may be killed: every renewal
//! that worked before works then, too (tested on all paths).
//!
//! Nginx cannot be asked about a deactivated site, nor does it load the config. So the
//! text must prove everything before anything changes ([`Step::Prove`]); then the order
//! is the same.

/// What is to be done for a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Situation {
    /// Nginx does not load the config.
    pub(super) deactivated: bool,
    /// The config has locations of an older e2sp, which can be replaced.
    pub(super) old_config: bool,
    /// A registration has the site directory and can be moved.
    pub(super) to_move: bool,
    /// A registration has the directory outside the sites already.
    pub(super) outside: bool,
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    /// Prove from the texts of the host alone that renewals work with the new locations
    /// once the site is active, and that nothing serves it now. Changes nothing.
    Prove,
    /// Write the new locations into the config.
    WriteConfig,
    /// `nginx -t`.
    CheckConfig,
    /// Reload, and prove that Nginx has loaded the config.
    Load,
    /// Ask Nginx for a file in the directory outside the sites.
    Ask,
    /// Give the registrations that directory.
    MoveRegistrations,
    /// Write the config from before; Nginx has not loaded the new one.
    RestoreConfig,
    /// Write the config from before and reload.
    TakeBack,
    /// Nothing.
    End(End),
}

/// How the site ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    /// Everything was as wanted.
    Unchanged,
    /// Everything is as wanted now.
    Changed,
    /// Something is not. The config is as before, unless that failed, too.
    Failed,
    /// Something is not, but the new locations stay in the config: a registration
    /// needs them, or may.
    FailedWithNewConfig,
}

impl Situation {
    /// The first step.
    ///
    /// An old config is replaced also if every registration names the directory outside:
    /// their renewals fail, whatever Nginx answers, as the site can make that look right.
    pub(super) fn first(self) -> Step {
        if !self.to_move && !self.outside {
            Step::End(End::Unchanged)
        } else if self.deactivated {
            Step::Prove
        } else if self.old_config {
            Step::WriteConfig
        } else if self.to_move {
            // The text may be new and not loaded.
            Step::Load
        } else {
            Step::Ask
        }
    }

    /// What follows on `step`.
    ///
    /// # Arguments
    ///
    /// * `step` - The last step.
    /// * `worked` - Whether it did what it is for.
    pub(super) fn after(self, step: Step, worked: bool) -> Step {
        match (step, worked) {
            (Step::Prove, true) if self.old_config => Step::WriteConfig,
            (Step::Prove, true) => self.finish(),
            // `activate` runs `nginx -t`.
            (Step::WriteConfig, true) if self.deactivated => self.finish(),
            (Step::WriteConfig, true) => Step::CheckConfig,
            (Step::Prove | Step::WriteConfig, false) => Step::End(End::Failed),
            (Step::CheckConfig, true) => Step::Load,
            // Nobody may keep a config with which Nginx cannot start.
            (Step::CheckConfig, false) => Step::RestoreConfig,
            (Step::Load, true) => Step::Ask,
            (Step::Load | Step::Ask, false) => self.undo(),
            (Step::Ask, true) => self.finish(),
            (Step::MoveRegistrations, true) => Step::End(End::Changed),
            // Some may have moved.
            (Step::MoveRegistrations, false) => Step::End(self.failed()),
            (Step::RestoreConfig | Step::TakeBack, _) => Step::End(End::Failed),
            (Step::End(end), _) => Step::End(end),
        }
    }

    /// What is left to do once the config is known to serve both directories.
    fn finish(self) -> Step {
        if self.to_move {
            Step::MoveRegistrations
        } else if self.old_config {
            Step::End(End::Changed)
        } else {
            Step::End(End::Unchanged)
        }
    }

    /// What a failure leads to once Nginx may have loaded the config.
    fn undo(self) -> Step {
        if self.old_config && !self.outside {
            Step::TakeBack
        } else {
            Step::End(self.failed())
        }
    }

    /// The end of a failure that takes nothing back.
    fn failed(self) -> End {
        if self.old_config {
            End::FailedWithNewConfig
        } else {
            End::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::End::*;
    use super::Step::*;
    use super::*;

    /// Every situation.
    fn situations() -> impl Iterator<Item = Situation> {
        (0..16).map(|bits| Situation {
            deactivated: bits & 8 != 0,
            old_config: bits & 1 != 0,
            to_move: bits & 2 != 0,
            outside: bits & 4 != 0,
        })
    }

    /// An old config with the registration of an older e2sp.
    const OLD: Situation = Situation {
        deactivated: false,
        old_config: true,
        to_move: true,
        outside: false,
    };

    /// All steps if only `failing` fail.
    fn path(situation: Situation, failing: &[Step]) -> Vec<Step> {
        let mut steps = vec![situation.first()];
        while !matches!(steps.last(), Some(End(_))) {
            let step = steps[steps.len() - 1];
            steps.push(situation.after(step, !failing.contains(&step)));
        }
        steps
    }

    /// Each row of the table in the plan that a step can cause.
    #[test]
    fn an_old_site_is_moved_or_as_before() {
        let begin = [WriteConfig, CheckConfig, Load, Ask];
        let all = |more: &[Step]| [&begin[..], more].concat();
        assert_eq!(path(OLD, &[]), all(&[MoveRegistrations, End(Changed)]));
        for (failing, expected) in [
            (&[WriteConfig][..], vec![WriteConfig, End(Failed)]),
            (
                &[CheckConfig],
                vec![WriteConfig, CheckConfig, RestoreConfig, End(Failed)],
            ),
            (
                &[Load],
                vec![WriteConfig, CheckConfig, Load, TakeBack, End(Failed)],
            ),
            (&[Ask], all(&[TakeBack, End(Failed)])),
            (&[Ask, TakeBack], all(&[TakeBack, End(Failed)])),
            (
                &[MoveRegistrations],
                all(&[MoveRegistrations, End(FailedWithNewConfig)]),
            ),
        ] {
            assert_eq!(path(OLD, failing), expected, "{failing:?}");
        }
    }

    /// A killed run left the new config, or a person has added the lines.
    #[test]
    fn with_a_config_that_stays_only_the_registration_moves() {
        let site = Situation {
            old_config: false,
            ..OLD
        };
        assert_eq!(
            path(site, &[]),
            [Load, Ask, MoveRegistrations, End(Changed)]
        );
        assert_eq!(path(site, &[Load]), [Load, End(Failed)]);
        assert_eq!(path(site, &[Ask]), [Load, Ask, End(Failed)]);
        let not_moved = [Load, Ask, MoveRegistrations, End(Failed)];
        assert_eq!(path(site, &[MoveRegistrations]), not_moved);
    }

    #[test]
    fn a_moved_site_is_only_asked() {
        let site = Situation {
            deactivated: false,
            old_config: false,
            to_move: false,
            outside: true,
        };
        assert_eq!(path(site, &[]), [Ask, End(Unchanged)]);
        assert_eq!(path(site, &[Ask]), [Ask, End(Failed)]);
        let none = Situation {
            outside: false,
            ..site
        };
        assert_eq!(path(none, &[]), [End(Unchanged)]);
        let old = Situation {
            old_config: true,
            ..none
        };
        assert_eq!(path(old, &[]), [End(Unchanged)]);
    }

    /// E.g. an old config from a backup: whatever happens, going back would only make
    /// the renewals fail for certain.
    #[test]
    fn new_locations_stay_if_a_registration_needs_them() {
        let site = Situation {
            deactivated: false,
            old_config: true,
            to_move: false,
            outside: true,
        };
        let begin = [WriteConfig, CheckConfig, Load];
        assert_eq!(path(site, &[]), [&begin[..], &[Ask, End(Changed)]].concat());
        let kept = End(FailedWithNewConfig);
        assert_eq!(path(site, &[Load]), [&begin[..], &[kept]].concat());
        assert_eq!(path(site, &[Ask]), [&begin[..], &[Ask, kept]].concat());
        // But not if Nginx rejects them.
        let rejected = [WriteConfig, CheckConfig, RestoreConfig, End(Failed)];
        assert_eq!(path(site, &[CheckConfig]), rejected);
    }

    /// Without a proof nothing changes; with one, neither `nginx -t` nor a reload runs,
    /// as Nginx does not load the file.
    #[test]
    fn a_deactivated_site_moves_only_with_a_proof() {
        for site in situations().filter(|site| site.deactivated) {
            let has_work = site.to_move || site.outside;
            let mut expected = vec![Prove];
            expected.extend(site.old_config.then_some(WriteConfig));
            expected.extend(site.to_move.then_some(MoveRegistrations));
            let changes = expected.len() > 1;
            expected.push(End(if changes { Changed } else { Unchanged }));
            if !has_work {
                expected = vec![End(Unchanged)];
            }
            assert_eq!(path(site, &[]), expected, "{site:?}");
            if has_work {
                assert_eq!(path(site, &[Prove]), [Prove, End(Failed)], "{site:?}");
            }
        }
        let site = Situation {
            deactivated: true,
            ..OLD
        };
        let not_written = [Prove, WriteConfig, End(Failed)];
        assert_eq!(path(site, &[WriteConfig]), not_written);
        let not_moved = [
            Prove,
            WriteConfig,
            MoveRegistrations,
            End(FailedWithNewConfig),
        ];
        assert_eq!(path(site, &[MoveRegistrations]), not_moved);
    }

    /// The host, as far as renewals depend on it.
    #[derive(Debug, Clone, Copy)]
    struct World {
        /// The config on the disk has the new locations.
        new_config: bool,
        /// The running Nginx has them.
        new_running: bool,
        /// Some registration has the directory outside.
        outside: bool,
        /// The site is deactivated, and this is what its proof would find.
        proof: Option<bool>,
    }

    impl World {
        /// Whether every renewal works, now and after any later reload: the new
        /// locations serve both directories, the old ones only the site. For a
        /// deactivated site: once it is active, or by whatever else serves it now. If
        /// the proof fails, the new locations may be of no use.
        fn renews(self) -> bool {
            let serves_both = self.new_config && self.proof.unwrap_or(self.new_running);
            !self.outside || serves_both
        }

        /// Whether `step` can end like this.
        fn allows(self, step: Step, worked: bool) -> bool {
            step != Prove || self.proof == Some(worked)
        }

        /// What `step` changes. If it fails, it may have changed nothing.
        fn after(self, step: Step, worked: bool) -> Self {
            match step {
                WriteConfig if worked => Self {
                    new_config: true,
                    ..self
                },
                RestoreConfig if worked => Self {
                    new_config: false,
                    ..self
                },
                Load if worked => Self {
                    new_running: self.new_config,
                    ..self
                },
                TakeBack if worked => Self {
                    new_config: false,
                    new_running: false,
                    ..self
                },
                // One of two may have moved.
                MoveRegistrations => Self {
                    outside: true,
                    ..self
                },
                _ => self,
            }
        }
    }

    /// Follows every path from `step` and checks each state in between, i.e. what a
    /// SIGKILL there leaves.
    fn follow(site: Situation, step: Step, world: World, worked_before: bool, depth: usize) {
        assert!(depth < 9, "no end: {site:?}");
        assert!(
            world.renews() || !worked_before,
            "{site:?} {step:?} {world:?}"
        );
        if step == MoveRegistrations {
            let is_known = world.proof.unwrap_or(world.new_running);
            assert!(world.new_config && is_known, "{site:?}");
        }
        if matches!(step, End(Changed | Unchanged)) {
            assert!(world.renews(), "{site:?}");
        }
        if site.deactivated {
            let asks_nginx = [CheckConfig, Load, Ask, RestoreConfig, TakeBack];
            assert!(!asks_nginx.contains(&step), "{site:?} {step:?}");
        }
        if matches!(step, End(_)) {
            return;
        }
        for worked in [true, false] {
            if !world.allows(step, worked) {
                continue;
            }
            let next = site.after(step, worked);
            follow(
                site,
                next,
                world.after(step, worked),
                worked_before,
                depth + 1,
            );
        }
    }

    /// Whatever fails and whenever the run is killed: what renewed before still renews,
    /// and a success means that all does.
    #[test]
    fn no_path_breaks_a_renewal() {
        for site in situations() {
            // The text can be new and Nginx run an older one. Of a deactivated site it
            // runs none: there the bit is what the proof finds.
            for loaded in [true, false] {
                let world = World {
                    new_config: !site.old_config,
                    new_running: !site.deactivated && !site.old_config && loaded,
                    outside: site.outside,
                    proof: site.deactivated.then_some(loaded),
                };
                if !site.deactivated && !loaded && !site.old_config && !site.to_move {
                    continue; // Then `Ask` fails, which this model does not know.
                }
                follow(site, site.first(), world, world.renews(), 0);
            }
        }
    }
}
