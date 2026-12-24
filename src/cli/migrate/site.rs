//! Moves one site: runs the [`Step`]s on this host and says what happened.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::registered::Registered;
use super::steps::{End, Situation, Step};
use crate::cli::outcome::{ErrorCode, SiteState, WarningCode};
use crate::cli::renewal::{how_to_add_locations, move_out};
use crate::cli::update::Host;
use crate::cli::update::challenge::{AddedLocations, with_new_locations};
use crate::cli::update::nginx::{NginxHost, restore_nginx_config};
use crate::constants::{ACME_CHALLENGE_ROOT, MIGRATION_SITE_TIMEOUT};
use crate::nginx::challenge::{ChallengeLocations, LocationText};
use crate::nginx::challenge_proof::{
    Unproven, any_tls_block_lacks_locations, every_block_has_locations, prove_challenges_served,
};
use crate::nginx::config::{ConfigCheckError, NginxConfig};
use crate::nginx::https_block::has_tls;
use crate::nginx::managed::{ConfigFileState, config_file_state, deactivated_config_path};
use crate::nginx::reload_proof::reload_nginx_proven;
use crate::nginx::{ReloadError, overwrite_nginx_file};
use crate::utils::challenge_check::{
    NotServed, Served, check_served_to_ca, who_serves_deactivated,
};
use crate::utils::diag::{self, error_line, record_error_line};
use crate::utils::ssl;
use crate::utils::term::{err, out};
use crate::utils::untrusted::inline;

/// What moving a site needs from the host. A trait, so that the tests can answer.
pub(super) trait MigrationHost: NginxHost {
    /// The domain confs of the site's registrations ([`ssl::registrations`]).
    fn registrations(&self, site_name: &str) -> Result<Vec<PathBuf>, String>;
    /// See [`reload_nginx_proven`].
    fn load(&self) -> Result<(), ReloadError>;
    /// See [`check_served_to_ca`], which need not wait after [`Self::load`].
    fn check_served(&self, name: &str, site_root: &str) -> Result<Served, NotServed>;
    /// See [`who_serves_deactivated`].
    fn who_serves_deactivated(
        &self,
        site: &NginxConfig,
        names: &BTreeSet<String>,
    ) -> Result<Option<String>, String>;
    /// Time since `began`.
    fn since(&self, began: Instant) -> Duration {
        began.elapsed()
    }
}

/// This host during one run of the command.
#[derive(Default)]
pub(super) struct ThisHost {
    /// acme.sh's certificate home, once it has been asked about a site.
    cert_home: RefCell<Option<PathBuf>>,
}

impl ThisHost {
    /// acme.sh's certificate home; `None` if acme.sh has not answered about any site.
    pub(super) fn cert_home(&self) -> Option<PathBuf> {
        self.cert_home.borrow().clone()
    }
}

impl NginxHost for ThisHost {
    fn check(&self) -> Result<(), ConfigCheckError> {
        Host.check()
    }

    fn reload(&self) -> Result<(), ReloadError> {
        Host.reload()
    }

    fn reload_quietly(&self) -> Result<(), ReloadError> {
        Host.reload_quietly()
    }
}

impl MigrationHost for ThisHost {
    fn registrations(&self, site_name: &str) -> Result<Vec<PathBuf>, String> {
        let dirs = ssl::acme_dirs(site_name)?;
        *self.cert_home.borrow_mut() = dirs[0].path.parent().map(Path::to_path_buf);
        let registrations = dirs.iter().filter(|dir| dir.is_registered());
        Ok(registrations.map(|dir| dir.conf()).collect())
    }

    fn load(&self) -> Result<(), ReloadError> {
        reload_nginx_proven()
    }

    fn check_served(&self, name: &str, site_root: &str) -> Result<Served, NotServed> {
        check_served_to_ca(name, Path::new(site_root), Duration::ZERO)
    }

    fn who_serves_deactivated(
        &self,
        site: &NginxConfig,
        names: &BTreeSet<String>,
    ) -> Result<Option<String>, String> {
        let path = &site.nginx_config_file_path;
        let config = fs::read_to_string(path).map_err(|e| format!("'{path}': {e}"))?;
        let names = names.iter().map(String::as_str);
        who_serves_deactivated(&site.site_name, Path::new(&site.root), names, &config)
    }
}

/// How a site ended. The error lines of a failure are printed and recorded
/// ([`diag::take_error_lines`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Ended {
    /// What it was, or what failed.
    pub(super) result: Result<Moved, ErrorCode>,
    /// What is left of the changes.
    pub(super) state: SiteState,
}

/// What a success was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Moved {
    /// Something had to be changed.
    Changed,
    /// Nothing had to be.
    Unchanged,
}

impl Ended {
    /// A failure that changed nothing.
    pub(super) fn refused(code: ErrorCode) -> Self {
        Self {
            result: Err(code),
            state: SiteState::Unchanged,
        }
    }
}

/// Moves a site ([`super::steps`]). Prints a success, too.
///
/// # Arguments
///
/// * `host` - The host.
/// * `site` - The site; e2sp manages its config. If the name of that file is that of a
///   deactivated one, Nginx does not serve the site.
/// * `found` - Its registrations, not empty.
/// * `began` - When the run got to this site.
pub(super) fn move_site(
    host: &impl MigrationHost,
    site: &NginxConfig,
    found: &Registered,
    began: Instant,
) -> Ended {
    let before = match fs::read_to_string(&site.nginx_config_file_path) {
        Ok(before) => before,
        Err(e) => {
            let path = &site.nginx_config_file_path;
            site_failed(site, &format!("'{path}' cannot be read: {e}"));
            return Ended::refused(ErrorCode::FilesystemFailed);
        }
    };
    let run = SiteRun::new(host, site, found, before, began);
    let ended = run.finish();
    if ended.result.is_ok() {
        warn_about_tls_without_locations(site);
        warn_about_second_config(site);
    }
    ended
}

/// Reports what is wrong with a site; more lines may follow.
pub(super) fn site_failed(site: &NginxConfig, why: &str) {
    error_line(&format!("✗ Site '{}': {why}", site.site_name));
}

/// A site on its way.
struct SiteRun<'a, H> {
    /// See [`move_site`].
    host: &'a H,
    /// See [`move_site`].
    site: &'a NginxConfig,
    /// See [`move_site`].
    found: &'a Registered,
    /// Its config before.
    before: String,
    /// The same with the new locations; `None` if e2sp has no text for it.
    new: Option<String>,
    /// See [`move_site`].
    began: Instant,
    /// The first failure.
    failure: Option<ErrorCode>,
    /// What is left of the changes.
    state: SiteState,
}

impl<'a, H: MigrationHost> SiteRun<'a, H> {
    /// Nothing is done yet. For the arguments see [`move_site`]; `before` is the site's
    /// config.
    fn new(
        host: &'a H,
        site: &'a NginxConfig,
        found: &'a Registered,
        before: String,
        began: Instant,
    ) -> Self {
        Self {
            new: with_new_locations(&before, &site.root),
            before,
            host,
            site,
            found,
            began,
            failure: None,
            state: SiteState::Unchanged,
        }
    }

    /// What is to be done.
    fn situation(&self) -> Situation {
        Situation {
            deactivated: is_deactivated(self.site),
            old_config: self.new.as_ref().is_some_and(|new| *new != self.before),
            to_move: !self.found.to_move.is_empty(),
            outside: self.found.outside,
        }
    }

    /// Runs all steps.
    fn finish(mut self) -> Ended {
        let situation = self.situation();
        let mut step = situation.first();
        let end = loop {
            if let Step::End(end) = step {
                break end;
            }
            let result = self.run(step);
            let worked = result.is_ok();
            self.failure = self.failure.or(result.err());
            step = situation.after(step, worked);
        };
        self.report(end)
    }

    /// Says how the site ended.
    fn report(mut self, end: End) -> Ended {
        for why in &self.found.stuck {
            site_failed(self.site, why);
            self.failure = self.failure.or(Some(ErrorCode::FilesystemFailed));
        }
        for why in &self.found.misplaced {
            site_failed(self.site, &format!("{why}."));
            self.failure = self.failure.or(Some(ErrorCode::ChallengeDirExposed));
        }
        if end == End::FailedWithNewConfig {
            error_line(
                "  Its Nginx config keeps the new lines for ACME challenges: they serve the site directory, too.",
            );
        }
        let result = match (self.failure, end) {
            (Some(code), _) => Err(code),
            (None, End::Unchanged) => Ok(Moved::Unchanged),
            (None, _) => Ok(Moved::Changed),
        };
        if result == Ok(Moved::Changed) {
            let name = &self.site.site_name;
            let once_active = if is_deactivated(self.site) {
                ". The site is deactivated: renewals work once it is activated"
            } else {
                ""
            };
            out!(
                "✓ Site '{name}': acme.sh renews the certificate through '{ACME_CHALLENGE_ROOT}' now, not through the site directory{once_active}"
            );
        }
        Ended {
            result,
            state: self.state,
        }
    }

    /// Runs one step.
    ///
    /// # Errors
    ///
    /// What did not work, reported.
    fn run(&mut self, step: Step) -> Result<(), ErrorCode> {
        match step {
            Step::Prove => self.prove(),
            Step::WriteConfig => self.write_config(),
            Step::CheckConfig => self.check_config(),
            Step::Load => self.load(),
            Step::Ask => self.ask(),
            Step::MoveRegistrations => self.move_registrations(),
            Step::RestoreConfig => {
                let restored = restore_nginx_config(self.site, &self.before);
                self.state = restored.map_or(SiteState::Partial, |()| SiteState::RolledBack);
                Ok(())
            }
            Step::TakeBack => {
                let locations = ChallengeLocations::of(&self.before, &self.site.root);
                self.state = AddedLocations::to(locations).take_back(self.host, self.site);
                Ok(())
            }
            Step::End(_) => Ok(()),
        }
    }

    /// [`Step::Prove`]: the config with the new locations is one, no other config serves
    /// the site meanwhile, and no rule for all sites stands against it.
    ///
    /// # Errors
    ///
    /// `site_deactivated`.
    fn prove(&self) -> Result<(), ErrorCode> {
        let config = self.new.as_deref().unwrap_or(&self.before);
        let names = self.found.names.iter().map(String::as_str);
        let proof = prove_challenges_served(config, &self.site.root, names);
        let lacks_lines = matches!(proof, Err(Unproven::Locations { .. }));
        let elsewhere = || {
            self.host
                .who_serves_deactivated(self.site, &self.found.names)
        };
        let why = match proof {
            Err(why) => why.to_string(),
            Ok(()) => match elsewhere() {
                Ok(None) => return Ok(()),
                Ok(Some(who)) => who,
                Err(why) => format!("e2sp could not check whether another config serves it: {why}"),
            },
        };
        self.not_proven(&why, lacks_lines);
        Err(ErrorCode::SiteDeactivated)
    }

    /// Reports that nobody knows whether renewals would work after a change.
    ///
    /// # Arguments
    ///
    /// * `why` - A sentence without its full stop.
    /// * `lacks_lines` - The lines to add help.
    fn not_proven(&self, why: &str, lacks_lines: bool) {
        site_failed(
            self.site,
            &format!(
                "it is deactivated, so Nginx cannot be asked about it, and nothing else proves that renewals work through '{ACME_CHALLENGE_ROOT}': {why}."
            ),
        );
        if self.found.is_exposed() {
            error_line(
                "  acme.sh still tries to renew its certificate, and writes into the site directory, where local users can redirect it.",
            );
        }
        if lacks_lines {
            for line in &how_to_add_locations(&self.site.root)[..2] {
                error_line(line);
            }
        }
        let name = &self.site.site_name;
        error_line(&format!(
            "  Activate it, then run this again: sudo e2sp activate {name} && sudo e2sp migrate-acme {name}"
        ));
    }

    /// [`Step::WriteConfig`].
    ///
    /// # Errors
    ///
    /// `filesystem_failed`; the config is as before.
    fn write_config(&mut self) -> Result<(), ErrorCode> {
        let new = self.new.as_deref().unwrap_or(&self.before);
        overwrite_nginx_file(&self.site.nginx_config_file_path, new).map_err(|e| {
            site_failed(
                self.site,
                &format!("its Nginx config cannot be changed: {e}"),
            );
            ErrorCode::FilesystemFailed
        })?;
        self.state = SiteState::Partial;
        Ok(())
    }

    /// [`Step::CheckConfig`].
    ///
    /// # Errors
    ///
    /// `nginx_config_failed`.
    fn check_config(&self) -> Result<(), ErrorCode> {
        self.host.check().map_err(|e| {
            site_failed(self.site, &e.to_string());
            ErrorCode::NginxConfigFailed
        })
    }

    /// [`Step::Load`].
    ///
    /// # Errors
    ///
    /// `nginx_reload_failed`.
    fn load(&self) -> Result<(), ErrorCode> {
        self.host.load().map_err(|e| {
            let name = &self.site.site_name;
            err!("✗ Site '{name}': {e}");
            // What nginx says itself is printed already.
            record_error_line(&format!("✗ Site '{name}': {}", e.with_output()));
            ErrorCode::NginxReloadFailed
        })
    }

    /// [`Step::Ask`], for every name of the certificates.
    ///
    /// # Errors
    ///
    /// `challenge_not_served`, also if there is no time left.
    fn ask(&self) -> Result<(), ErrorCode> {
        for name in &self.found.names {
            if self.host.since(self.began) > MIGRATION_SITE_TIMEOUT {
                let limit = MIGRATION_SITE_TIMEOUT.as_secs();
                let why = format!("e2sp could not check it within {limit} s");
                site_failed(self.site, &why);
                return Err(ErrorCode::ChallengeNotServed);
            }
            let served = self.host.check_served(name, &self.site.root);
            let served = served.map_err(|why| self.not_served(name, &why))?;
            if let Some(why) = served.unless {
                self.warn_about_other_answer(name, &why);
            }
        }
        Ok(())
    }

    /// Reports that `name` is not served, with the lines to add unless nobody can tell.
    fn not_served(&self, name: &str, why: &NotServed) -> ErrorCode {
        let is_known = !matches!(why, NotServed::Unknown(_));
        let what = if is_known {
            "Nginx does not serve"
        } else {
            "e2sp could not check whether Nginx serves"
        };
        let why =
            format!("{what} ACME challenges for '{name}' from '{ACME_CHALLENGE_ROOT}': {why}");
        site_failed(self.site, &why);
        if is_known {
            let new = self.new.as_deref().unwrap_or(&self.before);
            if self.waits_for(name) {
                let site = &self.site.site_name;
                error_line(&format!(
                    "  '{name}' is another site of e2sp, which has not been moved yet. Move it first, then this one: sudo e2sp migrate-acme {name} && sudo e2sp migrate-acme {site}\n  Only if that one needs this one first, too, add the lines by hand."
                ));
            } else {
                error_line(meaning(new, &self.site.root));
            }
            for line in how_to_add_locations(&self.site.root) {
                error_line(&line);
            }
        }
        ErrorCode::ChallengeNotServed
    }

    /// Whether `name` is another active site of e2sp whose config still has the lines of
    /// an older one: moving that site is all it takes.
    fn waits_for(&self, name: &str) -> bool {
        let of_other = |path: &str, file: &str| Path::new(path).with_file_name(file);
        let config = of_other(&self.site.nginx_config_file_path, &format!("{name}.conf"));
        let root = of_other(&self.site.root, name);
        let (config, root) = (config.to_string_lossy(), root.to_string_lossy());
        let is_old = |text: String| with_new_locations(&text, &root).is_some_and(|new| new != text);
        name != self.site.site_name
            && config_file_state(&config) == ConfigFileState::Managed
            && fs::read_to_string(&*config).is_ok_and(is_old)
    }

    /// Warns about another block for `name` that does not serve the directory
    /// ([`Served::unless`]): no obstacle.
    fn warn_about_other_answer(&self, name: &str, why: &str) {
        let site = &self.site.site_name;
        let text = format!(
            "⚠ Renewals of the certificate of '{site}' may fail if the DNS sends the CA there: '{name}': {why}"
        );
        let path = Path::new(&self.site.nginx_config_file_path);
        diag::warn(WarningCode::ChallengeNotServed, Some(path), &text);
    }

    /// [`Step::MoveRegistrations`]: all that can be.
    ///
    /// # Errors
    ///
    /// `filesystem_failed` if one stays.
    fn move_registrations(&mut self) -> Result<(), ErrorCode> {
        let mut result = Ok(());
        for (conf, webroot) in &self.found.to_move {
            match move_out(conf, webroot) {
                Ok(()) => self.state = SiteState::Partial,
                Err(why) => {
                    let why = format!("{}. Its renewals go on as before", inline(&why));
                    site_failed(self.site, &why);
                    result = Err(ErrorCode::FilesystemFailed);
                }
            }
        }
        result
    }
}

/// What it means that Nginx, which has loaded the site's `config`, does not serve the
/// directory (pure).
fn meaning(config: &str, site_root: &str) -> &'static str {
    let locations = ChallengeLocations::of(config, site_root);
    if locations.http != LocationText::New {
        "  The site's Nginx config was edited, so e2sp does not change it."
    } else if has_edited_tls(config, site_root) {
        "  The site has an HTTPS block that was written or edited by hand, which e2sp does not change."
    } else {
        "  The lines for that in the site's own config do not help: another `server` block answers for the site."
    }
}

/// Whether `config` serves HTTPS in a way that is not e2sp's current text, even if that
/// has the lines for ACME challenges (pure).
fn has_edited_tls(config: &str, site_root: &str) -> bool {
    let https = ChallengeLocations::of(config, site_root).https;
    let is_new = https == Some(LocationText::New);
    has_tls(config) && (!is_new || any_tls_block_lacks_locations(config, site_root))
}

/// Whether Nginx does not load the site's config, by its name (pure).
fn is_deactivated(site: &NginxConfig) -> bool {
    !site.nginx_config_file_path.ends_with(".conf")
}

/// Warns if an active site also has a deactivated config whose locations for challenges
/// are not the current ones: if somebody puts that one in place, renewals fail without a
/// word. No command does it, as `activate` and `deactivate` refuse to overwrite a config.
fn warn_about_second_config(site: &NginxConfig) {
    let path = deactivated_config_path(&site.nginx_config_file_path);
    let Ok(second) = fs::read_to_string(&path) else {
        return;
    };
    if every_block_has_locations(&second, &site.root) {
        return;
    }
    let name = &site.site_name;
    let text = format!(
        "⚠ Site '{name}' also has a deactivated config, '{path}', without the current lines for ACME challenges. Renewals fail if you put it in place of the active one: then run 'sudo e2sp migrate-acme {name}' again."
    );
    diag::warn(
        WarningCode::ChallengeNotServed,
        Some(Path::new(&path)),
        &text,
    );
}

/// Warns if the site has an HTTPS block without the locations, as far as its text says:
/// a redirect that somebody adds later makes the renewals fail without a word.
fn warn_about_tls_without_locations(site: &NginxConfig) {
    let path = Path::new(&site.nginx_config_file_path);
    let config = fs::read_to_string(path).unwrap_or_default();
    if !any_tls_block_lacks_locations(&config, &site.root) {
        return;
    }
    let text = format!(
        "⚠ Site '{}' has an HTTPS block, written or edited by hand, without e2sp's lines for ACME challenges. Renewals of its certificate fail once port 80 redirects to it, unless it serves them in another way.\n{}",
        site.site_name,
        how_to_add_locations(&site.root)[..2].join("\n")
    );
    diag::warn(WarningCode::ChallengeNotServed, Some(path), &text);
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::cli::outcome::Warning;
    use crate::nginx::config::{ConfigCheckError, NginxProtocol};
    use crate::utils::diag::{take, take_error_lines};
    use ErrorCode::*;
    use SiteState::{Partial, RolledBack, Unchanged};
    use std::cell::RefCell;
    use tempfile::TempDir;

    /// The templates of e2sp 0.1.x.
    const LEGACY_HTTP: &str = include_str!("../../../tests/support/legacy/http.conf.template");
    const LEGACY_HTTPS: &str = include_str!("../../../tests/support/legacy/https.conf.template");

    /// The host of the tests: a site with real files, and programs that answer as told.
    /// Notes each call, and what a SIGKILL then would leave.
    pub(in crate::cli::migrate) struct FakeHost {
        /// Holds the files.
        dir: TempDir,
        /// The site.
        pub(in crate::cli::migrate) site: NginxConfig,
        /// The calls that fail: name, and how often it was called before.
        fails: Vec<(&'static str, usize)>,
        /// What a failing check for challenges says.
        not_served: NotServed,
        /// What a successful one says.
        served: Served,
        /// What serves the site although it is deactivated.
        elsewhere: Result<Option<String>, String>,
        /// How long each check takes.
        pace: Duration,
        /// A file that is replaced by a symlink at this call, so that e2sp refuses it.
        blocks: Option<(&'static str, PathBuf)>,
        /// The calls so far.
        pub(in crate::cli::migrate) calls: RefCell<Vec<String>>,
    }

    impl FakeHost {
        /// A site with this config and one registration per `(webroot, other names)`.
        pub(in crate::cli::migrate) fn new(config: &str, registrations: &[(&str, &str)]) -> Self {
            // The only temp location in which a config may be written.
            let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
            let conf_d = dir.path().to_str().unwrap().to_string();
            let site = NginxConfig::new("a.test".into(), "/var/www/html".into(), conf_d, true);
            fs::write(&site.nginx_config_file_path, config).unwrap();
            for (i, (webroot, alt)) in registrations.iter().enumerate() {
                let text = format!("Le_Domain='a.test'\nLe_Alt='{alt}'\nLe_Webroot='{webroot}'\n");
                fs::write(dir.path().join(format!("acme-{i}")), text).unwrap();
            }
            Self {
                dir,
                site,
                fails: vec![],
                not_served: NotServed::OnlySite("why".into()),
                served: Served::default(),
                elsewhere: Ok(None),
                pace: Duration::ZERO,
                blocks: None,
                calls: RefCell::default(),
            }
        }

        /// Deactivates the site.
        fn deactivated(mut self) -> Self {
            let path = deactivated_config_path(&self.site.nginx_config_file_path);
            fs::rename(&self.site.nginx_config_file_path, &path).unwrap();
            self.site.nginx_config_file_path = path;
            self
        }

        /// Lets these calls fail.
        pub(in crate::cli::migrate) fn failing(mut self, fails: &[(&'static str, usize)]) -> Self {
            self.fails = fails.to_vec();
            self
        }

        /// Makes a file unusable at the call `at`.
        fn blocking(mut self, at: &'static str, path: impl Into<PathBuf>) -> Self {
            self.blocks = Some((at, path.into()));
            self
        }

        /// The domain conf number `i`.
        fn conf(&self, i: usize) -> PathBuf {
            self.dir.path().join(format!("acme-{i}"))
        }

        /// Its webroot.
        fn webroot(&self, i: usize) -> String {
            let text = fs::read_to_string(self.conf(i)).unwrap();
            crate::utils::acme_conf::webroot(&text).unwrap().to_string()
        }

        /// The site's config.
        fn config(&self) -> String {
            fs::read_to_string(&self.site.nginx_config_file_path).unwrap()
        }

        /// Notes the call; an error if it is to fail.
        fn call(&self, name: &'static str, argument: &str) -> Result<(), String> {
            let count = {
                let calls = self.calls.borrow();
                calls.iter().filter(|call| call.starts_with(name)).count()
            };
            if let Some((at, path)) = &self.blocks
                && *at == name
                && path.exists()
                && !path.is_symlink()
            {
                let moved = path.with_extension("moved");
                fs::rename(path, &moved).unwrap();
                std::os::unix::fs::symlink(&moved, path).unwrap();
            }
            let call = format!("{name}{argument}");
            self.calls.borrow_mut().push(call);
            let fails = self.fails.contains(&(name, count));
            (!fails).then_some(()).ok_or("injected".into())
        }

        /// Moves the site: how it ended, and its error lines.
        fn run(&self) -> (Ended, String) {
            take_error_lines();
            take();
            let confs = self.registrations("a.test").unwrap();
            let found = Registered::read(confs, &self.site.root);
            self.calls.borrow_mut().clear();
            let ended = move_site(self, &self.site, &found, Instant::now());
            (ended, take_error_lines().join("\n"))
        }

        /// The calls so far.
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl NginxHost for FakeHost {
        fn check(&self) -> Result<(), ConfigCheckError> {
            self.call("check", "").map_err(ConfigCheckError::Invalid)
        }

        fn reload(&self) -> Result<(), ReloadError> {
            unreachable!("too loud")
        }

        fn reload_quietly(&self) -> Result<(), ReloadError> {
            self.call("reload", "").map_err(ReloadError::Failed)
        }
    }

    impl MigrationHost for FakeHost {
        fn registrations(&self, _: &str) -> Result<Vec<PathBuf>, String> {
            self.call("acme", "")?;
            let confs = (0..).map(|i| self.conf(i));
            Ok(confs.take_while(|conf| conf.exists()).collect())
        }

        fn load(&self) -> Result<(), ReloadError> {
            self.call("load", "").map_err(ReloadError::NotLoaded)
        }

        fn check_served(&self, name: &str, _: &str) -> Result<Served, NotServed> {
            let served = self
                .call("ask", &format!(" {name}"))
                .map(|()| self.served.clone());
            served.map_err(|_| self.not_served.clone())
        }

        fn who_serves_deactivated(
            &self,
            _: &NginxConfig,
            names: &BTreeSet<String>,
        ) -> Result<Option<String>, String> {
            let names: Vec<_> = names.iter().map(String::as_str).collect();
            self.call("elsewhere", &format!(" {}", names.join(" ")))?;
            self.elsewhere.clone()
        }

        fn since(&self, _: Instant) -> Duration {
            let asked = self.calls().iter().filter(|c| c.starts_with("ask")).count();
            self.pace * asked as u32
        }
    }

    /// The site directory.
    pub(in crate::cli::migrate) const ROOT: &str = "/var/www/html/a.test";

    /// The registration of an older e2sp.
    pub(in crate::cli::migrate) const IN_SITE: &[(&str, &str)] = &[(ROOT, "no")];

    /// One that is moved already.
    const OUTSIDE: &[(&str, &str)] = &[(ACME_CHALLENGE_ROOT, "no")];

    /// The config of an older e2sp with HTTPS.
    pub(in crate::cli::migrate) fn old_config() -> String {
        format!("{LEGACY_HTTP}\n{LEGACY_HTTPS}")
            .replace("!{{site_name}}!", "a.test")
            .replace("!{{site_path}}!", ROOT)
            .replace("!{{ssl_path}}!", "/etc/nginx/ssl/a.test")
            .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.5-fpm.sock")
    }

    /// What it becomes.
    fn new_config() -> String {
        let site = NginxConfig::new("a.test".into(), "/var/www/html".into(), "/x".into(), true);
        let block = |protocol| site.generate_config(protocol);
        format!(
            "{}\n{}",
            block(NginxProtocol::Http),
            block(NginxProtocol::Https)
        )
    }

    /// The new config, with an HTTPS block written by hand.
    fn by_hand() -> String {
        let new = new_config();
        let end = new.find("######E2SP-HTTPS").unwrap();
        let http = new[..end].trim_end().trim_end_matches('#');
        format!("{http}\nserver {{ listen 443 ssl; root {ROOT}; }}\n")
    }

    fn changed() -> Ended {
        Ended {
            result: Ok(Moved::Changed),
            state: Partial,
        }
    }

    fn unchanged() -> Ended {
        Ended {
            result: Ok(Moved::Unchanged),
            state: Unchanged,
        }
    }

    fn failed(code: ErrorCode, state: SiteState) -> Ended {
        Ended {
            result: Err(code),
            state,
        }
    }

    #[test]
    fn an_old_site_gets_the_config_first_and_the_registration_last() {
        let host = FakeHost::new(&old_config(), IN_SITE);
        assert_eq!(host.run(), (changed(), String::new()));
        assert_eq!(host.config(), new_config());
        assert_eq!(host.webroot(0), ACME_CHALLENGE_ROOT);
        assert_eq!(host.calls(), ["check", "load", "ask a.test"]);
        assert_eq!(take(), []);
        // The second run only asks.
        assert_eq!(host.run(), (unchanged(), String::new()));
        assert_eq!(host.calls(), ["ask a.test"]);
    }

    /// Every failure before the registration: all is as before, and Nginx runs it.
    #[test]
    fn a_failure_takes_the_config_back() {
        for (fails, code, calls) in [
            (("check", 0), NginxConfigFailed, vec!["check"]),
            (
                ("load", 0),
                NginxReloadFailed,
                vec!["check", "load", "check", "reload"],
            ),
            (
                ("ask", 0),
                ChallengeNotServed,
                vec!["check", "load", "ask a.test", "check", "reload"],
            ),
        ] {
            let host = FakeHost::new(&old_config(), IN_SITE).failing(&[fails]);
            let (ended, lines) = host.run();
            assert_eq!(ended, failed(code, RolledBack), "{lines}");
            assert_eq!(
                (host.config(), host.webroot(0)),
                (old_config(), ROOT.into())
            );
            assert_eq!(host.calls(), calls);
            assert!(lines.starts_with("✗ Site 'a.test': "), "{lines}");
        }
        // Nginx may go on with the new lines, which do no harm.
        let fails = [("ask", 0), ("reload", 0)];
        let host = FakeHost::new(&old_config(), IN_SITE).failing(&fails);
        assert_eq!(host.run().0, failed(ChallengeNotServed, Partial));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (old_config(), ROOT.into())
        );
    }

    #[test]
    fn the_lines_to_add_are_told_unless_nobody_can_tell() {
        let lines = crate::nginx::challenge::lines_to_add(ROOT);
        let host = FakeHost::new(&old_config(), IN_SITE).failing(&[("ask", 0)]);
        let (_, told) = host.run();
        assert!(told.contains(lines.trim_end()), "{told}");
        assert!(told.contains("another `server` block"), "{told}");
        assert!(told.contains("does not serve"), "{told}");

        let mut host = FakeHost::new(&old_config(), IN_SITE).failing(&[("ask", 0)]);
        host.not_served = NotServed::Unknown("why".into());
        let (ended, told) = host.run();
        assert_eq!(ended, failed(ChallengeNotServed, RolledBack));
        assert!(told.contains("could not check"), "{told}");
        assert!(!told.contains(lines.trim_end()), "{told}");
    }

    #[test]
    fn a_config_that_cannot_be_used_stops_the_site() {
        let host = FakeHost::new(&old_config(), IN_SITE);
        let path = host.site.nginx_config_file_path.clone();
        let host = host.blocking("acme", path);
        assert_eq!(host.run().0, failed(FilesystemFailed, Unchanged));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (old_config(), ROOT.into())
        );
        assert_eq!(host.calls(), [""; 0]);

        fs::remove_file(&host.site.nginx_config_file_path).unwrap();
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(FilesystemFailed, Unchanged));
        assert!(lines.contains("cannot be read"), "{lines}");

        // Nor can it be restored.
        let host = FakeHost::new(&old_config(), IN_SITE).failing(&[("check", 0)]);
        let path = host.site.nginx_config_file_path.clone();
        let host = host.blocking("check", path);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(NginxConfigFailed, Partial));
        assert!(lines.contains("CRITICAL"), "{lines}");
        assert_eq!(host.webroot(0), ROOT);
    }

    /// The new lines serve both directories, so the renewal works.
    #[test]
    fn a_registration_that_cannot_be_written_keeps_the_new_config() {
        let host = FakeHost::new(&old_config(), IN_SITE);
        let conf = host.conf(0);
        let host = host.blocking("ask", conf);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(FilesystemFailed, Partial));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (new_config(), ROOT.into())
        );
        assert!(lines.contains("go on as before"), "{lines}");
        assert!(lines.contains("keeps the new lines"), "{lines}");
    }

    /// One of two registrations cannot be written: the other one moves all the same.
    #[test]
    fn two_registrations_move_together_or_as_far_as_possible() {
        let both = [IN_SITE, IN_SITE].concat();
        let host = FakeHost::new(&old_config(), &both);
        assert_eq!(host.run().0, changed());
        assert_eq!(host.calls(), ["check", "load", "ask a.test"]);
        assert_eq!([host.webroot(0), host.webroot(1)], [ACME_CHALLENGE_ROOT; 2]);

        let host = FakeHost::new(&old_config(), &both);
        let conf = host.conf(0);
        let host = host.blocking("ask", conf);
        assert_eq!(host.run().0, failed(FilesystemFailed, Partial));
        let webroots = [host.webroot(0), host.webroot(1)];
        assert_eq!(webroots, [ROOT, ACME_CHALLENGE_ROOT]);
        assert_eq!(host.config(), new_config());

        // One is moved already, so nothing may take the config back.
        let mixed = [IN_SITE, OUTSIDE].concat();
        let host = FakeHost::new(&old_config(), &mixed).failing(&[("ask", 0)]);
        assert_eq!(host.run().0, failed(ChallengeNotServed, Partial));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (new_config(), ROOT.into())
        );
    }

    /// A run that was killed after its change of the config is finished.
    #[test]
    fn a_new_config_with_an_old_registration_is_finished() {
        let host = FakeHost::new(&new_config(), IN_SITE);
        assert_eq!(host.run().0, changed());
        assert_eq!(host.calls(), ["load", "ask a.test"]);
        assert_eq!(host.webroot(0), ACME_CHALLENGE_ROOT);

        // The text alone is no proof: Nginx may run an older one.
        for fails in [("load", 0), ("ask", 0)] {
            let host = FakeHost::new(&new_config(), IN_SITE).failing(&[fails]);
            assert_eq!(host.run().0.state, Unchanged);
            assert_eq!(
                (host.config(), host.webroot(0)),
                (new_config(), ROOT.into())
            );
        }
    }

    /// An old config from a backup: its renewals fail until this run.
    #[test]
    fn an_old_config_with_a_new_registration_is_repaired() {
        let host = FakeHost::new(&old_config(), OUTSIDE);
        assert_eq!(host.run().0, changed());
        assert_eq!(host.config(), new_config());
        assert_eq!(host.webroot(0), ACME_CHALLENGE_ROOT);

        let host = FakeHost::new(&old_config(), OUTSIDE).failing(&[("ask", 0)]);
        assert_eq!(host.run().0, failed(ChallengeNotServed, Partial));
        assert_eq!(host.config(), new_config());
    }

    /// Never changed; it counts only what Nginx answers.
    #[test]
    fn an_edited_config_is_never_changed() {
        let edited = old_config().replace("# Serve ACME challenges", "# mine");
        let host = FakeHost::new(&edited, IN_SITE);
        assert_eq!(host.run().0, changed());
        assert_eq!(
            (host.config(), host.webroot(0)),
            (edited.clone(), ACME_CHALLENGE_ROOT.into())
        );
        // Its HTTPS block has no location for challenges.
        assert_eq!(take().len(), 1);

        let host = FakeHost::new(&edited, IN_SITE).failing(&[("ask", 0)]);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(ChallengeNotServed, Unchanged));
        assert_eq!((host.config(), host.webroot(0)), (edited, ROOT.into()));
        assert!(lines.contains("was edited"), "{lines}");
        assert_eq!(take(), []);
    }

    /// It is told also if the site works: a redirect added later would break it.
    #[test]
    fn an_https_block_written_by_hand_is_told() {
        for (registrations, result) in [(IN_SITE, changed()), (OUTSIDE, unchanged())] {
            let host = FakeHost::new(&by_hand(), registrations);
            assert_eq!(host.run().0, result);
            assert_eq!(host.config(), by_hand());
            assert_eq!(take().len(), 1);
        }
        let host = FakeHost::new(&by_hand(), IN_SITE).failing(&[("ask", 0)]);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(ChallengeNotServed, Unchanged));
        assert!(lines.contains("written or edited by hand"), "{lines}");
        assert_eq!(host.webroot(0), ROOT);
    }

    /// Nobody is told to add what is there.
    #[test]
    fn an_https_block_by_hand_with_the_lines_is_in_order() {
        let lines = crate::nginx::challenge::lines_to_add(ROOT);
        let with_lines = by_hand().replace("ssl; ", &format!("ssl;\n{lines}"));
        let other = "location = /.well-known/assetlinks.json { return 404; }\n";
        let with_another = with_lines.replace("ssl;\n", &format!("ssl;\n{other}"));
        let edited = new_config().replace("SSL certs installed", "certs installed");
        let edited = edited.replace("    # Your original locations\n", "");
        for config in [with_lines.clone(), with_another, edited] {
            assert_ne!(config, by_hand());
            for registrations in [IN_SITE, OUTSIDE] {
                let host = FakeHost::new(&config, registrations);
                assert!(host.run().0.result.is_ok());
                assert_eq!(take(), [], "{config}");
            }
            // Nor is it told of a second config, unless that has a block without them.
            let host = FakeHost::new(&old_config(), IN_SITE);
            let path = deactivated_config_path(&host.site.nginx_config_file_path);
            fs::write(&path, &config).unwrap();
            assert_eq!(host.run().0, changed());
            assert_eq!(take(), [], "{config}");
        }
        // Twice, or another location for the tokens, is as good as none.
        let rival = "location = /.well-known/acme-challenge/x { return 404; }\n";
        let rival = with_lines.replace("ssl;\n", &format!("ssl;\n{rival}"));
        for config in [rival, with_lines.replace(&*lines, "")] {
            let host = FakeHost::new(&config, IN_SITE);
            assert_eq!(host.run().0, changed());
            assert_eq!(take().len(), 1, "{config}");
        }
    }

    #[test]
    fn every_name_of_the_certificate_must_be_served_in_time() {
        let names = &[(ROOT, "b.test,c.test")][..];
        let host = FakeHost::new(&old_config(), names);
        assert_eq!(host.run().0, changed());
        assert_eq!(
            host.calls()[2..],
            ["ask a.test", "ask b.test", "ask c.test"]
        );

        let host = FakeHost::new(&old_config(), names).failing(&[("ask", 1)]);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(ChallengeNotServed, RolledBack));
        assert!(lines.contains("for 'b.test'"), "{lines}");

        let mut host = FakeHost::new(&old_config(), names);
        host.pace = MIGRATION_SITE_TIMEOUT * 2 / 3;
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(ChallengeNotServed, RolledBack));
        assert!(lines.contains("within 300 s"), "{lines}");
        assert!(!host.calls().contains(&"ask c.test".to_string()));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (old_config(), ROOT.into())
        );
    }

    /// Nothing else is changed for it, but the rest is done.
    #[test]
    fn a_registration_that_cannot_be_moved_fails_the_site() {
        let list = format!("{ROOT},/srv/x");
        let host = FakeHost::new(&old_config(), &[(ROOT, "no"), (&list, "no")]);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(FilesystemFailed, Partial));
        assert_eq!(
            [host.webroot(0), host.webroot(1)],
            [ACME_CHALLENGE_ROOT, &list]
        );
        assert!(lines.contains("not written the way"), "{lines}");

        let host = FakeHost::new(&old_config(), &[(&list, "no")]);
        assert_eq!(host.run().0, failed(FilesystemFailed, Unchanged));
        assert_eq!(host.config(), old_config());
        assert_eq!(host.calls(), [""; 0]);
    }

    /// Nginx is neither checked nor reloaded nor asked for a file.
    #[test]
    fn a_deactivated_site_with_a_proof_is_moved() {
        let old = old_config();
        let http = &old[..old.find("######E2SP-HTTPS").unwrap()];
        for config in [&old, http] {
            let host = FakeHost::new(config, IN_SITE).deactivated();
            assert_eq!(host.run(), (changed(), String::new()));
            assert!(new_config().starts_with(&host.config()));
            assert_eq!(host.webroot(0), ACME_CHALLENGE_ROOT);
            assert_eq!(host.calls(), ["elsewhere a.test"]);
            assert_eq!(host.run(), (unchanged(), String::new()));
            assert_eq!(take(), []);
        }
        // Killed in between, or lines that a person has added.
        let mine = new_config().replace("# Serve ACME challenges", "# mine");
        for config in [new_config(), mine] {
            let host = FakeHost::new(&config, IN_SITE).deactivated();
            assert_eq!(host.run().0, changed());
            assert_eq!(host.webroot(0), ACME_CHALLENGE_ROOT);
            assert_eq!(host.config(), config);
        }
    }

    /// One test per reason is in `nginx::challenge_proof`.
    #[test]
    fn a_deactivated_site_without_a_proof_stays_as_it_is() {
        let redirect = |config: String| {
            config.replacen("   index ", "   return 301 https://b.test/;\n   index ", 1)
        };
        for (config, has_lines) in [
            (by_hand(), true),
            (
                old_config() + "\nserver { listen 80; server_name a.test; }",
                true,
            ),
            (
                old_config().replace("# Serve ACME challenges", "# mine"),
                true,
            ),
            (redirect(old_config()), false),
            (
                old_config().replace("index ", "include x.conf; index "),
                false,
            ),
        ] {
            for registrations in [IN_SITE, OUTSIDE] {
                let host = FakeHost::new(&config, registrations).deactivated();
                let (ended, lines) = host.run();
                assert_eq!(ended, failed(SiteDeactivated, Unchanged), "{lines}");
                assert_eq!(host.config(), config);
                assert_eq!(host.webroot(0), registrations[0].0);
                assert_eq!(host.calls(), [""; 0]);
                assert!(lines.contains("sudo e2sp activate a.test && "), "{lines}");
                assert_eq!(lines.contains(&format!("root {ROOT};")), has_lines);
                let exposed = lines.contains("writes into the site directory");
                assert_eq!(exposed, registrations == IN_SITE);
            }
        }
    }

    #[test]
    fn a_deactivated_site_that_something_else_may_serve_stays_as_it_is() {
        for (elsewhere, says) in [
            (Ok(Some("who".to_string())), "acme': who."),
            (Err("why".to_string()), "could not check whether another"),
        ] {
            let mut host = FakeHost::new(&old_config(), IN_SITE).deactivated();
            host.elsewhere = elsewhere;
            let (ended, lines) = host.run();
            assert_eq!(ended, failed(SiteDeactivated, Unchanged));
            assert!(lines.contains(says), "{lines}");
            assert_eq!(
                (host.config(), host.webroot(0)),
                (old_config(), ROOT.into())
            );
        }
    }

    /// The config first, and it stays: once the site is active it serves both.
    #[test]
    fn a_deactivated_site_that_cannot_be_written_can_still_renew() {
        let host = FakeHost::new(&old_config(), IN_SITE).deactivated();
        let conf = host.conf(0);
        let host = host.blocking("elsewhere", conf);
        let (ended, lines) = host.run();
        assert_eq!(ended, failed(FilesystemFailed, Partial));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (new_config(), ROOT.into())
        );
        assert!(lines.contains("keeps the new lines"), "{lines}");

        let host = FakeHost::new(&old_config(), IN_SITE).deactivated();
        let path = host.site.nginx_config_file_path.clone();
        let host = host.blocking("elsewhere", path);
        assert_eq!(host.run().0, failed(FilesystemFailed, Unchanged));
        assert_eq!(
            (host.config(), host.webroot(0)),
            (old_config(), ROOT.into())
        );
    }

    /// Both `.conf` and `.conf.deactivated`: the active one counts, the other is told.
    #[test]
    fn a_second_config_with_old_lines_is_told() {
        for (second, warnings) in [
            (old_config(), 1),
            (new_config(), 0),
            (by_hand(), 1),
            ("x".into(), 1),
        ] {
            let host = FakeHost::new(&old_config(), IN_SITE);
            let path = deactivated_config_path(&host.site.nginx_config_file_path);
            fs::write(&path, &second).unwrap();
            assert_eq!(host.run().0, changed());
            assert_eq!(take().len(), warnings);
            assert_eq!(fs::read_to_string(&path).unwrap(), second);
        }
    }

    /// A block next to e2sp's own, which its marker does not tell.
    #[test]
    fn a_second_https_block_is_told() {
        let second = format!("server {{ listen 443 ssl; server_name b.test; root {ROOT}; }}\n");
        let host = FakeHost::new(&(new_config() + "\n" + &second), IN_SITE);
        assert_eq!(host.run().0, changed());
        assert_eq!(take().len(), 1);
    }

    /// Whatever else is in order, also if the site is deactivated.
    #[test]
    fn a_registration_in_another_open_directory_fails_the_site() {
        let open = ("/var/www/html", "no");
        let host = FakeHost::new(&old_config(), &[open]);
        for host in [host, FakeHost::new(&new_config(), &[open]).deactivated()] {
            let before = host.config();
            let (ended, lines) = host.run();
            assert_eq!(ended, failed(ChallengeDirExposed, Unchanged), "{lines}");
            assert_eq!((host.config(), host.webroot(0)), (before, open.0.into()));
            assert_eq!(host.calls(), [""; 0]);
        }
        let host = FakeHost::new(&old_config(), &[(ROOT, "no"), open]);
        assert_eq!(host.run().0, failed(ChallengeDirExposed, Partial));
        assert_eq!(
            [host.webroot(0), host.webroot(1)],
            [ACME_CHALLENGE_ROOT, open.0]
        );
    }

    /// Its config is old and e2sp's: nobody has to edit anything.
    #[test]
    fn a_name_of_another_old_site_is_told_to_come_first() {
        let names = &[(ROOT, "b.test")][..];
        let other = |config: &str| config.replace("a.test", "b.test");
        let edited = old_config().replace("# Serve ACME challenges", "# mine");
        for (config, waits) in [
            (Some(other(&old_config())), true),
            (Some(other(&new_config())), false),
            (Some(other(&edited)), false),
            (
                Some("server { listen 80; server_name b.test; }".into()),
                false,
            ),
            (None, false),
        ] {
            let host = FakeHost::new(&old_config(), names).failing(&[("ask", 1)]);
            if let Some(config) = &config {
                fs::write(host.dir.path().join("b.test.conf"), config).unwrap();
            }
            let (ended, lines) = host.run();
            assert_eq!(ended, failed(ChallengeNotServed, RolledBack));
            let command = "sudo e2sp migrate-acme b.test && sudo e2sp migrate-acme a.test";
            assert_eq!(lines.contains(command), waits, "{config:?}: {lines}");
        }
        // Not about the site itself.
        let host = FakeHost::new(&old_config(), names).failing(&[("ask", 0)]);
        assert!(!host.run().1.contains("another site of e2sp"));
    }

    #[test]
    fn another_answer_for_the_name_is_told_but_no_obstacle() {
        let mut host = FakeHost::new(&old_config(), IN_SITE);
        host.served.unless = Some("on 10.0.0.1, 410".into());
        assert_eq!(host.run().0, changed());
        let expected = Warning::new(
            WarningCode::ChallengeNotServed,
            Some(Path::new(&host.site.nginx_config_file_path)),
            "Renewals of the certificate of 'a.test' may fail if the DNS sends the CA there: 'a.test': on 10.0.0.1, 410",
        );
        assert_eq!(take(), [expected]);
    }
}
