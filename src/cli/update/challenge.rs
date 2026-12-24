//! Before `--ssl` runs acme.sh: Nginx must serve the directory outside the sites
//! ([`ACME_CHALLENGE_ROOT`]) for the site, as acme.sh registers the certificate
//! with it. The config of a site from an older e2sp gets the locations for that.
//!
//! **No registration with that directory without a config that serves it**, or its
//! renewals would fail weeks later without a word. So the locations come first and
//! go last: they are only taken back once acme.sh has forgotten the domain, and
//! stay if it has not ([`AddedLocations`]). Without a registration they do no harm.

use std::fs;
use std::path::Path;

use super::Host;
use super::nginx::{Fallback, NginxHost, read_nginx_config_backup, restore_nginx_config};
use crate::cli::outcome::{ErrorCode, RollbackStep, SiteState, StepCode};
use crate::cli::renewal::how_to_add_locations;
use crate::cli::update_steps::StepError;
use crate::constants::{ACME_CHALLENGE_ROOT, CHALLENGE_LIVE_TIMEOUT};
use crate::nginx::challenge::{ChallengeLocations, LocationText, with_locations};
use crate::nginx::config::NginxConfig;
use crate::nginx::overwrite_nginx_file;
use crate::utils::challenge_check::{NotServed, check_served_to_ca};
use crate::utils::challenge_dir::ensure_challenge_dir;
use crate::utils::diag::{error_line, record_error_line, record_undone};
use crate::utils::term::{err, out};

/// What this needs from the host. A trait, so that the tests can answer.
pub(super) trait ChallengeHost: NginxHost {
    /// Creates the directory, see [`ensure_challenge_dir`].
    fn make_challenge_dir(&self) -> Result<(), String>;
    /// See [`check_served_to_ca`]; waits for a reload that was just asked for.
    fn check_served(&self, nginx_config: &NginxConfig) -> Result<(), NotServed>;
}

impl ChallengeHost for Host {
    fn make_challenge_dir(&self) -> Result<(), String> {
        ensure_challenge_dir().map(drop).map_err(|e| e.to_string())
    }

    fn check_served(&self, nginx_config: &NginxConfig) -> Result<(), NotServed> {
        let root = Path::new(&nginx_config.root);
        // Another answer for the name is told at the end (`cli::renewal`).
        check_served_to_ca(&nginx_config.site_name, root, CHALLENGE_LIVE_TIMEOUT).map(drop)
    }
}

/// The locations that this run has added to the site's config, as long as they are
/// there, and what is known against the ones it has.
#[derive(Debug, Default, PartialEq, Eq)]
pub(in crate::cli) struct AddedLocations {
    /// What the config had before; `None`: nothing was added, or it is taken back.
    before: Option<ChallengeLocations>,
    /// Why Nginx was not seen to serve the locations of a current config.
    doubt: Option<NotServed>,
}

impl AddedLocations {
    /// Those that somebody has just added to a config that had the locations `before`.
    pub(in crate::cli) fn to(before: ChallengeLocations) -> Self {
        Self {
            before: Some(before),
            doubt: None,
        }
    }

    /// Whether they are in the config.
    pub(super) fn are_there(&self) -> bool {
        self.before.is_some()
    }

    /// Says, after acme.sh got no certificate, that Nginx was not seen to serve the
    /// challenges before: a likelier cause than those that acme.sh knows.
    pub(super) fn report_doubt(&self) {
        if let Some(why) = &self.doubt {
            error_line(&format!(
                "  Before that, e2sp could not see Nginx serve ACME challenges from '{ACME_CHALLENGE_ROOT}': {why}"
            ));
        }
    }

    /// What the config must be if the changes of all steps are to be undone at the
    /// end: the one from before the update, with these locations if they are there,
    /// as a registration may need them.
    ///
    /// # Arguments
    ///
    /// * `pre_update_config` - The site's config before any step ran.
    /// * `site_root` - The site directory.
    pub(super) fn fallback(&self, pre_update_config: &str, site_root: &str) -> Fallback {
        let with_these = self
            .before
            .and_then(|_| with_new_locations(pre_update_config, site_root));
        Fallback {
            keeps_locations: with_these.is_some(),
            config: with_these.unwrap_or_else(|| pre_update_config.to_string()),
        }
    }

    /// Takes them out of the config again and has Nginx load it. Only for a site
    /// that has no registration in acme.sh. What other steps changed stays.
    ///
    /// # Arguments
    ///
    /// * `host` - Runs nginx.
    /// * `nginx_config` - The site.
    ///
    /// # Returns
    ///
    /// `Unchanged` if nothing had been added; `RolledBack` if Nginx runs without
    /// them; else, reported, `Partial`.
    pub(in crate::cli) fn take_back(
        &mut self,
        host: &impl NginxHost,
        nginx_config: &NginxConfig,
    ) -> SiteState {
        let Some(before) = self.before else {
            return SiteState::Unchanged;
        };
        if remove_locations(nginx_config, before).is_err() {
            return SiteState::Partial;
        }
        self.before = None;
        let loaded = host
            .check()
            .map_err(|e| e.to_string())
            .and_then(|()| host.reload_quietly().map_err(|e| e.to_string()));
        let step = StepCode::NginxReload;
        let Err(cause) = loaded else {
            record_undone(RollbackStep::done(step));
            return SiteState::RolledBack;
        };
        error_line(&format!(
            "✗ Nginx could not be reloaded with the config as it was before: {cause}"
        ));
        record_undone(RollbackStep::failed(step, &cause));
        SiteState::Partial
    }
}

/// Makes sure that Nginx serves [`ACME_CHALLENGE_ROOT`] for the site, before
/// acme.sh may register it with that directory.
///
/// - A config of an older e2sp gets the locations, and Nginx must be seen to serve
///   them on every address ([`crate::utils::challenge_check`]).
/// - An edited one is never changed: Nginx must be seen to serve the directory with
///   it as it is.
/// - One that has the locations is proof enough, as for `spawn --ssl`. Nginx only
///   gets a reload if it does not serve them: a run that was killed before its own
///   leaves that, and the CA would refuse the certificate. If that does not help,
///   [`AddedLocations::report_doubt`] tells it once acme.sh has failed.
///
/// # Arguments
///
/// * `host` - Runs nginx.
/// * `nginx_config` - The site.
/// * `added` - Remembers what was added.
///
/// # Errors
///
/// Reported, and nothing is left unless the state says so: `filesystem_failed` if
/// the directory or the config cannot be used; `nginx_config_failed` or
/// `nginx_reload_failed` if Nginx cannot load the config; `challenge_not_served`,
/// with the lines that a person must add.
pub(super) fn serve_challenges(
    host: &impl ChallengeHost,
    nginx_config: &NginxConfig,
    added: &mut AddedLocations,
) -> Result<(), StepError> {
    let unusable = || StepError::unchanged(ErrorCode::FilesystemFailed);
    host.make_challenge_dir().map_err(|e| {
        error_line(&format!(
            "✗ The directory for ACME challenges cannot be used: {e}"
        ));
        unusable()
    })?;
    let config = read_nginx_config_backup(nginx_config).map_err(|()| unusable())?;
    let locations = ChallengeLocations::of(&config, &nginx_config.root);
    let changed = with_new_locations(&config, &nginx_config.root);
    match (locations.http, changed) {
        (LocationText::New, _) => {
            // Somebody may just have asked for a reload, e.g. the command before.
            if host.check_served(nginx_config).is_err() {
                // The end of the update reports a reload that does not work.
                let _ = host.reload_quietly();
                added.doubt = host.check_served(nginx_config).err();
            }
            Ok(())
        }
        (LocationText::Old, Some(new)) => {
            let texts = [config.as_str(), new.as_str()];
            add_locations(host, nginx_config, texts, locations, added)
        }
        // Edited, so e2sp has no text for it.
        (LocationText::Unknown, _) | (LocationText::Old, None) => check(host)
            .and_then(|()| reload(host))
            .and_then(|()| ask(host, nginx_config, EDITED))
            .map_err(StepError::unchanged),
    }
}

/// Adds the locations to a config that has those of an older e2sp.
///
/// # Arguments
///
/// * `host`, `nginx_config`, `added` - See [`serve_challenges`].
/// * `texts` - The site's config as it is, and with the current locations.
/// * `locations` - Those it has.
///
/// # Errors
///
/// See [`serve_challenges`]; the config is as before unless the state says so.
fn add_locations(
    host: &impl ChallengeHost,
    nginx_config: &NginxConfig,
    [config, new]: [&str; 2],
    locations: ChallengeLocations,
    added: &mut AddedLocations,
) -> Result<(), StepError> {
    let path = &nginx_config.nginx_config_file_path;
    if let Err(e) = overwrite_nginx_file(path, new) {
        error_line(&format!(
            "✗ Failed to add the locations for ACME challenges to the Nginx config: {e}"
        ));
        return Err(StepError::unchanged(ErrorCode::FilesystemFailed));
    }
    if let Err(code) = check(host) {
        let restored = restore_nginx_config(nginx_config, config).map(|()| SiteState::RolledBack);
        return Err(StepError::after_restore(code, restored));
    }
    added.before = Some(locations);
    let served = reload(host).and_then(|()| ask(host, nginx_config, NOT_ITS_CONFIG));
    if let Err(code) = served {
        return Err(StepError::undone(code, added.take_back(host, nginx_config)));
    }
    out!("✓ The Nginx config serves ACME challenges from '{ACME_CHALLENGE_ROOT}' now");
    Ok(())
}

/// `config` with the current locations in place of the older ones (pure).
///
/// # Returns
///
/// `None` if its port 80 block was edited.
pub(in crate::cli) fn with_new_locations(config: &str, site_root: &str) -> Option<String> {
    let wanted = ChallengeLocations::of(config, site_root).migrated()?;
    with_locations(config, site_root, wanted)
}

/// Gives the site's config the locations it had, and records that.
///
/// # Arguments
///
/// * `nginx_config` - The site.
/// * `before` - The locations.
///
/// # Errors
///
/// Reported: the config cannot be read or written, or somebody has edited the
/// locations meanwhile. It is as it was.
fn remove_locations(nginx_config: &NginxConfig, before: ChallengeLocations) -> Result<(), ()> {
    let old = fs::read_to_string(&nginx_config.nginx_config_file_path)
        .map_err(|e| format!("The Nginx config cannot be read again: {e}"))
        .and_then(|config| {
            with_locations(&config, &nginx_config.root, before)
                .ok_or("The locations for ACME challenges were edited meanwhile".to_string())
        });
    match old {
        Ok(old) => restore_nginx_config(nginx_config, &old),
        Err(cause) => {
            error_line(&format!("✗ {cause}. They stay in the config."));
            record_undone(RollbackStep::failed(StepCode::NginxConfig, &cause));
            Err(())
        }
    }
}

/// Runs `nginx -t`.
///
/// # Errors
///
/// `nginx_config_failed`, reported.
fn check(host: &impl NginxHost) -> Result<(), ErrorCode> {
    host.check().map_err(|e| {
        error_line(&format!("✗ No certificate was requested: {e}"));
        ErrorCode::NginxConfigFailed
    })
}

/// Reloads Nginx.
///
/// # Errors
///
/// `nginx_reload_failed`, reported.
fn reload(host: &impl NginxHost) -> Result<(), ErrorCode> {
    host.reload_quietly().map_err(|e| {
        let text = |error: &str| format!("✗ No certificate was requested: {error}");
        err!("{}", text(&e.to_string()));
        record_error_line(&text(&e.with_output())); // nginx's own is printed already
        ErrorCode::NginxReloadFailed
    })
}

/// What it means that an edited config does not serve the directory.
const EDITED: &str = "The site's Nginx config was edited, so e2sp does not change it.";

/// What it means that a config with the new locations does not serve it.
const NOT_ITS_CONFIG: &str = "The site's own config had the lines for that, which are taken out again. So another `server` block answers for the site, or Nginx did not load its configuration (see its error log).";

/// Asks Nginx for a file in [`ACME_CHALLENGE_ROOT`], right after a reload.
///
/// # Arguments
///
/// * `host`, `nginx_config` - See [`serve_challenges`].
/// * `meaning` - What it means if that is not served.
///
/// # Errors
///
/// `challenge_not_served`, reported; with the lines to add unless nobody can tell.
fn ask(
    host: &impl ChallengeHost,
    nginx_config: &NginxConfig,
    meaning: &str,
) -> Result<(), ErrorCode> {
    host.check_served(nginx_config).map_err(|why| {
        let site_name = &nginx_config.site_name;
        if let NotServed::Unknown(why) = why {
            error_line(&format!(
                "✗ SSL cannot be enabled for site '{site_name}': e2sp could not check whether Nginx serves ACME challenges from '{ACME_CHALLENGE_ROOT}': {why}"
            ));
            return ErrorCode::ChallengeNotServed;
        }
        error_line(&format!(
            "✗ SSL cannot be enabled for site '{site_name}': Nginx does not serve ACME challenges from '{ACME_CHALLENGE_ROOT}': {why}"
        ));
        error_line(&format!("  {meaning}"));
        for line in how_to_add_locations(&nginx_config.root) {
            error_line(&line);
        }
        ErrorCode::ChallengeNotServed
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{config_in, nginx_writable_tmp};
    use super::*;
    use crate::cli::update_steps::StepFailure;
    use crate::nginx::ReloadError;
    use crate::nginx::challenge::lines_to_add;
    use crate::nginx::config::{ConfigCheckError, NginxProtocol};
    use crate::nginx::php_fpm::set_php_version;
    use crate::utils::diag::{take_error_lines, take_undone};
    use crate::utils::php::PhpVersion;
    use std::cell::RefCell;
    use tempfile::TempDir;

    /// The port 80 block of e2sp 0.1.x.
    const LEGACY_HTTP: &str = include_str!("../../../tests/support/legacy/http.conf.template");

    /// Nginx, which notes what it is asked for and with which locations on the
    /// disk.
    struct FakeHost {
        /// The site.
        site: NginxConfig,
        /// The calls that fail: name and how often it was called before.
        fails: Vec<(&'static str, usize)>,
        /// The calls so far.
        calls: RefCell<Vec<(&'static str, LocationText)>>,
        /// Lets no config be written from this call on.
        blocks_writes_at: Option<&'static str>,
    }

    impl FakeHost {
        /// Notes the call; an error if it is to fail.
        fn call(&self, name: &'static str) -> Result<(), String> {
            let mut calls = self.calls.borrow_mut();
            let failure = (name, calls.iter().filter(|(n, _)| *n == name).count());
            let http = ChallengeLocations::of(&text(&self.site), &self.site.root).http;
            calls.push((name, http));
            if self.blocks_writes_at == Some(name) {
                block_writes(&self.site);
            }
            let fails = self.fails.contains(&failure);
            if fails {
                Err("injected".into())
            } else {
                Ok(())
            }
        }
    }

    impl NginxHost for FakeHost {
        fn check(&self) -> Result<(), ConfigCheckError> {
            self.call("check").map_err(ConfigCheckError::Invalid)
        }

        fn reload(&self) -> Result<(), ReloadError> {
            unreachable!("only at the end of an update")
        }

        fn reload_quietly(&self) -> Result<(), ReloadError> {
            self.call("reload").map_err(ReloadError::Failed)
        }
    }

    impl ChallengeHost for FakeHost {
        fn make_challenge_dir(&self) -> Result<(), String> {
            self.call("directory")
        }

        fn check_served(&self, _: &NginxConfig) -> Result<(), NotServed> {
            self.call("ask").map_err(NotServed::Neither)
        }
    }

    /// The config on the disk.
    fn text(site: &NginxConfig) -> String {
        fs::read_to_string(&site.nginx_config_file_path).unwrap()
    }

    /// Makes [`overwrite_nginx_file`] refuse the config: it becomes a symlink.
    fn block_writes(site: &NginxConfig) {
        let path = &site.nginx_config_file_path;
        let moved = format!("{path}.moved");
        fs::rename(path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, path).unwrap();
    }

    /// A site in `tmp` with this config.
    fn site(tmp: &TempDir, config: &str) -> NginxConfig {
        let site = config_in(tmp.path());
        fs::write(&site.nginx_config_file_path, config).unwrap();
        site
    }

    /// The config of an older e2sp, and what it becomes.
    fn old_and_new() -> (String, String) {
        let site = config_in(Path::new("/tmp"));
        let old = LEGACY_HTTP
            .replace("!{{site_name}}!", &site.site_name)
            .replace("!{{site_path}}!", &site.root)
            .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.5-fpm.sock");
        (old, site.generate_config(NginxProtocol::Http))
    }

    /// A config whose challenge location somebody has edited.
    fn edited() -> String {
        old_and_new().0.replace("# Serve ACME challenges", "# mine")
    }

    /// How a run of [`serve_challenges`] ended.
    struct Ended {
        /// Its result.
        result: Result<(), StepError>,
        /// What was added.
        added: AddedLocations,
        /// The config on the disk.
        config: String,
        /// The calls.
        calls: Vec<(&'static str, LocationText)>,
        /// The error lines.
        lines: String,
        /// What was taken back.
        undone: Vec<(StepCode, bool)>,
    }

    /// Runs it on `config` with these failing calls.
    fn serve(config: &str, fails: &[(&'static str, usize)]) -> Ended {
        serve_blocking(config, fails, None)
    }

    /// [`serve`]; from the call `blocks_writes_at` on the config cannot be written.
    fn serve_blocking(
        config: &str,
        fails: &[(&'static str, usize)],
        blocks_writes_at: Option<&'static str>,
    ) -> Ended {
        let tmp = nginx_writable_tmp();
        let host = FakeHost {
            site: site(&tmp, config),
            fails: fails.to_vec(),
            calls: RefCell::default(),
            blocks_writes_at,
        };
        // Of another test, if all run in one thread.
        take_error_lines();
        take_undone();
        let mut added = AddedLocations::default();
        let result = serve_challenges(&host, &host.site, &mut added);
        let undone = take_undone();
        Ended {
            result,
            added,
            config: text(&host.site),
            calls: host.calls.take(),
            lines: take_error_lines().join("\n"),
            undone: undone.iter().map(|u| (u.step(), u.is_ok())).collect(),
        }
    }

    use ErrorCode::{ChallengeNotServed, FilesystemFailed, NginxConfigFailed, NginxReloadFailed};
    use LocationText::{New, Old, Unknown};
    use SiteState::{Partial, RolledBack};

    #[test]
    fn an_old_config_is_changed_loaded_and_asked_in_this_order() {
        let (old, new) = old_and_new();
        let ended = serve(&old, &[]);
        assert_eq!(ended.result, Ok(()));
        assert_eq!(ended.config, new);
        assert!(ended.added.are_there());
        let calls = [
            ("directory", Old),
            ("check", New),
            ("reload", New),
            ("ask", New),
        ];
        assert_eq!(ended.calls, calls);
        assert_eq!((&*ended.lines, ended.undone), ("", vec![]));
    }

    #[test]
    fn a_current_config_is_proof_enough() {
        let (_, new) = old_and_new();
        let again = vec!["directory", "ask", "reload", "ask"];
        // Not loaded yet: also if that fails, the text decides.
        for (fails, calls, has_doubt) in [
            (vec![], vec!["directory", "ask"], false),
            (vec![("ask", 0)], again.clone(), false),
            (vec![("ask", 0), ("reload", 0), ("ask", 1)], again, true),
        ] {
            let ended = serve(&new, &fails);
            assert_eq!((ended.result, &*ended.lines), (Ok(()), ""));
            let expected: Vec<_> = calls.into_iter().map(|call| (call, New)).collect();
            assert_eq!(ended.calls, expected);
            assert_eq!(ended.config, new);
            assert!(!ended.added.are_there());
            // Only said if acme.sh fails.
            ended.added.report_doubt();
            let lines = take_error_lines().join("\n");
            assert_eq!(lines.contains(": injected"), has_doubt, "{lines}");
            assert_eq!(lines.is_empty(), !has_doubt);
        }
    }

    /// Whatever is edited stays as it is, and only an answer counts.
    #[test]
    fn an_edited_config_is_never_changed() {
        let ended = serve(&edited(), &[]);
        assert_eq!(ended.result, Ok(()));
        assert_eq!((ended.config, ended.added), (edited(), Default::default()));
        let calls = ["directory", "check", "reload", "ask"].map(|call| (call, Unknown));
        assert_eq!(ended.calls, calls);

        for (call, code) in [
            ("check", NginxConfigFailed),
            ("reload", NginxReloadFailed),
            ("ask", ChallengeNotServed),
        ] {
            let ended = serve(&edited(), &[(call, 0)]);
            assert_eq!(ended.result, Err(StepError::unchanged(code)));
            assert_eq!((ended.config, ended.undone), (edited(), vec![]));
            assert!(ended.lines.contains("injected"), "{}", ended.lines);
        }
    }

    #[test]
    fn the_refusal_names_the_lines_to_add() {
        let lines = lines_to_add(&config_in(Path::new("/tmp")).root);
        for (config, meaning) in [(edited(), EDITED), (old_and_new().0, NOT_ITS_CONFIG)] {
            let ended = serve(&config, &[("ask", 0)]);
            for part in [meaning, &lines, "nginx -t", "'example.com'"] {
                assert!(ended.lines.contains(part), "{part}: {}", ended.lines);
            }
        }
    }

    #[test]
    fn an_unusable_directory_stops_before_anything_else() {
        let (old, _) = old_and_new();
        let ended = serve(&old, &[("directory", 0)]);
        assert_eq!(ended.result, Err(StepError::unchanged(FilesystemFailed)));
        assert_eq!((ended.config, ended.calls.len()), (old, 1));
        assert!(ended.lines.contains("injected"));
    }

    /// Each failure once the config is changed; it is as before in the end.
    #[test]
    fn what_was_added_is_taken_back_after_a_failure() {
        let (old, _) = old_and_new();
        let config = (StepCode::NginxConfig, true);
        let reload = |worked| (StepCode::NginxReload, worked);
        for (fails, code, state, undone) in [
            // Nginx has not loaded it, so no reload is needed.
            (
                vec![("check", 0)],
                NginxConfigFailed,
                RolledBack,
                vec![config],
            ),
            (
                vec![("reload", 0)],
                NginxReloadFailed,
                RolledBack,
                vec![config, reload(true)],
            ),
            (
                vec![("ask", 0)],
                ChallengeNotServed,
                RolledBack,
                vec![config, reload(true)],
            ),
            // Nginx may go on running it.
            (
                vec![("ask", 0), ("check", 1)],
                ChallengeNotServed,
                Partial,
                vec![config, reload(false)],
            ),
            (
                vec![("reload", 0), ("reload", 1)],
                NginxReloadFailed,
                Partial,
                vec![config, reload(false)],
            ),
        ] {
            let ended = serve(&old, &fails);
            assert_eq!(ended.result, Err(StepError::undone(code, state)));
            assert_eq!((ended.config, ended.undone), (old.clone(), undone));
            assert_eq!(ended.added, AddedLocations::default(), "{fails:?}");
        }
    }

    #[test]
    fn a_config_that_cannot_be_written_is_unchanged_or_named_as_modified() {
        let (old, new) = old_and_new();
        let ended = serve_blocking(&old, &[], Some("directory"));
        assert_eq!(ended.result, Err(StepError::unchanged(FilesystemFailed)));
        assert_eq!((ended.config, ended.undone), (old.clone(), vec![]));

        // Nginx rejects it: the end of the update must try again.
        let not_restored = vec![(StepCode::NginxConfig, false)];
        let ended = serve_blocking(&old, &[("check", 0)], Some("check"));
        let error = ended.result.unwrap_err();
        assert_eq!(error.failure, StepFailure::ConfigLeftModified);
        assert_eq!(error.state, Partial);
        assert_eq!(ended.undone, not_restored);
        assert!(!ended.added.are_there(), "nothing needs them");

        // Nginx runs it, and it does no harm.
        let ended = serve_blocking(&old, &[("ask", 0)], Some("ask"));
        let expected = StepError::undone(ChallengeNotServed, Partial);
        assert_eq!(ended.result, Err(expected));
        assert_eq!((ended.config, ended.undone), (new, not_restored));
        assert!(ended.added.are_there());
    }

    /// A config of an older e2sp that got the locations, and what was added.
    fn with_added(tmp: &TempDir) -> (FakeHost, AddedLocations) {
        let host = FakeHost {
            site: site(tmp, &old_and_new().0),
            fails: vec![],
            calls: RefCell::default(),
            blocks_writes_at: None,
        };
        let mut added = AddedLocations::default();
        assert_eq!(serve_challenges(&host, &host.site, &mut added), Ok(()));
        take_undone();
        (host, added)
    }

    #[test]
    fn taking_back_keeps_what_others_changed_meanwhile() {
        let tmp = nginx_writable_tmp();
        let (host, mut added) = with_added(&tmp);
        let php = PhpVersion::parse("8.3").unwrap();
        let path = &host.site.nginx_config_file_path;
        fs::write(path, set_php_version(&text(&host.site), php).unwrap()).unwrap();
        assert_eq!(added.take_back(&host, &host.site), RolledBack);
        let expected = set_php_version(&old_and_new().0, php).unwrap();
        assert_eq!(text(&host.site), expected);
        // Once is enough.
        assert_eq!(added.take_back(&host, &host.site), SiteState::Unchanged);
    }

    #[test]
    fn locations_edited_meanwhile_stay() {
        let tmp = nginx_writable_tmp();
        let (host, mut added) = with_added(&tmp);
        let path = &host.site.nginx_config_file_path;
        let theirs = text(&host.site).replace("# Serve ACME challenges", "# mine");
        fs::write(path, &theirs).unwrap();
        assert_eq!(added.take_back(&host, &host.site), Partial);
        assert_eq!(text(&host.site), theirs);
        assert!(added.are_there());
        let undone = take_undone();
        assert!(undone[0].step() == StepCode::NginxConfig && !undone[0].is_ok());
        assert!(take_error_lines().join("\n").contains("edited meanwhile"));

        fs::remove_file(path).unwrap();
        assert_eq!(added.take_back(&host, &host.site), Partial);
        assert!(take_error_lines().join("\n").contains("cannot be read"));
        take_undone();
    }

    /// The text for the end of an update: without the other changes, but never
    /// without the locations while they are needed.
    #[test]
    fn the_fallback_has_the_locations_as_long_as_they_are_there() {
        let (old, new) = old_and_new();
        let tmp = nginx_writable_tmp();
        let (host, mut added) = with_added(&tmp);
        let root = &host.site.root;
        let fallback = |config: &str, keeps_locations| Fallback {
            config: config.to_string(),
            keeps_locations,
        };
        assert_eq!(added.fallback(&old, root), fallback(&new, true));
        added.take_back(&host, &host.site);
        assert_eq!(added.fallback(&old, root), fallback(&old, false));
        let none = AddedLocations::default();
        for config in [new, edited()] {
            assert_eq!(none.fallback(&config, root), fallback(&config, false));
        }
    }
}
