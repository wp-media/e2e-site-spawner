//! Once the HTTPS block of a `spawn --ssl` or `update --ssl` is live: will acme.sh
//! be able to renew the certificate, and without writing into the site? Also asked
//! by an `update --ssl` that finds HTTPS live: an earlier run may have been killed
//! before it got here (`settle_left_over`).
//!
//! Nothing else proves it. A certificate that acme.sh had already is installed
//! without asking the CA, and for a new one the CA may count an earlier validation
//! of the domain. So Nginx is asked for a file in the directory outside the sites.
//!
//! - A reused registration that names the site directory gets the one outside,
//!   **only once Nginx is proven to have loaded the config, and seen to serve that**.
//!   Until then the site directory goes on working, as the config looks there, too.
//! - What is not as it should be is a warning: the site works, and nothing is
//!   reverted.
//! - A registration with any other webroot belongs to somebody else's setup and is
//!   left alone. That is a warning if it names the site directory in another form, or
//!   another directory that is open to local users; also if it is any other directory,
//!   or empty, and no other registration renews the certificate.

use std::cell::LazyCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::migrate::hint::{misplaced, warn_if_left_to_migration};
use crate::cli::outcome::WarningCode;
use crate::constants::{ACME_CHALLENGE_ROOT, CHALLENGE_LIVE_TIMEOUT};
use crate::nginx::challenge::{ChallengeLocations, lines_to_add};
use crate::nginx::conf_scan::config_references_path;
use crate::nginx::config::NginxConfig;
use crate::nginx::reload_proof::reload_nginx_proven;
use crate::utils::acme_conf;
use crate::utils::challenge_check::{NotServed, Served, check_served_to_ca};
use crate::utils::diag;
use crate::utils::ssl::registrations;
use crate::utils::term::out;
use crate::utils::untrusted::inline;

/// What is wrong with the renewals of a site.
#[derive(Debug, PartialEq, Eq)]
enum Concern {
    /// They still write into the site directory (why). Nothing speaks against that
    /// they work.
    Exposed(String),
    /// They may fail: Nginx does not serve the challenge files (its answer).
    NotServed(String),
    /// Nobody can tell whether they work, or where they write (why).
    Unknown(String),
    /// They write into a directory of somebody else's setup (its webroot). Whether
    /// Nginx serves that for this site was not checked.
    Foreign(String),
    /// They write into another open directory than that of the site, which e2sp does not
    /// change: it does not know what it is for.
    Misplaced,
    /// They fail: acme.sh knows no way to prove the domain
    /// ([`acme_conf::lacks_validation`]).
    NoValidation,
}

impl Concern {
    /// Whether it is about a registration that e2sp has nothing to do with. Next to
    /// another one the site does not use its certificate (`ssl::generate_ssl`).
    fn is_of_somebody_else(&self) -> bool {
        matches!(self, Self::Foreign(_) | Self::NoValidation)
    }

    /// Its code, and the text for people.
    ///
    /// # Arguments
    ///
    /// * `site_name` - The site.
    /// * `conf` - The registration, if known. There can be two.
    fn warning(&self, site_name: &str, conf: Option<&Path>) -> (WarningCode, String) {
        let file = conf.map_or(String::new(), |conf| format!(" ('{}')", conf.display()));
        let renewals = format!("⚠ Renewals of the certificate of '{site_name}'{file}");
        match self {
            Self::Exposed(why) => (
                WarningCode::ChallengeDirExposed,
                format!(
                    "{renewals} work, but acme.sh still writes their challenge files into the site directory, where local users can redirect them: {why}. Once that is solved, run: sudo e2sp migrate-acme {site_name}"
                ),
            ),
            Self::NotServed(why) => (
                WarningCode::ChallengeNotServed,
                format!("{renewals} may fail, as Nginx does not serve the challenge files: {why}"),
            ),
            Self::Unknown(why) => (
                WarningCode::ChallengeNotServed,
                format!(
                    "{renewals} may fail, or write into the site directory: e2sp could not check it: {why}"
                ),
            ),
            Self::Foreign(webroot) => (
                WarningCode::ChallengeNotServed,
                format!(
                    "{renewals} may fail: acme.sh writes their challenge files into '{}', and e2sp has not checked that Nginx serves them for this site",
                    inline(webroot)
                ),
            ),
            Self::Misplaced => (WarningCode::ChallengeDirExposed, misplaced(site_name, conf)),
            Self::NoValidation => (
                WarningCode::ChallengeNotServed,
                format!(
                    "{renewals} fail: acme.sh knows no way to prove the domain, as 'Le_Webroot' is missing or empty"
                ),
            ),
        }
    }

    /// The concern about a registration that keeps the site directory.
    fn of_site_directory(why: NotServed) -> Self {
        match why {
            // Seen: files in the site directory are served.
            NotServed::OnlySite(why) => Self::Exposed(why),
            // One block serves both directories, so the other one is not, either.
            NotServed::Neither(why) => Self::NotServed(why),
            // This says nothing about Nginx.
            NotServed::Unknown(why) => Self::Exposed(why),
        }
    }

    /// The concern about a registration with [`ACME_CHALLENGE_ROOT`].
    fn of_outside_directory(why: NotServed) -> Self {
        match why {
            NotServed::OnlySite(why) | NotServed::Neither(why) => Self::NotServed(why),
            NotServed::Unknown(why) => Self::Unknown(why),
        }
    }
}

/// What became of a registration that nothing is wrong with, unless
/// [`Settled::concern`] says so.
#[derive(Debug, Default, PartialEq, Eq)]
struct Settled {
    /// It had the site directory and has [`ACME_CHALLENGE_ROOT`] now.
    moved: bool,
    /// Another answer for the name, on another address ([`Served::unless`]).
    concern: Option<Concern>,
}

impl Settled {
    /// A registration that is left alone, for this reason.
    fn left_alone(concern: Concern) -> Self {
        Self {
            moved: false,
            concern: Some(concern),
        }
    }

    /// A registration whose directory is served.
    fn of(served: Served, moved: bool) -> Self {
        Self {
            moved,
            concern: served.unless.map(Concern::NotServed),
        }
    }
}

/// Checks the acme.sh registrations of a site that just got its certificate
/// (acme.sh renews one per type of key), and moves the challenge files out of the
/// site for each that still has the site directory. Prints and records a warning for
/// each that cannot be.
///
/// Nginx must have been told to load the config, which must not be taken back
/// without the registration.
///
/// # Arguments
///
/// * `config` - The site.
pub(super) fn settle_renewals(config: &NginxConfig) {
    settle_each(config, Extent::Every);
}

/// [`settle_renewals`] for a site whose HTTPS block was live before this run. Does
/// what an earlier run did not get to, and nothing on a site that needs nothing:
/// Nginx is asked only for a registration with the site directory.
///
/// Only if the text of the config has the locations for [`ACME_CHALLENGE_ROOT`] in
/// both blocks. An answer of Nginx is no proof here: any PHP of a site with an older
/// config can give it, by a symlink, and take it back later. Such a site is left as
/// it is, for `e2sp migrate-acme`, which a warning names if there is something to do.
///
/// # Arguments
///
/// * `config` - The site.
pub(super) fn settle_left_over(config: &NginxConfig) {
    let is_current = fs::read_to_string(&config.nginx_config_file_path)
        .is_ok_and(|text| ChallengeLocations::of(&text, &config.root).are_current());
    if is_current {
        settle_each(config, Extent::LeftOver);
    } else {
        warn_if_left_to_migration(config);
    }
}

/// Which registrations [`settle_each`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// All.
    Every,
    /// Only those that do not have [`ACME_CHALLENGE_ROOT`] yet.
    LeftOver,
}

/// Settles the registrations of a site and reports.
///
/// # Arguments
///
/// * `config` - The site.
/// * `extent` - Which ones.
fn settle_each(config: &NginxConfig, extent: Extent) {
    let site_name = &config.site_name;
    let warn = |conf: Option<&Path>, concern: Concern| {
        let (code, text) = concern.warning(site_name, conf);
        diag::warn(code, conf, &text);
    };
    let registrations = match registrations(site_name) {
        Ok(registrations) => registrations,
        Err(e) => return warn(None, Concern::Unknown(e)),
    };
    // Each is asked at most once: the answer is the same for all.
    let ask = |patience| check_served_to_ca(site_name, Path::new(&config.root), patience);
    let served = LazyCell::new(|| ask(CHALLENGE_LIVE_TIMEOUT));
    let served_for_good = LazyCell::new(|| {
        // A reload can exit 0 and keep an older config (a port in use). A site can make
        // that one look right, by a symlink.
        reload_nginx_proven().map_err(|e| NotServed::Unknown(e.to_string()))?;
        ask(Duration::ZERO)
    });
    let probe = |proof| match proof {
        Proof::Answer => (*served).clone(),
        Proof::Loaded => (*served_for_good).clone(),
    };
    // None: acme.sh renews nothing.
    let confs = registrations.iter().map(|registration| registration.conf());
    let settled: Vec<_> = confs
        .map(|conf| {
            let result = settle(&conf, &config.root, extent, probe);
            (conf, result.unwrap_or_else(Settled::left_alone))
        })
        .collect();
    let any_moved = settled.iter().any(|(_, settled)| settled.moved);
    for (conf, concern) in concerns(settled) {
        warn(Some(&conf), concern);
    }
    if any_moved {
        out!(
            "✓ acme.sh renews the certificate through '{ACME_CHALLENGE_ROOT}' now, not through the site directory"
        );
    }
}

/// What to warn about, with the conf of each (pure): not that of a registration of
/// somebody else, unless there is no other.
fn concerns(settled: Vec<(PathBuf, Settled)>) -> Vec<(PathBuf, Concern)> {
    let is_of_somebody_else = |settled: &Settled| {
        let concern = settled.concern.as_ref();
        concern.is_some_and(Concern::is_of_somebody_else)
    };
    let nothing_else = settled.iter().all(|(_, s)| is_of_somebody_else(s));
    settled
        .into_iter()
        .filter(|(_, settled)| nothing_else || !is_of_somebody_else(settled))
        .filter_map(|(conf, settled)| Some((conf, settled.concern?)))
        .collect()
}

/// What must be known before a registration may be relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Nginx serves the directory now.
    Answer,
    /// Also that it has loaded the config on the disk: before a registration moves.
    Loaded,
}

/// Where acme.sh puts the challenge files of a registration, seen from its site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Webroot<'a> {
    /// [`ACME_CHALLENGE_ROOT`], maybe in another spelling, which works as well.
    Outside,
    /// The site directory, in the form that e2sp can change; its value, which may be
    /// another spelling of the path.
    InSite(&'a str),
    /// The site directory in any other form: in a list, with other quotes, twice.
    InSiteOtherwise,
    /// Another directory that is open to local users, also as one of several
    /// ([`acme_conf::writes_into_open_dir`]).
    OpenDirectory,
    /// Nowhere: every renewal fails ([`acme_conf::lacks_validation`]).
    Missing,
    /// Any other directory, of somebody else's setup.
    Foreign(&'a str),
    /// No directory, e.g. a DNS API.
    NoDirectory,
}

impl<'a> Webroot<'a> {
    /// Reads it from a domain conf (pure).
    ///
    /// # Arguments
    ///
    /// * `conf` - Content of the domain conf.
    /// * `site_root` - The site directory.
    pub(super) fn of(conf: &'a str, site_root: &str) -> Self {
        match acme_conf::webroot(conf) {
            Some(webroot) if acme_conf::is_spelling_of(webroot, ACME_CHALLENGE_ROOT) => {
                Self::Outside
            }
            Some(webroot) if acme_conf::is_spelling_of(webroot, site_root) => Self::InSite(webroot),
            _ if names_site_directory(conf, site_root) => Self::InSiteOtherwise,
            _ if acme_conf::writes_into_open_dir(conf) => Self::OpenDirectory,
            _ if acme_conf::lacks_validation(conf) => Self::Missing,
            Some(webroot) if webroot.starts_with('/') => Self::Foreign(webroot),
            _ => Self::NoDirectory,
        }
    }
}

/// [`settle_renewals`] on the file `conf`.
///
/// # Arguments
///
/// * `conf` - The domain conf of acme.sh.
/// * `site_root` - The site directory.
/// * `extent` - Whether it is checked if it has [`ACME_CHALLENGE_ROOT`] already.
/// * `probe` - See [`check_served_to_ca`]; also gets the proof as asked.
///
/// # Errors
///
/// The [`Concern`]; the registration is as before.
fn settle(
    conf: &Path,
    site_root: &str,
    extent: Extent,
    probe: impl FnOnce(Proof) -> Result<Served, NotServed>,
) -> Result<Settled, Concern> {
    let text = acme_conf::read(conf)
        .map_err(|e| Concern::Unknown(format!("'{}' cannot be read: {e}", conf.display())))?;
    match Webroot::of(&text, site_root) {
        Webroot::Outside if extent == Extent::LeftOver => Ok(Settled::default()),
        Webroot::Outside => probe(Proof::Answer)
            .map(|served| Settled::of(served, false))
            .map_err(Concern::of_outside_directory),
        Webroot::InSite(webroot) => {
            check_single_name(&text).map_err(Concern::Exposed)?;
            let served = probe(Proof::Loaded).map_err(Concern::of_site_directory)?;
            move_out(conf, webroot).map_err(Concern::Exposed)?;
            Ok(Settled::of(served, true))
        }
        Webroot::InSiteOtherwise => Err(Concern::Exposed(OTHER_FORM.to_string())),
        Webroot::OpenDirectory => Err(Concern::Misplaced),
        Webroot::Missing => Ok(Settled::left_alone(Concern::NoValidation)),
        Webroot::Foreign(webroot) => Ok(Settled::left_alone(Concern::Foreign(webroot.into()))),
        Webroot::NoDirectory => Ok(Settled::default()),
    }
}

/// Why a registration with [`Webroot::InSiteOtherwise`] stays as it is.
pub(super) const OTHER_FORM: &str = "its webroot is not written the way e2sp can change it";

/// Whether a line about the webroot, in whatever form, names the site directory
/// (pure): in a list, with other quotes or none, exported, or one of several.
fn names_site_directory(conf: &str, site_root: &str) -> bool {
    acme_conf::active_webroot_lines(conf).any(|line| config_references_path(line, site_root))
}

/// Checks that the certificate is for the site alone (pure): whether the directory
/// outside the sites is served for other names, too, is not known.
///
/// # Errors
///
/// The other names.
fn check_single_name(conf: &str) -> Result<(), String> {
    match acme_conf::value(conf, "Le_Alt") {
        None | Some("" | "no") => Ok(()),
        Some(names) => Err(format!(
            "the certificate is also for '{}', where e2sp has not checked that Nginx serves '{ACME_CHALLENGE_ROOT}'",
            inline(names)
        )),
    }
}

/// Changes the webroot of a registration from `webroot` to
/// [`ACME_CHALLENGE_ROOT`].
///
/// # Errors
///
/// Why it is as before.
pub(super) fn move_out(conf: &Path, webroot: &str) -> Result<(), String> {
    acme_conf::change_webroot(conf, webroot, ACME_CHALLENGE_ROOT)
        .map_err(|e| format!("'{}' cannot be changed: {e}", conf.display()))
}

/// What to tell somebody whose `server` blocks lack the locations for
/// [`ACME_CHALLENGE_ROOT`].
///
/// # Arguments
///
/// * `site_root` - The site directory.
pub(super) fn how_to_add_locations(site_root: &str) -> [String; 3] {
    [
        "  Every `server` block that answers for the site needs these lines, in place of any other location for '/.well-known/acme-challenge/':".to_string(),
        lines_to_add(site_root).trim_end().to_string(),
        "  Add them, run `sudo nginx -t && sudo systemctl reload nginx`, then retry.".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const SITE: &str = "/var/www/html/a.test";

    /// A domain conf with this `Le_Webroot` and `Le_Alt`.
    fn conf(dir: &TempDir, webroot: &str, alt: &str) -> (PathBuf, String) {
        let path = dir.path().join("a.test.conf");
        let text = format!("Le_Domain='a.test'\nLe_Alt='{alt}'\nLe_Webroot='{webroot}'\nX='1'\n");
        fs::write(&path, &text).unwrap();
        (path, text)
    }

    /// [`super::settle`] of a registration of any kind.
    fn settle(
        conf: &Path,
        site_root: &str,
        probe: impl FnOnce() -> Result<Served, NotServed>,
    ) -> Result<Settled, Concern> {
        super::settle(conf, site_root, Extent::Every, |_| probe())
    }

    /// A probe that must not run.
    fn no_probe() -> Result<Served, NotServed> {
        panic!("asked Nginx")
    }

    /// Served wherever the site is.
    fn served() -> Result<Served, NotServed> {
        Ok(Served::default())
    }

    #[test]
    fn a_registration_with_the_site_directory_moves_once_the_other_is_served() {
        for webroot in [SITE.to_string(), format!("{SITE}/")] {
            let dir = TempDir::new().unwrap();
            let (path, before) = conf(&dir, &webroot, "no");
            let probe = || {
                assert_eq!(
                    fs::read_to_string(&path).unwrap(),
                    before,
                    "moved too early"
                );
                served()
            };
            let moved = Settled {
                moved: true,
                concern: None,
            };
            assert_eq!(settle(&path, SITE, probe), Ok(moved));
            let expected = before.replace(&webroot, ACME_CHALLENGE_ROOT);
            assert_eq!(fs::read_to_string(&path).unwrap(), expected);
        }
    }

    /// "They work" only if nothing speaks against it.
    #[test]
    fn it_stays_if_the_directory_outside_is_not_served() {
        use NotServed::{Neither, OnlySite, Unknown};
        let why = || "why".to_string();
        for (answer, of_site, of_outside) in [
            (
                OnlySite(why()),
                Concern::Exposed(why()),
                Concern::NotServed(why()),
            ),
            (
                Neither(why()),
                Concern::NotServed(why()),
                Concern::NotServed(why()),
            ),
            (
                Unknown(why()),
                Concern::Exposed(why()),
                Concern::Unknown(why()),
            ),
        ] {
            for (webroot, concern) in [(SITE, of_site), (ACME_CHALLENGE_ROOT, of_outside)] {
                let dir = TempDir::new().unwrap();
                let (path, before) = conf(&dir, webroot, "no");
                let refused = settle(&path, SITE, || Err(answer.clone()));
                assert_eq!(refused, Err(concern));
                assert_eq!(fs::read_to_string(&path).unwrap(), before);
            }
        }
    }

    #[test]
    fn another_answer_for_the_name_is_a_concern_but_no_obstacle() {
        for (webroot, moved) in [(SITE, true), (ACME_CHALLENGE_ROOT, false)] {
            let dir = TempDir::new().unwrap();
            let (path, _) = conf(&dir, webroot, "no");
            let unless = Some("410".to_string());
            let concern = Some(Concern::NotServed("410".into()));
            let settled = settle(&path, SITE, || Ok(Served { unless }));
            assert_eq!(settled, Ok(Settled { moved, concern }));
        }
    }

    /// A site can make an answer look right, but not that Nginx has loaded the config.
    #[test]
    fn only_a_move_needs_the_proof_that_the_config_is_loaded() {
        for (webroot, expected) in [(SITE, Proof::Loaded), (ACME_CHALLENGE_ROOT, Proof::Answer)] {
            let dir = TempDir::new().unwrap();
            let (path, _) = conf(&dir, webroot, "no");
            let probe = |proof| {
                assert_eq!(proof, expected);
                served()
            };
            assert!(super::settle(&path, SITE, Extent::Every, probe).is_ok());
        }
    }

    #[test]
    fn every_kind_of_webroot_is_known() {
        let inside = format!("{SITE}/");
        for (value, expected) in [
            (ACME_CHALLENGE_ROOT, Webroot::Outside),
            ("/var/lib/e2sp/acme/", Webroot::Outside),
            ("/var/lib//e2sp/./acme", Webroot::Outside),
            (
                "/var/lib/e2sp/x/../acme",
                Webroot::Foreign("/var/lib/e2sp/x/../acme"),
            ),
            (
                "/var/lib/e2sp/acme/x",
                Webroot::Foreign("/var/lib/e2sp/acme/x"),
            ),
            (&*inside, Webroot::InSite(&inside)),
            (
                "/var/www//html/./a.test",
                Webroot::InSite("/var/www//html/./a.test"),
            ),
            (&*format!("/srv/x,{SITE}"), Webroot::InSiteOtherwise),
            ("/var/www/html/x/../a.test", Webroot::OpenDirectory),
            ("/var/www/html", Webroot::OpenDirectory),
            ("/srv/x,/var/www", Webroot::OpenDirectory),
            ("", Webroot::Missing),
            ("/srv/x", Webroot::Foreign("/srv/x")),
            ("dns_cf", Webroot::NoDirectory),
        ] {
            let conf = format!("Le_Webroot='{value}'\n");
            assert_eq!(Webroot::of(&conf, SITE), expected);
        }
    }

    #[test]
    fn it_stays_if_the_certificate_has_other_names() {
        let dir = TempDir::new().unwrap();
        let (path, before) = conf(&dir, SITE, "www.a.test,b.test");
        let Err(Concern::Exposed(why)) = settle(&path, SITE, no_probe) else {
            panic!("moved")
        };
        assert!(why.contains("'www.a.test,b.test'"), "{why}");
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn it_stays_if_its_file_cannot_be_changed() {
        let dir = TempDir::new().unwrap();
        let (path, before) = conf(&dir, SITE, "no");
        let moved = dir.path().join("moved");
        fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &path).unwrap();
        let Err(Concern::Exposed(why)) = settle(&path, SITE, served) else {
            panic!("moved")
        };
        assert!(why.contains("cannot be changed"), "{why}");
        assert_eq!(fs::read_to_string(&moved).unwrap(), before);

        // Nor is a record read that acme.sh cannot have written.
        let padding = "#".repeat(2 * 1024 * 1024);
        fs::write(&moved, before + &padding).unwrap();
        let unreadable = settle(&path, SITE, no_probe);
        assert!(matches!(unreadable, Err(Concern::Unknown(_))));

        fs::remove_file(&path).unwrap();
        let unreadable = settle(&path, SITE, no_probe);
        assert!(matches!(unreadable, Err(Concern::Unknown(_))));
    }

    #[test]
    fn a_registration_outside_the_site_is_only_checked() {
        let dir = TempDir::new().unwrap();
        // Other names do not matter: nothing is changed.
        let (path, before) = conf(&dir, ACME_CHALLENGE_ROOT, "www.a.test");
        assert_eq!(settle(&path, SITE, served), Ok(Settled::default()));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn somebody_elses_webroot_is_left_alone() {
        for (webroot, is_directory) in [
            ("/srv/x", true),
            ("/srv/a.test.old,/srv/x", true),
            ("dns_cf", false),
            ("no", false),
        ] {
            let dir = TempDir::new().unwrap();
            let (path, before) = conf(&dir, webroot, "no");
            let settled = settle(&path, SITE, no_probe);
            let expected = Settled {
                moved: false,
                concern: is_directory.then(|| Concern::Foreign(webroot.into())),
            };
            assert_eq!(settled, Ok(expected), "{webroot}");
            assert_eq!(fs::read_to_string(&path).unwrap(), before);
        }
    }

    /// Local users can redirect what acme.sh writes there as well. `activate` says the
    /// same (`cli::migrate::hint`).
    #[test]
    fn another_open_directory_is_told_as_exposed() {
        for lines in [
            "Le_Webroot='/var/www/html'",
            "Le_Webroot='/var/www/html/a.test.old,/srv/x'",
            "Le_Webroot=\"/var/www/html/b.test\"",
        ] {
            for extent in [Extent::Every, Extent::LeftOver] {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("a.test.conf");
                fs::write(&path, lines).unwrap();
                let settled = super::settle(&path, SITE, extent, |_| no_probe());
                assert_eq!(settled, Err(Concern::Misplaced), "{lines}");
                assert_eq!(fs::read_to_string(&path).unwrap(), lines);
            }
        }
        let conf = Path::new("/acme/a.conf");
        let (code, text) = Concern::Misplaced.warning("a.test", Some(conf));
        assert_eq!(code, WarningCode::ChallengeDirExposed);
        assert!(text.contains("('/acme/a.conf')"), "{text}");
        assert!(
            text.ends_with("run: sudo e2sp migrate-acme a.test"),
            "{text}"
        );
        // Also next to one that is in order: acme.sh goes on writing.
        let settled = [Settled::left_alone(Concern::Misplaced), Settled::default()];
        let settled = settled.map(|s| (conf.to_path_buf(), s)).into();
        assert_eq!(concerns(settled).len(), 1);
    }

    /// acme.sh cannot renew it, and only its log says so.
    #[test]
    fn a_registration_without_a_way_to_prove_the_domain_is_left_alone_but_told() {
        for lines in [
            "",
            "Le_Webroot=''",
            "Le_Webroot=\nLe_Webroot=\"\"",
            "#Le_Webroot='/x'",
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("a.test.conf");
            let text = format!("Le_Alt='no'\n{lines}\n");
            fs::write(&path, &text).unwrap();
            let expected = Settled::left_alone(Concern::NoValidation);
            assert_eq!(settle(&path, SITE, no_probe), Ok(expected), "{lines}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }

    /// An `--ssl` that has nothing to do must stay quick.
    #[test]
    fn what_an_earlier_run_left_is_settled_without_a_check_of_the_rest() {
        let left_over = |webroot: &str, probe: fn() -> _| {
            let dir = TempDir::new().unwrap();
            let (path, _) = conf(&dir, webroot, "no");
            let settled = super::settle(&path, SITE, Extent::LeftOver, |_| probe());
            (settled, fs::read_to_string(&path).unwrap())
        };
        let (settled, _) = left_over(ACME_CHALLENGE_ROOT, no_probe);
        assert_eq!(settled, Ok(Settled::default()));
        let (settled, text) = left_over(SITE, served);
        assert!(settled.unwrap().moved && text.contains(ACME_CHALLENGE_ROOT));
        let (settled, text) = left_over(SITE, || Err(NotServed::Neither("why".into())));
        assert_eq!(settled, Err(Concern::NotServed("why".into())));
        assert!(text.contains(SITE));
    }

    /// The site uses the certificate that e2sp can renew.
    #[test]
    fn a_registration_of_somebody_else_matters_only_without_another_one() {
        let foreign = || Settled::left_alone(Concern::Foreign("/srv/x".into()));
        let empty = || Settled::left_alone(Concern::NoValidation);
        let exposed = || Settled::left_alone(Concern::Exposed("why".into()));
        for (settled, expected) in [
            (vec![], 0),
            (vec![foreign()], 1),
            (vec![empty()], 1),
            (vec![empty(), foreign()], 2),
            (vec![empty(), Settled::default()], 0),
            (vec![exposed(), foreign()], 1),
            (vec![exposed(), exposed()], 2),
        ] {
            let case = format!("{settled:?}");
            let with_conf = settled.into_iter().map(|s| (PathBuf::from("/x"), s));
            assert_eq!(concerns(with_conf.collect()).len(), expected, "{case}");
        }
    }

    /// acme.sh reads all of these forms, and writes into the site.
    #[test]
    fn a_site_directory_in_another_form_is_left_alone_but_not_silently() {
        let line = format!("Le_Webroot='{SITE}'");
        for lines in [
            format!("Le_Webroot='{SITE},{SITE}'"),
            format!("Le_Webroot='/srv/x,{SITE}'"),
            format!("Le_Webroot=\"{SITE}\""),
            format!("Le_Webroot={SITE}"),
            format!("export {line}"),
            format!("{line}\n{line}"),
            format!("Le_Webroot='/srv/x'\n  {line}"),
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("a.test.conf");
            fs::write(&path, format!("Le_Alt='no'\n{lines}\n")).unwrap();
            let settled = settle(&path, SITE, no_probe);
            assert!(matches!(settled, Err(Concern::Exposed(_))), "{lines}");
            assert!(fs::read_to_string(&path).unwrap().contains(&lines));
        }
        // Neither a comment nor another setting counts.
        for lines in [format!("#{line}"), format!("Le_PreHook='ls {SITE}'")] {
            assert!(!names_site_directory(&lines, SITE), "{lines}");
        }
    }

    #[test]
    fn each_concern_has_its_code_and_says_no_more_than_is_known() {
        use WarningCode::{ChallengeDirExposed, ChallengeNotServed};
        for (concern, code, says) in [
            (Concern::Exposed("why".into()), ChallengeDirExposed, " work"),
            (
                Concern::NotServed("why".into()),
                ChallengeNotServed,
                " may fail",
            ),
            (
                Concern::Unknown("why".into()),
                ChallengeNotServed,
                " could not check",
            ),
        ] {
            let (_, unknown) = concern.warning("a.test", None);
            assert!(unknown.contains("'a.test' "), "{unknown}");
            let (found, text) = concern.warning("a.test", Some(Path::new("/acme/a.conf")));
            assert_eq!(found, code);
            assert!(text.contains("('/acme/a.conf')"), "{text}");
            assert!(text.contains(says), "{text}");
            assert_eq!(text.contains(" work"), found == ChallengeDirExposed);
            // The way out only where nothing speaks against that they work.
            let end = match code {
                ChallengeDirExposed => {
                    ": why. Once that is solved, run: sudo e2sp migrate-acme a.test"
                }
                _ => ": why",
            };
            assert!(text.contains("'a.test'") && text.ends_with(end), "{text}");
        }
        let (code, text) = Concern::NoValidation.warning("a.test", None);
        assert_eq!(code, ChallengeNotServed);
        assert!(
            text.contains(" fail: ") && text.contains("Le_Webroot"),
            "{text}"
        );
    }
}
