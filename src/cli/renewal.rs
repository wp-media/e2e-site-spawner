//! Once the HTTPS block of a `spawn --ssl` or `update --ssl` is live: will acme.sh
//! be able to renew the certificate, and without writing into the site?
//!
//! Nothing else proves it. A certificate that acme.sh had already is installed
//! without asking the CA, and for a new one the CA may count an earlier validation
//! of the domain. So Nginx is asked for a file in the directory outside the sites.
//!
//! - A reused registration that names the site directory gets the one outside,
//!   **only once Nginx is seen to serve that**. Until then the site directory goes
//!   on working, as the config looks there, too.
//! - What is not as it should be is a warning: the site works, and nothing is
//!   reverted.
//! - A registration with any other webroot belongs to somebody else's setup and is
//!   left alone. That is a warning if it names the site directory in another form,
//!   or if it is a directory and the only registration there is.

use std::cell::LazyCell;
use std::fs;
use std::path::Path;

use crate::cli::outcome::WarningCode;
use crate::constants::{ACME_CHALLENGE_ROOT, CHALLENGE_LIVE_TIMEOUT};
use crate::nginx::conf_scan::config_references_path;
use crate::nginx::config::NginxConfig;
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
}

impl Concern {
    /// Its code, and the text for people.
    ///
    /// # Arguments
    ///
    /// * `site_name` - The site.
    /// * `conf` - The registration, if known. There can be two.
    fn warning(&self, site_name: &str, conf: Option<&Path>) -> (WarningCode, String) {
        let conf = conf.map_or(String::new(), |conf| format!(" ('{}')", conf.display()));
        let renewals = format!("⚠ Renewals of the certificate of '{site_name}'{conf}");
        match self {
            Self::Exposed(why) => (
                WarningCode::ChallengeDirExposed,
                format!(
                    "{renewals} work, but acme.sh still writes their challenge files into the site directory, where local users can redirect them: {why}"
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
    let site_name = &config.site_name;
    let warn = |conf: Option<&Path>, concern: Concern| {
        let (code, text) = concern.warning(site_name, conf);
        diag::warn(code, conf, &text);
    };
    let registrations = match registrations(site_name) {
        Ok(registrations) => registrations,
        Err(e) => return warn(None, Concern::Unknown(e)),
    };
    // Nginx is asked at most once: the answer is the same for all.
    let served = LazyCell::new(|| {
        check_served_to_ca(site_name, Path::new(&config.root), CHALLENGE_LIVE_TIMEOUT)
    });
    let is_only_one = registrations.len() == 1;
    let mut any_moved = false;
    // None: acme.sh renews nothing.
    for conf in registrations.iter().map(|registration| registration.conf()) {
        match settle(&conf, &config.root, || (*served).clone()) {
            Ok(Settled { moved, concern }) => {
                any_moved |= moved;
                // Next to another one the site does not use it (`ssl::generate_ssl`).
                let matters = |c: &Concern| is_only_one || !matches!(c, Concern::Foreign(_));
                let concern = concern.filter(matters);
                concern.into_iter().for_each(|c| warn(Some(&conf), c));
            }
            Err(concern) => warn(Some(&conf), concern),
        }
    }
    if any_moved {
        out!(
            "✓ acme.sh renews the certificate through '{ACME_CHALLENGE_ROOT}' now, not through the site directory"
        );
    }
}

/// [`settle_renewals`] on the file `conf`.
///
/// # Arguments
///
/// * `conf` - The domain conf of acme.sh.
/// * `site_root` - The site directory.
/// * `probe` - See [`check_served_to_ca`].
///
/// # Errors
///
/// The [`Concern`]; the registration is as before.
fn settle(
    conf: &Path,
    site_root: &str,
    probe: impl FnOnce() -> Result<Served, NotServed>,
) -> Result<Settled, Concern> {
    let text = fs::read(conf)
        .map_err(|e| Concern::Unknown(format!("'{}' cannot be read: {e}", conf.display())))?;
    let text = String::from_utf8_lossy(&text);
    match acme_conf::webroot(&text) {
        Some(ACME_CHALLENGE_ROOT) => probe()
            .map(|served| Settled::of(served, false))
            .map_err(Concern::of_outside_directory),
        Some(webroot) if webroot.trim_end_matches('/') == site_root => {
            check_single_name(&text).map_err(Concern::Exposed)?;
            let served = probe().map_err(Concern::of_site_directory)?;
            move_out(conf, webroot).map_err(Concern::Exposed)?;
            Ok(Settled::of(served, true))
        }
        _ if names_site_directory(&text, site_root) => Err(Concern::Exposed(
            "its webroot is not written the way e2sp can change it".to_string(),
        )),
        // Anything else is no directory, e.g. a DNS API.
        Some(webroot) if webroot.starts_with('/') => Ok(Settled {
            moved: false,
            concern: Some(Concern::Foreign(webroot.to_string())),
        }),
        _ => Ok(Settled::default()),
    }
}

/// Whether a line about the webroot, in whatever form, names the site directory
/// (pure): in a list, with other quotes or none, exported, or one of several.
fn names_site_directory(conf: &str, site_root: &str) -> bool {
    conf.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| acme_conf::is_about_webroot(line))
        .any(|line| config_references_path(line, site_root))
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
fn move_out(conf: &Path, webroot: &str) -> Result<(), String> {
    acme_conf::change_webroot(conf, webroot, ACME_CHALLENGE_ROOT)
        .map_err(|e| format!("'{}' cannot be changed: {e}", conf.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    const SITE: &str = "/var/www/html/a.test";

    /// A domain conf with this `Le_Webroot` and `Le_Alt`.
    fn conf(dir: &TempDir, webroot: &str, alt: &str) -> (PathBuf, String) {
        let path = dir.path().join("a.test.conf");
        let text = format!("Le_Domain='a.test'\nLe_Alt='{alt}'\nLe_Webroot='{webroot}'\nX='1'\n");
        fs::write(&path, &text).unwrap();
        (path, text)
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
            ("/var/www/html/a.test.old,/srv/x", true),
            ("dns_cf", false),
            ("", false),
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
            assert!(
                text.contains("'a.test'") && text.ends_with(": why"),
                "{text}"
            );
        }
    }
}
