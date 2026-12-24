//! The last step of `spawn --ssl`: will acme.sh be able to renew the certificate,
//! and without writing into the site?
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
//!   left alone.

use std::cell::LazyCell;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::cli::outcome::WarningCode;
use crate::constants::{ACME_CHALLENGE_ROOT, CHALLENGE_LIVE_TIMEOUT};
use crate::nginx::config::NginxConfig;
use crate::utils::acme_conf;
use crate::utils::challenge_dir::ensure_challenge_dir;
use crate::utils::challenge_probe::{Scheme, Target, check_challenge_served};
use crate::utils::diag;
use crate::utils::ssl::registrations;
use crate::utils::term::out;
use crate::utils::untrusted::inline;

/// What is wrong with the renewals of a site.
#[derive(Debug, PartialEq, Eq)]
enum Concern {
    /// They work, but still write into the site directory (why).
    Exposed(String),
    /// They may fail: Nginx does not serve [`ACME_CHALLENGE_ROOT`] (why).
    NotServed(String),
}

impl Concern {
    /// Its code, and the text for people.
    ///
    /// # Arguments
    ///
    /// * `site_name` - The site.
    fn warning(&self, site_name: &str) -> (WarningCode, String) {
        match self {
            Self::Exposed(why) => (
                WarningCode::ChallengeDirExposed,
                format!(
                    "⚠ Renewals of the certificate of '{site_name}' work, but acme.sh still writes their challenge files into the site directory, where local users can redirect them: {why}"
                ),
            ),
            Self::NotServed(why) => (
                WarningCode::ChallengeNotServed,
                format!(
                    "⚠ Renewals of the certificate of '{site_name}' may fail, as Nginx does not serve the challenge files in '{ACME_CHALLENGE_ROOT}': {why}"
                ),
            ),
        }
    }
}

/// Checks the acme.sh registrations of a site just spawned (acme.sh renews one per
/// type of key), and moves the challenge files out of the site for each that still
/// has the site directory. Prints and records a warning for each that cannot be.
///
/// Must come last: nothing takes the change back but the rollback of a panic.
///
/// # Arguments
///
/// * `config` - The site. Nginx was told to load its config.
pub(super) fn settle_renewals(config: &NginxConfig) {
    let site_name = &config.site_name;
    let warn = |conf: Option<&Path>, concern: Concern| {
        let (code, text) = concern.warning(site_name);
        diag::warn(code, conf, &text);
    };
    let registrations = match registrations(site_name) {
        Ok(registrations) => registrations,
        Err(e) => return warn(None, Concern::Exposed(e)),
    };
    // Nginx is asked at most once: the answer is the same for all.
    let served = LazyCell::new(|| check_outside_directory(site_name));
    let mut moved = false;
    // None: acme.sh renews nothing.
    for conf in registrations.iter().map(|registration| registration.conf()) {
        match settle(&conf, &config.root, || (*served).clone()) {
            Ok(changed) => moved |= changed,
            Err(concern) => warn(Some(&conf), concern),
        }
    }
    if moved {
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
/// * `probe` - Checks that Nginx serves [`ACME_CHALLENGE_ROOT`] for the site.
///
/// # Returns
///
/// Whether the registration was changed.
///
/// # Errors
///
/// The [`Concern`]; the registration is as before.
fn settle(
    conf: &Path,
    site_root: &str,
    probe: impl FnOnce() -> Result<(), String>,
) -> Result<bool, Concern> {
    let text = fs::read(conf)
        .map_err(|e| Concern::Exposed(format!("'{}' cannot be read: {e}", conf.display())))?;
    let text = String::from_utf8_lossy(&text);
    match acme_conf::webroot(&text) {
        Some(ACME_CHALLENGE_ROOT) => probe().map(|()| false).map_err(Concern::NotServed),
        Some(webroot) if webroot.trim_end_matches('/') == site_root => check_single_name(&text)
            .and_then(|()| probe())
            .and_then(|()| move_out(conf, webroot))
            .map(|()| true)
            .map_err(Concern::Exposed),
        _ => Ok(false),
    }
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

/// Asks the running Nginx for a file in [`ACME_CHALLENGE_ROOT`], as the CA would.
///
/// # Errors
///
/// The directory cannot be used, or its files are not served.
fn check_outside_directory(site_name: &str) -> Result<(), String> {
    let dir = ensure_challenge_dir().map_err(|e| e.to_string())?;
    let target = Target {
        name: site_name,
        scheme: Scheme::Http,
        address: IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    check_challenge_served(&dir, &target, CHALLENGE_LIVE_TIMEOUT).map_err(|e| e.to_string())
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
    fn no_probe() -> Result<(), String> {
        panic!("asked Nginx")
    }

    #[test]
    fn a_registration_with_the_site_directory_moves_once_that_is_served() {
        for webroot in [SITE.to_string(), format!("{SITE}/")] {
            let dir = TempDir::new().unwrap();
            let (path, before) = conf(&dir, &webroot, "no");
            let probe = || {
                assert_eq!(
                    fs::read_to_string(&path).unwrap(),
                    before,
                    "moved too early"
                );
                Ok(())
            };
            assert_eq!(settle(&path, SITE, probe), Ok(true));
            let expected = before.replace(&webroot, ACME_CHALLENGE_ROOT);
            assert_eq!(fs::read_to_string(&path).unwrap(), expected);
        }
    }

    #[test]
    fn it_stays_if_the_directory_outside_is_not_served() {
        let dir = TempDir::new().unwrap();
        let (path, before) = conf(&dir, SITE, "no");
        let refused = settle(&path, SITE, || Err("404".into()));
        assert_eq!(refused, Err(Concern::Exposed("404".into())));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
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
        let Err(Concern::Exposed(why)) = settle(&path, SITE, || Ok(())) else {
            panic!("moved")
        };
        assert!(why.contains("cannot be changed"), "{why}");
        assert_eq!(fs::read_to_string(&moved).unwrap(), before);

        fs::remove_file(&path).unwrap();
        let unreadable = settle(&path, SITE, no_probe);
        assert!(matches!(unreadable, Err(Concern::Exposed(_))));
    }

    #[test]
    fn a_registration_outside_the_site_is_only_checked() {
        let dir = TempDir::new().unwrap();
        // Other names do not matter: nothing is changed.
        let (path, before) = conf(&dir, ACME_CHALLENGE_ROOT, "www.a.test");
        assert_eq!(settle(&path, SITE, || Ok(())), Ok(false));
        let refused = settle(&path, SITE, || Err("404".into()));
        assert_eq!(refused, Err(Concern::NotServed("404".into())));
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn somebody_elses_webroot_is_left_alone() {
        for webroot in ["/srv/x", "dns_cf", "", "/var/www/html/a.test,/srv/x"] {
            let dir = TempDir::new().unwrap();
            let (path, before) = conf(&dir, webroot, "no");
            assert_eq!(settle(&path, SITE, no_probe), Ok(false), "{webroot}");
            assert_eq!(fs::read_to_string(&path).unwrap(), before);
        }
    }

    #[test]
    fn each_concern_has_its_code_and_names_the_site() {
        let exposed = Concern::Exposed("why".into()).warning("a.test");
        let not_served = Concern::NotServed("why".into()).warning("a.test");
        assert_eq!(exposed.0, WarningCode::ChallengeDirExposed);
        assert_eq!(not_served.0, WarningCode::ChallengeNotServed);
        for (_, text) in [exposed, not_served] {
            assert!(
                text.contains("'a.test'") && text.ends_with(": why"),
                "{text}"
            );
        }
    }
}
