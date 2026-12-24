//! What the registrations of a site in acme.sh ask of `migrate-acme`.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use crate::cli::renewal::{OTHER_FORM, Webroot};
use crate::utils::acme_conf;
use crate::utils::untrusted::inline;
use crate::utils::validators::validate_site_name;

/// The registrations of a site: acme.sh renews one per type of key.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Registered {
    /// Those with the site directory: the domain conf, and the webroot as it is there.
    pub(super) to_move: Vec<(PathBuf, String)>,
    /// Some have the directory outside the sites already.
    pub(super) outside: bool,
    /// All names of the certificates in these two groups: each must be served.
    pub(super) names: BTreeSet<String>,
    /// Why one that e2sp should move or check cannot be: lines for people.
    pub(super) stuck: Vec<String>,
    /// What was left alone, as it is somebody else's choice: lines for people.
    pub(super) left_alone: Vec<String>,
}

impl Registered {
    /// Reads the domain confs of a site.
    ///
    /// # Arguments
    ///
    /// * `confs` - Their paths.
    /// * `site_root` - The site directory.
    pub(super) fn read(confs: Vec<PathBuf>, site_root: &str) -> Self {
        let mut found = Self::default();
        for conf in confs {
            match fs::read(&conf) {
                Ok(text) => found.add(conf, &String::from_utf8_lossy(&text), site_root),
                Err(e) => {
                    let line = format!("'{}' cannot be read: {e}", conf.display());
                    found.stuck.push(line);
                }
            }
        }
        found
    }

    /// Whether none concerns e2sp.
    pub(super) fn is_empty(&self) -> bool {
        !self.outside && self.to_move.is_empty() && self.stuck.is_empty()
    }

    /// Whether acme.sh writes into the site, or may.
    pub(super) fn is_exposed(&self) -> bool {
        !self.to_move.is_empty() || !self.stuck.is_empty()
    }

    /// Sorts in the registration with this `text` (pure).
    fn add(&mut self, conf: PathBuf, text: &str, site_root: &str) {
        let file = conf.display();
        let webroot = match Webroot::of(text, site_root) {
            Webroot::Outside => None,
            Webroot::InSite(webroot) => Some(webroot),
            Webroot::InSiteOtherwise => {
                self.stuck.push(format!("'{file}': {OTHER_FORM}"));
                return;
            }
            Webroot::Missing => {
                let line = "acme.sh knows no way to prove the domain, so its renewals fail";
                self.left_alone.push(format!("'{file}': {line}"));
                return;
            }
            Webroot::Foreign(webroot) => {
                let webroot = inline(webroot);
                let line = format!("'{file}': acme.sh writes into '{webroot}', not into the site");
                self.left_alone.push(line);
                return;
            }
            // Nothing is written into a site.
            Webroot::NoDirectory => return,
        };
        match checked_names(text) {
            Ok(names) => self.names.extend(names),
            Err(why) => {
                self.stuck.push(format!("'{file}': {why}"));
                return;
            }
        }
        match webroot {
            Some(webroot) => self.to_move.push((conf, webroot.to_string())),
            None => self.outside = true,
        }
    }
}

/// The names of a certificate, if Nginx can be asked for all of them (pure).
///
/// # Errors
///
/// Why not, for people.
fn checked_names(conf: &str) -> Result<Vec<String>, String> {
    let names = acme_conf::names(conf).ok_or("the names of its certificate are not known")?;
    match names.iter().find(|name| !validate_site_name(name)) {
        Some(name) => Err(format!(
            "its certificate is also for '{}', which Nginx cannot be asked for",
            inline(name)
        )),
        None => Ok(names.into_iter().map(String::from).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::ACME_CHALLENGE_ROOT;
    use tempfile::TempDir;

    const SITE: &str = "/var/www/html/a.test";

    /// The registrations with these webroots and other names.
    fn registered(confs: &[(&str, &str)]) -> Registered {
        let mut found = Registered::default();
        for (webroot, alt) in confs {
            let text = format!("Le_Domain='a.test'\nLe_Alt='{alt}'\nLe_Webroot='{webroot}'\n");
            found.add("/acme/a.conf".into(), &text, SITE);
        }
        found
    }

    #[test]
    fn each_registration_is_moved_checked_or_left_alone() {
        let to_move = |webroot: &str| vec![("/acme/a.conf".into(), webroot.to_string())];
        let names = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        let slash = format!("{SITE}/");
        for (webroot, alt, expected) in [
            (
                &*slash,
                "no",
                Registered {
                    to_move: to_move(&slash),
                    names: names(&["a.test"]),
                    ..Registered::default()
                },
            ),
            (
                SITE,
                "www.a.test",
                Registered {
                    to_move: to_move(SITE),
                    names: names(&["a.test", "www.a.test"]),
                    ..Registered::default()
                },
            ),
            (
                ACME_CHALLENGE_ROOT,
                "no",
                Registered {
                    outside: true,
                    names: names(&["a.test"]),
                    ..Registered::default()
                },
            ),
            ("dns_cf", "*.a.test", Registered::default()),
        ] {
            assert_eq!(registered(&[(webroot, alt)]), expected, "{webroot}");
        }
        assert!(registered(&[("dns_cf", "no")]).is_empty());
        for webroot in ["", "/srv/x"] {
            let found = registered(&[(webroot, "no")]);
            assert!(found.is_empty() && !found.is_exposed());
            assert_eq!(found.left_alone.len(), 1, "{webroot}");
        }
        assert!(!registered(&[(ACME_CHALLENGE_ROOT, "no")]).is_exposed());
    }

    /// They are not moved, and nobody may take that for a success.
    #[test]
    fn what_cannot_be_moved_is_stuck() {
        for (webroot, alt, says) in [
            (&*format!("{SITE},{SITE}"), "no", "not written the way"),
            (SITE, "*.a.test", "'*.a.test'"),
            (ACME_CHALLENGE_ROOT, "*.a.test", "'*.a.test'"),
            (SITE, "it's", "names of its certificate are not known"),
        ] {
            let found = registered(&[(webroot, alt)]);
            assert!(found.stuck[0].contains(says), "{:?}", found.stuck);
            assert!(found.is_exposed() && !found.is_empty());
            assert!(found.to_move.is_empty() && !found.outside);
        }
    }

    #[test]
    fn two_registrations_are_judged_each_for_itself() {
        let list = format!("/srv/x,{SITE}");
        let found = registered(&[(SITE, "b.test"), (&list, "no"), (ACME_CHALLENGE_ROOT, "no")]);
        assert!(found.outside);
        assert_eq!((found.to_move.len(), found.stuck.len()), (1, 1));
        assert_eq!(found.names.len(), 2);
    }

    #[test]
    fn one_that_cannot_be_read_is_stuck() {
        let dir = TempDir::new().unwrap();
        let conf = dir.path().join("a.conf");
        let found = Registered::read(vec![conf.clone()], SITE);
        assert!(found.stuck[0].contains("cannot be read"));
        fs::write(
            &conf,
            format!("Le_Domain='a.test'\nLe_Webroot='{SITE}'\nX='\u{e9}'"),
        )
        .unwrap();
        let found = Registered::read(vec![conf.clone()], SITE);
        assert_eq!(found.to_move, [(conf, SITE.to_string())]);
    }
}
