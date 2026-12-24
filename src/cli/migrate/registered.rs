//! What the registrations of a site in acme.sh ask of `migrate-acme`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::cli::renewal::{OTHER_FORM, Webroot};
use crate::constants::SITES_PATH;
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
    /// One of [`Self::stuck`] has the directory outside the sites, so it exposes nothing.
    pub(super) stuck_outside: bool,
    /// Those that write into another directory below [`open_dir`]: lines for people.
    pub(super) misplaced: Vec<String>,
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
            match acme_conf::read(&conf) {
                Ok(text) => found.add(conf, &text, site_root),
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
        !self.outside && !self.is_exposed()
    }

    /// Whether acme.sh writes into the site or another open directory, or may.
    pub(super) fn is_exposed(&self) -> bool {
        !self.to_move.is_empty() || !self.stuck.is_empty() || !self.misplaced.is_empty()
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
            Webroot::Foreign(_) | Webroot::NoDirectory if writes_into_open_dir(text) => {
                self.misplaced
                    .push(misplaced(&file.to_string(), text, site_root));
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
                self.stuck_outside |= webroot.is_none();
                return;
            }
        }
        match webroot {
            Some(webroot) => self.to_move.push((conf, webroot.to_string())),
            None => self.outside = true,
        }
    }
}

/// `/var/www`: it and what is below it may be open to every local user.
pub(super) fn open_dir() -> &'static Path {
    let sites = Path::new(SITES_PATH);
    sites.parent().unwrap_or(sites)
}

/// Whether a domain conf names a webroot in [`open_dir`], in whatever form (pure).
pub(in crate::cli) fn writes_into_open_dir(conf: &str) -> bool {
    acme_conf::webroot_dirs(conf).any(|dir| Path::new(&dir).starts_with(open_dir()))
}

/// What to say about a registration of a site that writes into [`open_dir`], but not
/// into the site directory (pure). e2sp's config of the site serves only the latter, so
/// that is the way back. The directory is told as it is written: `x/../a.test` may be
/// another one than `a.test`.
///
/// # Arguments
///
/// * `file` - Its domain conf.
/// * `text` - Content of that.
/// * `site_root` - The site directory.
fn misplaced(file: &str, text: &str, site_root: &str) -> String {
    let dirs: Vec<_> = acme_conf::webroot_dirs_as_written(text).collect();
    format!(
        "'{file}': acme.sh writes into '{}', which is not the site directory, but where local users can redirect it, too. If the certificate is for this site alone, set {} there, then run this again",
        inline(&dirs.join("', '")),
        acme_conf::webroot_line(site_root)
    )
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
    use std::fs;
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
        // Another spelling needs the same config, so it is no choice of somebody else.
        let found = registered(&[("/var/lib/e2sp/acme/", "no")]);
        assert_eq!(found, registered(&[(ACME_CHALLENGE_ROOT, "no")]));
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
            assert_eq!(found.stuck_outside, webroot == ACME_CHALLENGE_ROOT);
        }
    }

    /// Local users can redirect what acme.sh writes there as well.
    #[test]
    fn another_open_directory_is_no_choice_of_somebody_else() {
        for webroot in [
            "/var/www/html",
            "/var/www",
            "/var/www/html/b.test",
            "/var/www/html/b.test,/srv",
            "/srv/../var/www/x",
            "/var//www/x",
        ] {
            let found = registered(&[(webroot, "no")]);
            assert_eq!(found.misplaced.len(), 1, "{webroot}");
            assert!(found.is_exposed() && !found.is_empty());
            assert!(found.left_alone.is_empty() && found.to_move.is_empty());
            let set = format!("set Le_Webroot='{SITE}'");
            assert!(found.misplaced[0].contains(&set), "{:?}", found.misplaced);
        }
        // As it is written, or the message would say to set what is there already.
        let elsewhere = "/var/www/html/x/../a.test";
        let found = registered(&[(elsewhere, "no")]);
        let told = &found.misplaced[0];
        assert!(
            told.contains("writes into '/var/www/html/x/../a.test', which is not"),
            "{told}"
        );
        let found = registered(&[("/var/www/\u{1b}[31m", "no")]);
        assert!(
            !found.misplaced[0].contains('\u{1b}'),
            "{:?}",
            found.misplaced
        );
        for webroot in ["/var/www2", "/srv/var/www", "dns_cf"] {
            assert!(registered(&[(webroot, "no")]).is_empty(), "{webroot}");
        }
        let spelled = "/var/www//html/./a.test/";
        let found = registered(&[(spelled, "no")]);
        assert_eq!(found.to_move, [("/acme/a.conf".into(), spelled.into())]);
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
