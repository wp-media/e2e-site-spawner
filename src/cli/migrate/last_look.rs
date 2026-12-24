//! The end of a run: what is still exposed. Reads files only, and changes nothing.
//!
//! - **Again:** acme.sh has no lock. If its cron renews a site at the moment in which
//!   e2sp changes its record, it writes its old line back. So all records are read once
//!   more. For a site that others followed, that is some time later; for the last or only
//!   one it is right away. An old line that comes back after that is not seen: renewals
//!   work, but write into the site directory again, until the next run finds it.
//! - **Foreign:** a certificate that acme.sh renews for a domain that is no site of e2sp,
//!   e.g. of a hand-written config, can write into the same open directories. e2sp does
//!   not know what serves it, so it only tells.

use std::io;
use std::path::{Path, PathBuf};

use super::registered::Registered;
use crate::cli::outcome::{ErrorCode, MigrationReport, SiteState, StepStatus, WarningCode};
use crate::utils::acme_conf::{self, open_dir, writes_into_open_dir};
use crate::utils::acme_dir::{AcmeDir, registered_domains};
use crate::utils::diag::{self, error_line, take_error_lines};

/// Reads the registrations of every site that ended well once more. One that has the
/// site directory again makes its site a failure.
///
/// # Arguments
///
/// * `ended` - How the sites ended.
/// * `cert_home` - acme.sh's certificate home.
/// * `root_of` - The directory of a site.
pub(super) fn read_again(
    ended: &mut [(MigrationReport, SiteState)],
    cert_home: &Path,
    root_of: impl Fn(&str) -> String,
) {
    let is_good = |status| matches!(status, StepStatus::Changed | StepStatus::Unchanged);
    for (report, _) in ended.iter_mut().filter(|(r, _)| is_good(r.status)) {
        let dirs = AcmeDir::both(cert_home, &report.site);
        let registered = dirs.iter().filter(|dir| dir.is_registered());
        let confs = registered.map(AcmeDir::conf).collect();
        let found = Registered::read(confs, &root_of(&report.site));
        if !found.is_exposed() {
            continue;
        }
        take_error_lines();
        for line in exposed_again(&report.site, &found) {
            error_line(&line);
        }
        let text = take_error_lines().join("\n");
        report.fail(ErrorCode::ChallengeDirExposed, &text);
        report.needs_repeat = found.stuck.is_empty() && found.misplaced.is_empty();
    }
}

/// Marks each site that nginx did not serve because its certificate is also for a site
/// that this run has moved only later: a repeat is all it needs. Not if the certificate
/// is for a site that failed, too: that one needs a person first. Call it after
/// [`read_again`], whose arguments it takes.
pub(super) fn note_waiting(
    ended: &mut [(MigrationReport, SiteState)],
    cert_home: &Path,
    root_of: impl Fn(&str) -> String,
) {
    for at in 0..ended.len() {
        let site = &ended[at].0;
        if site.code != Some(ErrorCode::ChallengeNotServed) {
            continue;
        }
        let dirs = AcmeDir::both(cert_home, &site.site);
        let registered = dirs.iter().filter(|dir| dir.is_registered());
        let confs = registered.map(AcmeDir::conf).collect();
        let names = Registered::read(confs, &root_of(&site.site)).names;
        let any = |sites: &[(MigrationReport, SiteState)], status| {
            let mut sites = sites.iter().map(|(other, _)| other);
            sites.any(|other| other.status == status && names.contains(&other.site))
        };
        let (earlier, later) = (&ended[..at], &ended[at + 1..]);
        let is_blocked = any(earlier, StepStatus::Failed) || any(later, StepStatus::Failed);
        let needs_repeat = any(later, StepStatus::Changed) && !is_blocked;
        ended[at].0.needs_repeat = needs_repeat;
    }
}

/// What to say about registrations that were in order before (pure).
fn exposed_again(site: &str, found: &Registered) -> Vec<String> {
    let back = found.to_move.iter().map(|(conf, _)| {
        format!(
            "✗ Site '{site}': '{}' names the site directory again: acme.sh must have renewed the certificate at the same moment and written back what it had read before. Run this again.",
            conf.display()
        )
    });
    let stuck = found.stuck.iter().chain(&found.misplaced);
    let stuck = stuck.map(|why| format!("✗ Site '{site}': {why}. It was in order before."));
    back.chain(stuck).collect()
}

/// Warns about each registration in acme.sh that writes below `/var/www` for a domain
/// that is none of `sites`.
///
/// # Arguments
///
/// * `cert_home` - acme.sh's certificate home.
/// * `sites` - Every site that e2sp manages.
pub(super) fn warn_about_foreign(cert_home: &Path, sites: &[&str]) {
    let open_dir = open_dir().display();
    let warn = |conf: &Path, text: String| {
        diag::warn(WarningCode::ChallengeDirExposed, Some(conf), &text);
    };
    let Found {
        foreign,
        unreadable,
    } = foreign_confs(cert_home, sites);
    for Foreign { domain, conf } in foreign {
        let text = format!(
            "⚠ '{domain}' is no site that e2sp manages, but acme.sh writes the challenge files for its certificate below '{open_dir}', where local users may redirect them ('{}'). e2sp leaves it as it is: give it a webroot that only root can change.",
            conf.display()
        );
        warn(&conf, text);
    }
    for (path, e) in unreadable {
        let text = format!(
            "⚠ e2sp could not check whether acme.sh writes into '{open_dir}' for other domains: '{}' cannot be read: {e}",
            path.display()
        );
        warn(&path, text);
    }
}

/// A registration of a domain that is no site of e2sp.
#[derive(Debug, PartialEq, Eq)]
struct Foreign {
    /// The domain.
    domain: String,
    /// Its domain conf.
    conf: PathBuf,
}

/// What [`warn_about_foreign`] is about, each sorted.
#[derive(Debug, Default)]
struct Found {
    /// The registrations that write below `/var/www`.
    foreign: Vec<Foreign>,
    /// The domain confs, or the home, that cannot be read, and why. One hides nothing of
    /// the others.
    unreadable: Vec<(PathBuf, io::Error)>,
}

/// Looks through acme.sh's certificate home. For the arguments see
/// [`warn_about_foreign`].
fn foreign_confs(cert_home: &Path, sites: &[&str]) -> Found {
    let mut found = Found::default();
    let dirs = registered_domains(cert_home).unwrap_or_else(|e| {
        found.unreadable.push((cert_home.to_path_buf(), e));
        Vec::new()
    });
    let is_foreign = |dir: &AcmeDir| !sites.contains(&dir.site_name.as_str());
    for dir in dirs.into_iter().filter(is_foreign) {
        let conf = dir.conf();
        match acme_conf::read(&conf) {
            Err(e) => found.unreadable.push((conf, e)),
            Ok(text) if writes_into_open_dir(&text) => {
                let domain = dir.site_name;
                found.foreign.push(Foreign { domain, conf });
            }
            Ok(_) => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{ACME_CHALLENGE_ROOT, SITES_PATH};
    use crate::utils::diag::take;
    use std::fs;
    use tempfile::TempDir;

    /// A certificate home with these domain confs: directory, domain, webroot line.
    fn home(confs: &[(&str, &str, &str)]) -> TempDir {
        let home = TempDir::new().unwrap();
        for (dir, domain, line) in confs {
            let dir = home.path().join(dir);
            fs::create_dir_all(&dir).unwrap();
            let text = format!("Le_Domain='{domain}'\n{line}\n");
            fs::write(dir.join(format!("{domain}.conf")), text).unwrap();
        }
        home
    }

    /// The line for a webroot.
    fn webroot(webroot: &str) -> String {
        acme_conf::webroot_line(webroot)
    }

    /// The directory of a site.
    fn root_of(site: &str) -> String {
        format!("{SITES_PATH}/{site}")
    }

    /// A site that ended like this.
    fn ended(site: &str, status: StepStatus, state: SiteState) -> (MigrationReport, SiteState) {
        (MigrationReport::new(site, status, None, "before"), state)
    }

    #[test]
    fn a_line_that_acme_sh_has_written_back_fails_the_site() {
        use SiteState::{Partial, Unchanged};
        let outside = webroot(ACME_CHALLENGE_ROOT);
        let inside = |site| webroot(&root_of(site));
        let list = format!("Le_Webroot='/srv,{}'", root_of("c.test"));
        let home = home(&[
            ("a.test_ecc", "a.test", &outside),
            // One of two.
            ("b.test", "b.test", &outside),
            ("b.test_ecc", "b.test", &inside("b.test")),
            ("c.test_ecc", "c.test", &list),
            ("d.test_ecc", "d.test", &inside("d.test")),
            ("e.test_ecc", "e.test", &inside("e.test")),
        ]);
        let failed = MigrationReport::new("d.test", StepStatus::Failed, None, "why");
        let skipped = MigrationReport::new("e.test", StepStatus::Skipped, None, "why");
        let mut sites = vec![
            ended("a.test", StepStatus::Changed, Partial),
            ended("b.test", StepStatus::Changed, Partial),
            ended("c.test", StepStatus::Unchanged, Unchanged),
            (failed, Unchanged),
            (skipped, Unchanged),
            // It has no registration.
            ended("f.test", StepStatus::Unchanged, Unchanged),
        ];
        read_again(&mut sites, home.path(), root_of);
        let exposed = Some(ErrorCode::ChallengeDirExposed);
        let results: Vec<_> = sites.iter().map(|(r, _)| (r.status, r.code)).collect();
        use StepStatus::{Changed, Failed, Skipped, Unchanged as Same};
        let expected = [
            (Changed, None),
            (Failed, exposed),
            (Failed, exposed),
            (Failed, None),
            (Skipped, None),
            (Same, None),
        ];
        assert_eq!(results, expected);
        // Only `b.test`: a person must change the line of `c.test`.
        let repeats = sites.iter().filter(|(r, _)| r.needs_repeat);
        let repeats: Vec<_> = repeats.map(|(r, _)| &*r.site).collect();
        assert_eq!(repeats, ["b.test"]);
        let states: Vec<_> = sites.iter().map(|(_, state)| *state).collect();
        assert_eq!(states[..3], [Partial, Partial, Unchanged]);
        // What was said before stays.
        let document = serde_json::to_string(&sites[1].0).unwrap();
        assert!(document.contains("\"before\""), "{document}");
        assert!(document.contains("Run this again"), "{document}");
    }

    /// The other site was moved after it: only then a repeat finds something new.
    #[test]
    fn a_site_that_waited_for_a_later_one_needs_a_repeat() {
        let two = format!("{}\nLe_Alt='b.test'", webroot(&root_of("a.test")));
        let one = webroot(&root_of("a.test"));
        let not_served = Some(ErrorCode::ChallengeNotServed);
        for (conf, code, order, status, expected) in [
            (
                &two,
                not_served,
                ["a.test", "b.test"],
                StepStatus::Changed,
                true,
            ),
            (
                &two,
                not_served,
                ["b.test", "a.test"],
                StepStatus::Changed,
                false,
            ),
            (
                &two,
                not_served,
                ["a.test", "b.test"],
                StepStatus::Unchanged,
                false,
            ),
            (
                &two,
                Some(ErrorCode::NginxConfigFailed),
                ["a.test", "b.test"],
                StepStatus::Changed,
                false,
            ),
            (
                &one,
                not_served,
                ["a.test", "b.test"],
                StepStatus::Changed,
                false,
            ),
        ] {
            let home = home(&[("a.test_ecc", "a.test", conf)]);
            let mut sites = order.map(|site| match site {
                "a.test" => (
                    MigrationReport::new(site, StepStatus::Failed, code, "why"),
                    SiteState::RolledBack,
                ),
                _ => ended(site, status, SiteState::Partial),
            });
            note_waiting(&mut sites, home.path(), root_of);
            for (report, _) in &sites {
                let is_waiting = expected && report.site == "a.test";
                assert_eq!(report.needs_repeat, is_waiting, "{order:?} {status:?}");
            }
        }
    }

    /// As long as one of the others needs a person, a repeat ends in the same way.
    #[test]
    fn a_site_that_also_waits_for_a_failed_one_needs_more_than_a_repeat() {
        use StepStatus::{Changed, Failed, Unchanged};
        let line = webroot(&root_of("b.test"));
        let three = format!("{line}\nLe_Alt='a.test,c.test'");
        let home = home(&[("b.test_ecc", "b.test", &three)]);
        for (a, c, expected) in [
            (Unchanged, Changed, true),
            (Changed, Changed, true),
            (Failed, Changed, false),
            (Changed, Failed, false),
        ] {
            let not_served = Some(ErrorCode::ChallengeNotServed);
            let waits = MigrationReport::new("b.test", Failed, not_served, "why");
            let mut sites = [
                ended("a.test", a, SiteState::Unchanged),
                (waits, SiteState::RolledBack),
                ended("c.test", c, SiteState::Unchanged),
                // Not a name of the certificate.
                ended("d.test", Failed, SiteState::Unchanged),
            ];
            note_waiting(&mut sites, home.path(), root_of);
            assert_eq!(sites[1].0.needs_repeat, expected, "{a:?} {c:?}");
        }
    }

    #[test]
    fn a_registration_of_somebody_else_in_an_open_directory_is_found() {
        let home = home(&[
            ("a.test_ecc", "a.test", &webroot("/var/www/html/a.test")),
            ("b.test_ecc", "b.test", &webroot("/var/www/html/b.test")),
            ("b.test", "b.test", &webroot("/var/www")),
            ("c.test", "c.test", "export Le_Webroot=\"/srv,/var/www/c\""),
            ("d.test", "d.test", &webroot("/var/www2")),
            ("e.test", "e.test", &webroot(ACME_CHALLENGE_ROOT)),
            ("f.test", "f.test", &webroot("dns_cf")),
            ("g.test", "g.test", "# Le_Webroot='/var/www/g'"),
        ]);
        // Not registered any more, and things that are no domains.
        let removed = home.path().join("h.test_ecc");
        fs::create_dir(&removed).unwrap();
        fs::write(
            removed.join("h.test.conf.removed"),
            webroot("/var/www/html/h"),
        )
        .unwrap();
        fs::write(home.path().join("account.conf"), "Le_Webroot='/var/www'").unwrap();
        fs::create_dir(home.path().join("ca")).unwrap();

        let foreign = |dir: &str, domain: &str| Foreign {
            domain: domain.into(),
            conf: home.path().join(dir).join(format!("{domain}.conf")),
        };
        let expected = [
            foreign("b.test", "b.test"),
            foreign("b.test_ecc", "b.test"),
            foreign("c.test", "c.test"),
        ];
        let found = foreign_confs(home.path(), &["a.test"]);
        assert_eq!(found.foreign, expected);
        assert!(found.unreadable.is_empty());

        take();
        warn_about_foreign(home.path(), &["a.test"]);
        assert_eq!(take().len(), 3);
        warn_about_foreign(&home.path().join("none"), &[]);
        let unknown = format!("{:?}", take());
        assert!(unknown.contains("could not check"), "{unknown}");
    }

    /// The others are told all the same.
    #[test]
    fn a_record_that_cannot_be_read_hides_no_other() {
        let open = webroot("/var/www");
        let home = home(&[
            ("a.test", "a.test", &open),
            ("b.test", "b.test", ""),
            ("c.test", "c.test", &open),
            ("d.test", "d.test", ""),
        ]);
        // A regular file that nobody can read from its start, not even root.
        for domain in ["b.test", "d.test"] {
            let conf = home.path().join(domain).join(format!("{domain}.conf"));
            fs::remove_file(&conf).unwrap();
            std::os::unix::fs::symlink("/proc/self/mem", conf).unwrap();
        }
        // Nor is one read that acme.sh cannot have written.
        let big = home.path().join("e.test");
        fs::create_dir(&big).unwrap();
        let big = fs::File::create(big.join("e.test.conf")).unwrap();
        big.set_len(2 * 1024 * 1024).unwrap();
        take();
        warn_about_foreign(home.path(), &[]);
        let told: Vec<_> = take()
            .iter()
            .map(|warning| format!("{warning:?}"))
            .collect();
        for (text, expected) in told.iter().zip([
            "'a.test' is no site",
            "'c.test' is no site",
            "b.test.conf' cannot be read",
            "d.test.conf' cannot be read",
            "e.test.conf' cannot be read: it is larger",
        ]) {
            assert!(text.contains(expected), "{text}");
        }
        assert_eq!(told.len(), 5);
        // Each has the path of its own record.
        for (text, domain) in told
            .iter()
            .zip(["a.test", "c.test", "b.test", "d.test", "e.test"])
        {
            let conf = home.path().join(domain).join(format!("{domain}.conf"));
            let path = format!("path: Some({:?})", conf.display().to_string());
            assert!(text.contains(&path), "{text}");
        }
    }
}
