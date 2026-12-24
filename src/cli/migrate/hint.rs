//! Other commands say that a site needs `migrate-acme`, so that nobody overlooks it:
//! `update --ssl` on a site whose config is not the current one, and `activate`.
//!
//! Only a hint. It reads small files that belong to root, asks neither acme.sh nor
//! Nginx, and ends in a warning or in nothing: no command fails, waits or refuses a site
//! because of it. So it can miss a registration
//! ([`crate::utils::ssl::registrations_on_disk`]), and a rule for all sites in another
//! file of Nginx that is in the way of the CA; `migrate-acme` itself does not.

use std::fs;
use std::path::{Path, PathBuf};

use super::registered::Registered;
use crate::cli::outcome::WarningCode;
use crate::cli::update::challenge::with_new_locations;
use crate::constants::ACME_CHALLENGE_ROOT;
use crate::nginx::challenge_proof::prove_challenges_served;
use crate::nginx::config::NginxConfig;
use crate::utils::acme_dir::AcmeDir;
use crate::utils::diag;
use crate::utils::ssl::registrations_on_disk;

/// Whether the text of the config is asked for a proof that renewals work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doubt {
    /// Whatever the text is: nobody has asked Nginx since the site was deactivated.
    Always,
    /// Only if e2sp's lines in it are those of an older version. An edited one may well
    /// work, and `migrate-acme` has asked Nginx when it moved the site.
    IfOld,
}

/// For `activate`, once the site is active: warns about each registration that writes
/// into an open directory, or whose renewals the config does not prove to work.
///
/// # Arguments
///
/// * `config` - The site.
pub(in crate::cli) fn warn_after_activation(config: &NginxConfig) {
    warn(config, Doubt::Always);
}

/// For `update --ssl` on a site that has HTTPS, if its config is older or edited, so that
/// the command itself moves nothing.
///
/// # Arguments
///
/// * `config` - The site.
pub(in crate::cli) fn warn_if_left_to_migration(config: &NginxConfig) {
    warn(config, Doubt::IfOld);
}

/// Prints and records the warnings.
fn warn(config: &NginxConfig, doubt: Doubt) {
    let registrations = registrations_on_disk(&config.site_name);
    let confs = registrations.iter().map(AcmeDir::conf);
    for (code, conf, text) in warnings(config, doubt, confs) {
        diag::warn(code, Some(&conf), &text);
    }
}

/// What is wrong, at most one warning per registration. Reads the files.
///
/// # Arguments
///
/// * `config`, `doubt` - See [`warn`].
/// * `confs` - The domain confs of the site in acme.sh.
fn warnings(
    config: &NginxConfig,
    doubt: Doubt,
    confs: impl IntoIterator<Item = PathBuf>,
) -> Vec<(WarningCode, PathBuf, String)> {
    let mut found = Vec::new();
    for conf in confs {
        let registered = Registered::read(vec![conf.clone()], &config.root);
        let why = if registered.stuck_outside {
            let text = not_known(&config.site_name, &registered.stuck);
            Some((WarningCode::ChallengeNotServed, text))
        } else if registered.is_exposed() {
            let text = exposed(&config.site_name, &conf, &registered);
            Some((WarningCode::ChallengeDirExposed, text))
        } else if registered.outside {
            let text = not_proven(config, &conf, &registered, doubt);
            text.map(|text| (WarningCode::ChallengeNotServed, text))
        } else {
            None // Somebody else's setup, e.g. a DNS API.
        };
        found.extend(why.map(|(code, text)| (code, conf, text)));
    }
    found
}

/// The text about a registration that writes into an open directory, or may (pure).
fn exposed(site: &str, conf: &Path, registered: &Registered) -> String {
    if !registered.misplaced.is_empty() {
        return misplaced(site, Some(conf));
    }
    let (writes, way_out) = if registered.stuck.is_empty() {
        ("writes", "To end that")
    } else {
        ("may write", CANNOT_CHANGE)
    };
    exposed_text(site, Some(conf), writes, way_out)
}

/// Why `migrate-acme` is named although it fails for the site: it says what to do.
const CANNOT_CHANGE: &str = "e2sp cannot change that by itself. To see what to do";

/// The text about a registration that writes into another open directory than that of the
/// site (pure). `--ssl` uses it, too (`cli::renewal`).
///
/// # Arguments
///
/// * `site` - The site.
/// * `conf` - The domain conf, if known.
pub(in crate::cli) fn misplaced(site: &str, conf: Option<&Path>) -> String {
    exposed_text(site, conf, "writes", CANNOT_CHANGE)
}

/// The text of [`exposed`] and [`misplaced`] (pure).
fn exposed_text(site: &str, conf: Option<&Path>, writes: &str, way_out: &str) -> String {
    let conf = conf.map_or(String::new(), |conf| format!(" ('{}')", conf.display()));
    format!(
        "⚠ At every renewal of the certificate of '{site}' acme.sh {writes} into a directory where local users can redirect it{conf}. {way_out}, run: sudo e2sp migrate-acme {site}"
    )
}

/// The text about a registration that writes outside the sites, but has a name that
/// Nginx cannot be asked for, e.g. `*.a.test` (pure).
///
/// # Arguments
///
/// * `site` - The site.
/// * `why` - [`Registered::stuck`].
fn not_known(site: &str, why: &[String]) -> String {
    format!(
        "⚠ Renewals of the certificate of '{site}' may fail: {}. e2sp cannot change that. To check it again, run: sudo e2sp migrate-acme {site}",
        why.join("; ")
    )
}

/// The text about a registration that writes outside the sites, while the site's config
/// does not prove that Nginx serves that.
///
/// # Returns
///
/// `None` if it does, or if `doubt` does not ask, or the config cannot be read.
fn not_proven(
    config: &NginxConfig,
    conf: &Path,
    registered: &Registered,
    doubt: Doubt,
) -> Option<String> {
    let text = fs::read_to_string(&config.nginx_config_file_path).ok()?;
    let is_old = with_new_locations(&text, &config.root).is_some_and(|new| new != text);
    let why = match doubt {
        _ if is_old => "it has the lines of an older e2sp".to_string(),
        Doubt::IfOld => return None,
        Doubt::Always => {
            let names = registered.names.iter().map(String::as_str);
            let proof = prove_challenges_served(&text, &config.root, names);
            proof.err()?.to_string()
        }
    };
    let site = &config.site_name;
    let certificate = format!("the certificate of '{site}' ('{}')", conf.display());
    let doubt = if is_old {
        format!("Renewals of {certificate} may fail")
    } else {
        format!("e2sp cannot tell whether renewals of {certificate} work")
    };
    Some(format!(
        "⚠ {doubt}: acme.sh puts the challenge files into '{ACME_CHALLENGE_ROOT}', and the site's Nginx config does not prove that they are served from there: {why}. To check and repair that, run: sudo e2sp migrate-acme {site}"
    ))
}

#[cfg(test)]
mod tests {
    use super::super::site::tests::{ROOT, old_config};
    use super::*;
    use crate::nginx::config::NginxProtocol;
    use WarningCode::{ChallengeDirExposed, ChallengeNotServed};
    use tempfile::TempDir;

    /// A site with this config, and one registration per `(webroot, other names)`.
    fn site(text: &str, registrations: &[(&str, &str)]) -> (TempDir, NginxConfig, Vec<PathBuf>) {
        let dir = TempDir::new().unwrap();
        let conf_d = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("a.test".into(), "/var/www/html".into(), conf_d, true);
        fs::write(&config.nginx_config_file_path, text).unwrap();
        let mut confs = Vec::new();
        for (i, (webroot, alt)) in registrations.iter().enumerate() {
            let conf = dir.path().join(format!("acme-{i}"));
            let text = format!("Le_Domain='a.test'\nLe_Alt='{alt}'\nLe_Webroot='{webroot}'\n");
            fs::write(&conf, text).unwrap();
            confs.push(conf);
        }
        (dir, config, confs)
    }

    /// The config that this version writes.
    fn new_config() -> String {
        let site = NginxConfig::new("a.test".into(), "/var/www/html".into(), "/x".into(), true);
        let [http, https] =
            [NginxProtocol::Http, NginxProtocol::Https].map(|p| site.generate_config(p));
        format!("{http}\n{https}")
    }

    /// The codes of the warnings.
    fn codes(text: &str, doubt: Doubt, registrations: &[(&str, &str)]) -> Vec<WarningCode> {
        let (_dir, config, confs) = site(text, registrations);
        let found = warnings(&config, doubt, confs.clone());
        for (_, conf, text) in &found {
            assert!(confs.contains(conf));
            assert!(
                text.ends_with("run: sudo e2sp migrate-acme a.test"),
                "{text}"
            );
            assert!(text.contains(conf.to_str().unwrap()), "{text}");
        }
        found.into_iter().map(|(code, ..)| code).collect()
    }

    #[test]
    fn a_registration_in_an_open_directory_is_told_whatever_the_config_is() {
        let list = format!("/srv,{ROOT}");
        for doubt in [Doubt::Always, Doubt::IfOld] {
            for config in [old_config(), new_config(), String::new()] {
                for webroot in [ROOT, "/var/www/html", &list] {
                    let found = codes(&config, doubt, &[(webroot, "no")]);
                    assert_eq!(found, [ChallengeDirExposed], "{webroot}");
                }
            }
        }
    }

    #[test]
    fn a_registration_outside_is_told_only_without_a_proof() {
        use Doubt::{Always, IfOld};
        let outside = [(ACME_CHALLENGE_ROOT, "no")];
        let edited = new_config().replacen("root /var/lib/e2sp/acme;", "root /srv;", 1);
        for (config, doubt, expected) in [
            (new_config(), Always, &[][..]),
            (new_config(), IfOld, &[]),
            (old_config(), Always, &[ChallengeNotServed]),
            (old_config(), IfOld, &[ChallengeNotServed]),
            (edited.clone(), Always, &[ChallengeNotServed]),
            (edited, IfOld, &[]),
        ] {
            assert_eq!(codes(&config, doubt, &outside), expected, "{doubt:?}");
        }
        // Every name of the certificate counts.
        let two = [(ACME_CHALLENGE_ROOT, "b.test")];
        assert_eq!(codes(&new_config(), Always, &two), [ChallengeNotServed]);
    }

    #[test]
    fn each_registration_is_told_for_itself_and_that_of_somebody_else_never() {
        let two = [(ROOT, "no"), (ACME_CHALLENGE_ROOT, "no")];
        let both = [ChallengeDirExposed, ChallengeNotServed];
        assert_eq!(codes(&old_config(), Doubt::Always, &two), both);
        for webroot in ["dns_cf", "/srv/x", ""] {
            let found = codes(&old_config(), Doubt::Always, &[(webroot, "no")]);
            assert_eq!(found, [], "{webroot}");
        }
        assert_eq!(codes(&old_config(), Doubt::Always, &[]), []);
    }

    /// A registration in a form that e2sp cannot change may be harmless, and running
    /// the command does not end it.
    #[test]
    fn the_text_says_no_more_than_is_known() {
        let edited = new_config().replacen("root /var/lib/e2sp/acme;", "root /srv;", 1);
        for (config, webroot, alt, says) in [
            (new_config(), ROOT, "no", " writes into"),
            (new_config(), ROOT, "no", ". To end that, run"),
            (new_config(), ROOT, "*.a.test", " may write into"),
            (new_config(), ROOT, "*.a.test", "cannot change that"),
            (new_config(), "/var/www/html", "no", " writes into"),
            (new_config(), "/var/www/html", "no", "cannot change that"),
            (
                old_config(),
                ACME_CHALLENGE_ROOT,
                "no",
                "lines of an older e2sp",
            ),
            (edited, ACME_CHALLENGE_ROOT, "no", "edited by hand"),
        ] {
            let (_dir, config, confs) = site(&config, &[(webroot, alt)]);
            let found = warnings(&config, Doubt::Always, confs);
            assert!(found[0].2.contains(says), "{found:?}");
        }
    }

    /// A line that is not known to be harmless is no proof that renewals fail.
    #[test]
    fn a_config_that_proves_nothing_is_not_said_to_fail() {
        let new = new_config();
        for (line, why) in [
            ("deny all;", "in spite of this line: `deny all`"),
            (
                "include /etc/x.conf;",
                "what this line adds: `include /etc/x.conf`",
            ),
            ("return 301 https://b.test/;", "sends the CA: `return"),
        ] {
            let config = new.replacen("   index ", &format!("   {line}\n   index "), 1);
            assert_ne!(config, new);
            let (_dir, config, confs) = site(&config, &[(ACME_CHALLENGE_ROOT, "no")]);
            let [(code, _, text)] = &warnings(&config, Doubt::Always, confs.clone())[..] else {
                panic!("{line}")
            };
            assert_eq!(*code, ChallengeNotServed);
            assert!(text.contains("e2sp cannot tell whether renewals"), "{text}");
            assert!(text.contains(why) && !text.contains(" fail"), "{text}");
            // `update --ssl` leaves it to migrate-acme, which has asked Nginx.
            assert_eq!(warnings(&config, Doubt::IfOld, confs), []);
        }
    }

    /// With the lines that `migrate-acme` puts in; `nginx::challenge_proof` has every
    /// version of PHP.
    #[test]
    fn a_config_as_any_e2sp_has_written_it_gets_no_warning_once_it_is_moved() {
        let (old, new) = (old_config(), new_config());
        let https = |text: &str| text.find("######E2SP-HTTPS").unwrap();
        let (old_end, new_end) = (https(&old), https(&new));
        for written in [
            old.clone(),
            old[..old_end].to_string(),
            // `update --ssl` on an old site.
            format!("{}{}", &old[..old_end], &new[new_end..]),
            new[..new_end].to_string(),
            new.clone(),
        ] {
            let moved = with_new_locations(&written, ROOT).unwrap();
            for spelling in [ACME_CHALLENGE_ROOT, "/var/lib//e2sp/acme/"] {
                for doubt in [Doubt::Always, Doubt::IfOld] {
                    assert_eq!(codes(&moved, doubt, &[(spelling, "no")]), [], "{moved}");
                }
            }
        }
    }

    /// Nothing is exposed then, but nobody can tell whether renewals work.
    #[test]
    fn a_registration_outside_with_a_name_nobody_can_ask_for_is_in_doubt() {
        for doubt in [Doubt::Always, Doubt::IfOld] {
            for alt in ["*.a.test", "it's"] {
                let outside = [(ACME_CHALLENGE_ROOT, alt)];
                let found = codes(&new_config(), doubt, &outside);
                assert_eq!(found, [ChallengeNotServed], "{alt}");
                let (_dir, config, confs) = site(&new_config(), &outside);
                let text = &warnings(&config, doubt, confs)[0].2;
                assert!(text.contains(" may fail: '"), "{text}");
                assert!(!text.contains("redirect"), "{text}");
            }
        }
    }

    /// Without its config there is no proof to look for.
    #[test]
    fn a_config_that_cannot_be_read_is_no_reason_to_warn() {
        let (_dir, config, confs) = site("", &[(ACME_CHALLENGE_ROOT, "no")]);
        fs::remove_file(&config.nginx_config_file_path).unwrap();
        assert_eq!(warnings(&config, Doubt::Always, confs), []);
    }
}
