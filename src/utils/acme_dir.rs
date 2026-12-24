//! The two directories in which acme.sh keeps a domain, and its registrations there.
//!
//! `<home>/<domain>` holds a certificate with an RSA key, `<home>/<domain>_ecc` one
//! with an ECC key. Each has its own `<domain>.conf`, and acme.sh's cron renews
//! both. Without `--ecc` a command only sees the RSA directory if that exists,
//! even an empty one, while `--issue` of acme.sh 3.0.7 and later always writes to the
//! ECC directory. So e2sp looks at both, and names the one it means in every command
//! (measured: `docs/plans/acme-challenge-dir.md`, "Two directories").

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::utils::acme_conf::SavedWebroot;

/// Suffix of the ECC directory (`ECC_SUFFIX` in acme.sh).
const ECC_DIR_SUFFIX: &str = "_ecc";

/// The kind of key of a certificate: which of the two directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyType {
    /// `<home>/<domain>`.
    Rsa,
    /// `<home>/<domain>_ecc`.
    Ecc,
}

impl KeyType {
    /// The command that ends the renewals of this certificate, for a shell.
    ///
    /// # Arguments
    ///
    /// * `acme` - acme.sh, quoted if it needs that.
    /// * `site_name` - The domain.
    pub fn removal_command(self, acme: &str, site_name: &str) -> String {
        format!("{acme} {}", self.args("--remove", site_name).join(" "))
    }

    /// The command that renews this certificate now, due or not, for a shell.
    /// Arguments: see [`Self::removal_command`].
    pub fn renewal_command(self, acme: &str, site_name: &str) -> String {
        format!(
            "{acme} {} --force",
            self.args("--renew", site_name).join(" ")
        )
    }

    /// The arguments of the acme.sh `command` on this certificate.
    fn args<'a>(self, command: &'a str, site_name: &'a str) -> Vec<&'a str> {
        let mut args = vec![command, "-d", site_name];
        if self == Self::Ecc {
            args.push("--ecc");
        }
        args
    }
}

/// One directory of a domain. It need not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeDir {
    /// The domain.
    pub site_name: String,
    /// Which of the two.
    pub key_type: KeyType,
    /// Its path.
    pub path: PathBuf,
}

impl AcmeDir {
    /// Both directories of `site_name` below acme.sh's certificate home, the RSA one
    /// first.
    pub fn both(cert_home: &Path, site_name: &str) -> [Self; 2] {
        let dir = |key_type, name: String| Self {
            site_name: site_name.to_string(),
            key_type,
            path: cert_home.join(name),
        };
        [
            dir(KeyType::Rsa, site_name.to_string()),
            dir(KeyType::Ecc, format!("{site_name}{ECC_DIR_SUFFIX}")),
        ]
    }

    /// The domain conf: while it exists, acme.sh renews the certificate.
    pub fn conf(&self) -> PathBuf {
        self.path.join(format!("{}.conf", self.site_name))
    }

    /// What `acme.sh --remove` renames [`Self::conf`] to.
    pub fn removed_conf(&self) -> PathBuf {
        self.path.join(format!("{}.conf.removed", self.site_name))
    }

    /// Whether acme.sh renews this certificate.
    pub fn is_registered(&self) -> bool {
        self.conf().is_file()
    }

    /// The first arguments of the acme.sh `command` on this directory.
    pub fn args<'a>(&'a self, command: &'a str) -> Vec<&'a str> {
        self.key_type.args(command, &self.site_name)
    }
}

/// Every registration in acme.sh, whatever its domain, sorted by path.
///
/// # Arguments
///
/// * `cert_home` - acme.sh's certificate home.
///
/// # Errors
///
/// The home cannot be read.
pub fn registered_domains(cert_home: &Path) -> io::Result<Vec<AcmeDir>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(cert_home)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let domain = name.strip_suffix(ECC_DIR_SUFFIX).unwrap_or(&name);
        let dirs = AcmeDir::both(cert_home, domain).into_iter();
        found.extend(dirs.filter(|dir| dir.path.ends_with(&name) && dir.is_registered()));
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(found)
}

/// The directories of a domain as they were before a run: tells its registrations
/// from those that the run makes, and remembers the webroots of the earlier ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierRegistrations(Vec<(AcmeDir, Option<SavedWebroot>)>);

impl EarlierRegistrations {
    /// Looks at `dirs` now.
    ///
    /// # Errors
    ///
    /// For people: a domain conf that cannot be read.
    pub fn read(dirs: impl IntoIterator<Item = AcmeDir>) -> Result<Self, String> {
        let look = |dir: AcmeDir| {
            let conf = dir.is_registered().then(|| dir.conf());
            let saved = conf.map(|conf| {
                let unreadable = format!("Cannot read acme.sh's '{}'", conf.display());
                SavedWebroot::read(conf).map_err(|e| format!("{unreadable}: {e}"))
            });
            Ok((dir, saved.transpose()?))
        };
        dirs.into_iter()
            .map(look)
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether there was one.
    pub fn any(&self) -> bool {
        self.webroots().next().is_some()
    }

    /// The kinds of the registrations there were.
    pub fn key_types(&self) -> Vec<KeyType> {
        let registered = self.0.iter().filter(|(_, webroot)| webroot.is_some());
        registered.map(|(dir, _)| dir.key_type).collect()
    }

    /// The webroots they had.
    pub fn webroots(&self) -> impl Iterator<Item = &SavedWebroot> {
        self.0.iter().filter_map(|(_, webroot)| webroot.as_ref())
    }

    /// The registrations that exist now, but did not then: made by the run.
    pub fn made_since(&self) -> Vec<&AcmeDir> {
        let new = self.0.iter().filter(|(_, webroot)| webroot.is_none());
        new.map(|(dir, _)| dir)
            .filter(|dir| dir.is_registered())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Registers `dir`, with this webroot.
    fn register(dir: &AcmeDir, webroot: &str) {
        fs::create_dir_all(&dir.path).unwrap();
        fs::write(dir.conf(), format!("Le_Webroot='{webroot}'\n")).unwrap();
    }

    #[test]
    fn each_kind_has_its_directory_and_flag() {
        let [rsa, ecc] = AcmeDir::both(Path::new("/h"), "a.test");
        assert_eq!(rsa.conf(), Path::new("/h/a.test/a.test.conf"));
        assert_eq!(ecc.conf(), Path::new("/h/a.test_ecc/a.test.conf"));
        let removed = Path::new("/h/a.test_ecc/a.test.conf.removed");
        assert_eq!(ecc.removed_conf(), removed);
        assert_eq!(rsa.args("--remove"), ["--remove", "-d", "a.test"]);
        assert_eq!(ecc.args("--remove"), ["--remove", "-d", "a.test", "--ecc"]);
        let command = |key: KeyType| key.removal_command("/x/acme.sh", "a.test");
        assert_eq!(command(KeyType::Rsa), "/x/acme.sh --remove -d a.test");
        assert_eq!(command(KeyType::Ecc), "/x/acme.sh --remove -d a.test --ecc");
        let renew = |key: KeyType| key.renewal_command("acme.sh", "a.test");
        assert_eq!(renew(KeyType::Rsa), "acme.sh --renew -d a.test --force");
        assert_eq!(
            renew(KeyType::Ecc),
            "acme.sh --renew -d a.test --ecc --force"
        );
    }

    /// Every combination of what was there before and what the run adds.
    #[test]
    fn registrations_of_a_run_are_told_from_earlier_ones() {
        for before in 0..4 {
            for added in 0..4 {
                let home = TempDir::new().unwrap();
                let dirs = AcmeDir::both(home.path(), "a.test");
                let bit = |mask: i32, i: usize| mask & (1 << i) != 0;
                for (i, dir) in dirs.iter().enumerate().filter(|(i, _)| bit(before, *i)) {
                    register(dir, &format!("/{i}"));
                }
                let earlier = EarlierRegistrations::read(dirs.clone()).unwrap();
                assert_eq!(earlier.any(), before != 0);
                assert!(earlier.made_since().is_empty());
                assert_eq!(earlier.webroots().count(), earlier.key_types().len());

                for (_, dir) in dirs.iter().enumerate().filter(|(i, _)| bit(added, *i)) {
                    register(dir, "/new");
                }
                let kinds = |mask| {
                    let of = |i: &usize| bit(mask, *i);
                    (0..2).filter(of).map(|i| dirs[i].key_type).collect()
                };
                let expected: Vec<KeyType> = kinds(added & !before);
                let made = earlier.made_since();
                let made: Vec<KeyType> = made.iter().map(|dir| dir.key_type).collect();
                assert_eq!(made, expected, "{before} {added}");
                let expected: Vec<KeyType> = kinds(before);
                assert_eq!(earlier.key_types(), expected);

                // Each gets its own webroot back.
                earlier
                    .webroots()
                    .for_each(|saved| _ = saved.put_back().unwrap());
                for (i, dir) in dirs.iter().enumerate().filter(|(i, _)| bit(before, *i)) {
                    let conf = fs::read_to_string(dir.conf()).unwrap();
                    assert_eq!(conf, format!("Le_Webroot='/{i}'\n"));
                }
            }
        }
    }

    #[test]
    fn every_registration_of_the_home_is_found() {
        let home = TempDir::new().unwrap();
        let [rsa_a, ecc_a] = AcmeDir::both(home.path(), "a.test");
        let [_, ecc_b] = AcmeDir::both(home.path(), "b.test");
        let [removed, _] = AcmeDir::both(home.path(), "c.test");
        for dir in [&ecc_b, &ecc_a, &removed, &rsa_a] {
            register(dir, "/x");
        }
        fs::rename(removed.conf(), removed.removed_conf()).unwrap();
        fs::write(home.path().join("account.conf"), "").unwrap();
        let found = registered_domains(home.path()).unwrap();
        assert_eq!(found, [rsa_a, ecc_a, ecc_b]);
        assert!(registered_domains(&home.path().join("none")).is_err());
    }

    /// `acme.sh --remove` keeps the directory with the key and the certificate.
    #[test]
    fn a_removed_registration_counts_as_none() {
        let home = TempDir::new().unwrap();
        let [rsa, ecc] = AcmeDir::both(home.path(), "a.test");
        register(&rsa, "/a");
        fs::rename(rsa.conf(), rsa.removed_conf()).unwrap();
        let earlier = EarlierRegistrations::read([rsa.clone(), ecc]).unwrap();
        assert!(!earlier.any());
        // Restored by the run, so the run's.
        fs::rename(rsa.removed_conf(), rsa.conf()).unwrap();
        assert_eq!(earlier.made_since(), [&rsa]);
    }
}
