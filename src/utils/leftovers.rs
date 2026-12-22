//! Leftovers of a site name that has no e2sp Nginx config.
//!
//! `delete` only trusts a site when e2sp's managed config exists. Without
//! one, whatever still carries the site's name (site dir, SSL dir, database,
//! acme.sh registration) may belong to a site configured elsewhere, so
//! `delete` lists it and refuses unless `--force` is given.
//! [`crate::utils::leftovers::find_leftovers`] gathers the facts (I/O);
//! [`crate::utils::leftovers::no_config_delete_decision`] is pure.

use std::fmt;
use std::fs;

use crate::nginx::conf_scan::{DbDrop, db_drop_decision, site_may_use_db};
use crate::utils::db;

/// Something that still exists for a site name without an e2sp config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leftover {
    /// The site root directory (path).
    SiteDir(String),
    /// The SSL directory (path).
    SslDir(String),
    /// The site's database (name).
    Database(String),
    /// acme.sh still renews the domain (name).
    AcmeRegistration(String),
    /// The database exists but other configured sites that may use a
    /// database (not proven static) map to the same name: it is theirs and
    /// is never dropped.
    SharedDatabase {
        /// Database name.
        name: String,
        /// The other sites using it.
        sites: Vec<String>,
    },
    /// Existence could not be checked: what was checked, and why it failed.
    /// Counted as a leftover (fail closed).
    Unverified {
        /// What was being checked, e.g. `database wp_x`.
        what: String,
        /// The check's error.
        error: String,
    },
}

impl Leftover {
    /// Whether `delete` would remove it (and so must refuse without
    /// `--force`). A [`Leftover::SharedDatabase`] belongs to another site:
    /// it is listed for information only.
    pub fn is_removable(&self) -> bool {
        !matches!(self, Self::SharedDatabase { .. })
    }
}

impl fmt::Display for Leftover {
    /// One human-readable line, e.g. `site directory /var/www/html/x`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SiteDir(path) => write!(f, "site directory {path}"),
            Self::SslDir(path) => write!(f, "SSL directory {path}"),
            Self::Database(name) => write!(f, "database {name}"),
            Self::AcmeRegistration(site) => write!(f, "acme.sh registration of {site}"),
            Self::SharedDatabase { name, sites } => write!(
                f,
                "database {name} is used by site {} (never dropped)",
                sites.join(", ")
            ),
            Self::Unverified { what, error } => write!(f, "{what} (could not check: {error})"),
        }
    }
}

/// Lists what exists for `site_name` (call only when it has no config).
///
/// Paths count when anything is there (`symlink_metadata`, so a dangling
/// symlink counts too). The database and acme.sh checks may fail (MySQL down,
/// acme.sh untrusted, or missing while its domain conf exists), as may
/// reading `conf.d`: such a check becomes
/// [`Leftover::Unverified`]. An existing database that another configured
/// site maps to is reported as [`Leftover::SharedDatabase`].
///
/// # Arguments
///
/// * `site_name` - The site (acme.sh domain).
/// * `root` - Site root directory.
/// * `ssl_root` - SSL directory, if known.
/// * `db_name` - The site's database name.
/// * `configured` - Site names of every config in `conf.d`
///   ([`crate::nginx::conf_scan::config_site_names`]).
/// * `acme_registration` - Whether acme.sh registers the domain
///   ([`crate::utils::ssl::is_registered_with_acme_if_installed`], asked
///   once by the caller, which needs the verdict too).
pub fn find_leftovers(
    site_name: &str,
    root: &str,
    ssl_root: Option<&str>,
    db_name: &str,
    configured: &Result<Vec<String>, String>,
    acme_registration: Result<bool, String>,
) -> Vec<Leftover> {
    let mut found = Vec::new();
    if path_exists(root) {
        found.push(Leftover::SiteDir(root.to_string()));
    }
    if let Some(ssl_root) = ssl_root.filter(|p| path_exists(p)) {
        found.push(Leftover::SslDir(ssl_root.to_string()));
    }
    if let Err(error) = configured {
        found.push(Leftover::Unverified {
            what: "other sites' configs".to_string(),
            error: error.clone(),
        });
    }
    found.extend(checked(
        database_present(db_name, |name| db::database_exists(name, None)),
        database_leftover(site_name, db_name, configured),
        format!("database {db_name}"),
    ));
    found.extend(checked(
        acme_registration,
        Leftover::AcmeRegistration(site_name.to_string()),
        format!("acme.sh registration of {site_name}"),
    ));
    found
}

/// Whether the database `db_name` exists; a name no database can have (site
/// names over 61 characters) does not, without asking the server.
///
/// # Arguments
///
/// * `db_name` - The derived database name.
/// * `database_exists` - Asks the server ([`db::database_exists`]).
///
/// # Errors
///
/// The server's error, as text.
fn database_present(
    db_name: &str,
    database_exists: impl FnOnce(&str) -> Result<bool, db::DbError>,
) -> Result<bool, String> {
    if db::validate_db_name(db_name).is_err() {
        return Ok(false);
    }
    database_exists(db_name).map_err(|e| e.to_string())
}

/// How an existing database of `site_name` is reported: its own, or
/// [`Leftover::SharedDatabase`] when other configured sites that may use a
/// database (not proven static) map to it.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `db_name` - Its database name.
/// * `configured` - Site names of every config in `conf.d`.
fn database_leftover(
    site_name: &str,
    db_name: &str,
    configured: &Result<Vec<String>, String>,
) -> Leftover {
    match db_drop_decision(site_name, configured, site_may_use_db) {
        DbDrop::KeepShared(sites) => Leftover::SharedDatabase {
            name: db_name.to_string(),
            sites,
        },
        // An unreadable conf.d is already reported as `Unverified`.
        DbDrop::Drop | DbDrop::KeepUnknown(_) => Leftover::Database(db_name.to_string()),
    }
}

/// Whether anything (even a dangling symlink) exists at `path`.
fn path_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Turns an existence check into an optional leftover.
///
/// # Arguments
///
/// * `result` - The check: `Ok(exists)` or its error.
/// * `leftover` - Reported when it exists.
/// * `what` - Description used when the check failed.
///
/// # Returns
///
/// `Some(leftover)` if it exists, `Some(Unverified)` on error, else `None`.
fn checked(result: Result<bool, String>, leftover: Leftover, what: String) -> Option<Leftover> {
    match result {
        Ok(true) => Some(leftover),
        Ok(false) => None,
        Err(error) => Some(Leftover::Unverified { what, error }),
    }
}

/// What `delete` does for a site name without an e2sp config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoConfigDelete {
    /// Nothing removable exists: report it (and any shared database) and
    /// exit 0.
    NothingToDelete,
    /// Leftovers exist and `--force` was not given: list them, exit 1.
    Refuse,
    /// Leftovers exist and `--force` was given: remove them.
    CleanLeftovers,
}

/// Decides a `delete` of a site name without an e2sp config. Only
/// [`Leftover::is_removable`] leftovers count.
///
/// # Arguments
///
/// * `leftovers` - From [`find_leftovers`].
/// * `force` - `delete --force` was given.
pub fn no_config_delete_decision(leftovers: &[Leftover], force: bool) -> NoConfigDelete {
    let removable = leftovers.iter().any(Leftover::is_removable);
    match (!removable, force) {
        (true, _) => NoConfigDelete::NothingToDelete,
        (false, false) => NoConfigDelete::Refuse,
        (false, true) => NoConfigDelete::CleanLeftovers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn shared_database_alone_is_nothing_to_delete() {
        let shared = Leftover::SharedDatabase {
            name: "wp_x".into(),
            sites: vec!["x-y".into()],
        };
        assert!(!shared.is_removable());
        assert!(Leftover::SiteDir("/w".into()).is_removable());
        for force in [false, true] {
            assert_eq!(
                no_config_delete_decision(std::slice::from_ref(&shared), force),
                NoConfigDelete::NothingToDelete
            );
        }
        let mixed = [shared, Leftover::SiteDir("/w".into())];
        assert_eq!(
            no_config_delete_decision(&mixed, false),
            NoConfigDelete::Refuse
        );
        assert_eq!(
            no_config_delete_decision(&mixed, true),
            NoConfigDelete::CleanLeftovers
        );
    }

    #[test]
    fn decision_covers_every_branch() {
        let some = [Leftover::Database("wp_x".into())];
        for force in [false, true] {
            assert_eq!(
                no_config_delete_decision(&[], force),
                NoConfigDelete::NothingToDelete
            );
        }
        assert_eq!(
            no_config_delete_decision(&some, false),
            NoConfigDelete::Refuse
        );
        assert_eq!(
            no_config_delete_decision(&some, true),
            NoConfigDelete::CleanLeftovers
        );
    }

    #[test]
    fn display_names_each_leftover() {
        let lines: Vec<String> = [
            Leftover::SiteDir("/w/x".into()),
            Leftover::SslDir("/s/x".into()),
            Leftover::Database("wp_x".into()),
            Leftover::AcmeRegistration("x".into()),
            Leftover::SharedDatabase {
                name: "wp_x".into(),
                sites: vec!["a".into(), "b".into()],
            },
            Leftover::Unverified {
                what: "database wp_x".into(),
                error: "no socket".into(),
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            lines,
            [
                "site directory /w/x",
                "SSL directory /s/x",
                "database wp_x",
                "acme.sh registration of x",
                "database wp_x is used by site a, b (never dropped)",
                "database wp_x (could not check: no socket)",
            ]
        );
    }

    #[test]
    fn checked_maps_each_outcome() {
        let leftover = Leftover::Database("wp_x".into());
        assert_eq!(
            checked(Ok(true), leftover.clone(), "d".into()),
            Some(leftover.clone())
        );
        assert_eq!(checked(Ok(false), leftover.clone(), "d".into()), None);
        assert_eq!(
            checked(Err("boom".into()), leftover, "d".into()),
            Some(Leftover::Unverified {
                what: "d".into(),
                error: "boom".into()
            })
        );
    }

    #[test]
    fn database_present_asks_only_about_possible_names() {
        let long = db::create_db_name(&"a".repeat(62));
        assert_eq!(
            database_present(&long, |_| panic!("asked the server")),
            Ok(false)
        );
        for exists in [true, false] {
            assert_eq!(database_present("wp_x", |_| Ok(exists)), Ok(exists));
        }
        let down = |_: &str| Err(db::DbError::ConnectionError("no socket".into()));
        assert!(database_present("wp_x", down).is_err());
    }

    #[test]
    fn path_exists_counts_files_dirs_and_dangling_symlinks() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("d");
        fs::create_dir(&dir).unwrap();
        let link = tmp.path().join("l");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &link).unwrap();
        assert!(path_exists(dir.to_str().unwrap()));
        assert!(path_exists(link.to_str().unwrap()));
        assert!(!path_exists(tmp.path().join("none").to_str().unwrap()));
    }

    #[test]
    fn database_leftover_marks_shared_databases() {
        let configured = Ok(vec!["col-a.x".to_string(), "col.a.x".to_string()]);
        assert_eq!(
            database_leftover("col.a.x", "wp_col_a_x", &configured),
            Leftover::SharedDatabase {
                name: "wp_col_a_x".into(),
                sites: vec!["col-a.x".into()]
            }
        );
        assert_eq!(
            database_leftover("solo.x", "wp_solo_x", &configured),
            Leftover::Database("wp_solo_x".into())
        );
        assert_eq!(
            database_leftover("solo.x", "wp_solo_x", &Err("denied".into())),
            Leftover::Database("wp_solo_x".into())
        );
    }
}
