//! `spawn` preflight: refuses a name whose SSL directory or database already
//! exists, before anything is changed.
//!
//! `spawn` never adopts either of them (creating it would fail anyway, but
//! only after a certificate request or a download), and with both absent up
//! front its rollback only ever deals with things this run created. The
//! creating steps keep their own "already exists" checks: they cover another
//! process creating one in between.
//!
//! An acme.sh registration that already exists is no obstacle: `spawn` reuses
//! it and the rollback keeps it.

use std::io::ErrorKind;

use crate::constants::NGINX_CONF_D_PATH;
use crate::utils::db::{DbError, create_db_name, validate_db_name};

/// Why `spawn` cannot start: something it would create is already there, or
/// that cannot be ruled out.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SpawnObstacle {
    /// The site name gives an unusable database name (too long).
    DatabaseName {
        /// The derived database name.
        name: String,
        /// The naming rule it breaks.
        error: String,
    },
    /// Something (a dangling symlink too) is at the SSL directory's path.
    SslDirectory {
        /// The path.
        path: String,
    },
    /// The SSL directory's path could not be checked.
    SslDirectoryUnknown {
        /// The path.
        path: String,
        /// Why.
        error: String,
    },
    /// The site's database already exists.
    Database {
        /// Its name.
        name: String,
    },
    /// The server could not be asked whether the database exists.
    DatabaseUnknown {
        /// The database name.
        name: String,
        /// Why (unreachable, timed out, access denied).
        error: String,
    },
}

/// Looks for the first [`SpawnObstacle`], cheapest check first: database name
/// (pure), SSL directory, database (one query).
///
/// # Arguments
///
/// * `site_name` - The site to create.
/// * `ssl_root` - Its SSL directory; `None` without `--ssl` (then `spawn`
///   does not touch it, so it is not checked).
/// * `wordpress` - WordPress is installed, so a database is created. Without
///   it MySQL is never contacted.
/// * `database_exists` - Asks the server
///   ([`crate::utils::db::database_exists`]).
///
/// # Errors
///
/// The obstacle; a check that cannot be done counts as one (fail closed).
pub(super) fn check_spawn_obstacles(
    site_name: &str,
    ssl_root: Option<&str>,
    wordpress: bool,
    database_exists: impl FnOnce(&str) -> Result<bool, DbError>,
) -> Result<(), SpawnObstacle> {
    let db_name = wordpress.then(|| create_db_name(site_name));
    if let Some(name) = &db_name {
        check_database_name(name)?;
    }
    if let Some(path) = ssl_root {
        check_ssl_directory(path)?;
    }
    match db_name {
        Some(name) => check_database(name, database_exists),
        None => Ok(()),
    }
}

/// Checks that `name` is a valid database name.
///
/// # Arguments
///
/// * `name` - The derived database name.
///
/// # Errors
///
/// [`SpawnObstacle::DatabaseName`].
fn check_database_name(name: &str) -> Result<(), SpawnObstacle> {
    validate_db_name(name).map_err(|e| SpawnObstacle::DatabaseName {
        name: name.to_string(),
        error: e.to_string(),
    })
}

/// Checks that nothing is at `path`, without following a symlink there.
///
/// # Arguments
///
/// * `path` - The site's SSL directory.
///
/// # Errors
///
/// [`SpawnObstacle::SslDirectory`], or [`SpawnObstacle::SslDirectoryUnknown`]
/// for any error but "not found".
fn check_ssl_directory(path: &str) -> Result<(), SpawnObstacle> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(SpawnObstacle::SslDirectory { path: path.into() }),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SpawnObstacle::SslDirectoryUnknown {
            path: path.into(),
            error: e.to_string(),
        }),
    }
}

/// Checks that the database `name` does not exist.
///
/// # Arguments
///
/// * `name` - The database name (valid).
/// * `database_exists` - Asks the server.
///
/// # Errors
///
/// [`SpawnObstacle::Database`] or [`SpawnObstacle::DatabaseUnknown`].
fn check_database(
    name: String,
    database_exists: impl FnOnce(&str) -> Result<bool, DbError>,
) -> Result<(), SpawnObstacle> {
    match database_exists(&name) {
        Ok(false) => Ok(()),
        Ok(true) => Err(SpawnObstacle::Database { name }),
        Err(e) => Err(SpawnObstacle::DatabaseUnknown {
            name,
            error: e.to_string(),
        }),
    }
}

impl SpawnObstacle {
    /// The refusal printed for this obstacle: what is in the way, that nothing
    /// was changed, and what to do. The only removal suggested is of exactly
    /// the thing named; what `delete --force` removes beyond it is spelled out.
    ///
    /// # Arguments
    ///
    /// * `site_name` - The site that was not created.
    pub(super) fn refusal(&self, site_name: &str) -> Vec<String> {
        let because = |cause: String| format!("✗ Cannot create site '{site_name}': {cause}");
        match self {
            Self::DatabaseName { name, error } => vec![
                because(format!("its database name '{name}' cannot be used: {error}")),
                "  Nothing was changed. The database is named wp_<site>, so the name of a WordPress site can have at most 61 characters: choose a shorter one (a static site, --no-wp, has no database).".to_string(),
            ],
            Self::SslDirectory { path } => vec![
                because(format!("its SSL directory '{path}' already exists.")),
                "  Nothing was changed. It may hold certificates another Nginx config uses: look inside first.".to_string(),
                format!("  If nobody needs it, remove only it and retry: sudo rm -r {path}"),
                force_delete_note(site_name, &format!("database '{}'", create_db_name(site_name))),
            ],
            Self::SslDirectoryUnknown { path, error } => vec![
                because(format!("cannot check whether its SSL directory '{path}' already exists: {error}")),
                "  Nothing was changed.".to_string(),
            ],
            Self::Database { name } => vec![
                because(format!("its database '{name}' already exists.")),
                format!("  Nothing was changed. No other site in {NGINX_CONF_D_PATH} uses that database name, but the data may still belong to someone: look inside first, or choose another site name."),
                format!("  If nobody needs it, back it up, drop only it as MySQL root and retry: DROP DATABASE `{name}`;"),
                force_delete_note(site_name, "SSL directory"),
            ],
            Self::DatabaseUnknown { name, error } => vec![
                because(format!("cannot check whether its database '{name}' already exists: {error}")),
                "  Nothing was changed. WordPress needs the MySQL/MariaDB server: make sure it runs and answers, then retry.".to_string(),
            ],
        }
    }
}

/// The line saying what `delete --force` would remove besides the obstacle.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `also` - The other resource of that name `spawn` creates.
fn force_delete_note(site_name: &str, also: &str) -> String {
    format!(
        "  Careful: `e2sp delete {site_name} --force` removes not only this but everything left under the name, i.e. also its {also} and acme.sh registration, if any."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use tempfile::TempDir;

    /// The site of every test here.
    const SITE: &str = "a-b.example.com";

    /// Its database name.
    const DB: &str = "wp_a_b_example_com";

    /// A database lookup that must not run.
    fn no_query(name: &str) -> Result<bool, DbError> {
        panic!("asked the server about {name}")
    }

    /// `name` in `dir`, as a string.
    fn path_in(dir: &TempDir, name: &str) -> String {
        dir.path().join(name).to_str().unwrap().to_string()
    }

    #[test]
    fn free_name_passes_after_exactly_one_query() {
        let tmp = TempDir::new().unwrap();
        let queries = Cell::new(0);
        let absent = |name: &str| {
            assert_eq!(name, DB);
            queries.set(queries.get() + 1);
            Ok(false)
        };
        let ssl = path_in(&tmp, "ssl");
        assert_eq!(
            check_spawn_obstacles(SITE, Some(&ssl), true, absent),
            Ok(())
        );
        assert_eq!(queries.get(), 1);
    }

    #[test]
    fn static_site_never_asks_the_server_nor_limits_the_name() {
        let long = "a".repeat(63);
        assert_eq!(check_spawn_obstacles(&long, None, false, no_query), Ok(()));
    }

    #[test]
    fn anything_at_the_ssl_path_is_an_obstacle_found_before_the_query() {
        let tmp = TempDir::new().unwrap();
        let (dir, file, dangling) = (
            path_in(&tmp, "dir"),
            path_in(&tmp, "file"),
            path_in(&tmp, "dangling"),
        );
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, "").unwrap();
        std::os::unix::fs::symlink(path_in(&tmp, "missing"), &dangling).unwrap();
        for path in [dir, file, dangling] {
            assert_eq!(
                check_spawn_obstacles(SITE, Some(&path), true, no_query),
                Err(SpawnObstacle::SslDirectory { path })
            );
        }
    }

    #[test]
    fn uncheckable_ssl_path_is_refused() {
        let tmp = TempDir::new().unwrap();
        std::fs::write(path_in(&tmp, "file"), "").unwrap();
        // ENOTDIR: neither "exists" nor "not found", for root too.
        let path = path_in(&tmp, "file/ssl");
        let obstacle = check_spawn_obstacles(SITE, Some(&path), false, no_query).unwrap_err();
        assert!(
            matches!(&obstacle, SpawnObstacle::SslDirectoryUnknown { path: p, .. } if *p == path),
            "{obstacle:?}"
        );
    }

    #[test]
    fn existing_database_is_an_obstacle() {
        assert_eq!(
            check_spawn_obstacles(SITE, None, true, |_| Ok(true)),
            Err(SpawnObstacle::Database { name: DB.into() })
        );
    }

    #[test]
    fn unanswered_query_is_refused_with_its_cause() {
        let timeout = DbError::IoTimeout {
            limit_secs: 120,
            hint: crate::utils::db::TimeoutHint::None,
        };
        for error in [DbError::ConnectionError("no socket".into()), timeout] {
            let cause = error.to_string();
            let obstacle = check_spawn_obstacles(SITE, None, true, |_| Err(error)).unwrap_err();
            let lines = obstacle.refusal(SITE).join("\n");
            assert!(lines.contains(&cause), "{lines}");
            assert!(lines.contains(DB), "{lines}");
            assert!(!lines.contains("DROP"), "{lines}");
        }
    }

    /// The limit of 61 characters the message names is the real one, and the
    /// name is reported before anything else is looked at.
    #[test]
    fn too_long_name_is_blamed_on_the_name() {
        let ok = |_: &str| Ok(false);
        assert_eq!(
            check_spawn_obstacles(&"a".repeat(61), None, true, ok),
            Ok(())
        );
        let site = "a".repeat(62);
        let tmp = TempDir::new().unwrap();
        let existing = tmp.path().to_str();
        let obstacle = check_spawn_obstacles(&site, existing, true, no_query).unwrap_err();
        assert!(matches!(obstacle, SpawnObstacle::DatabaseName { .. }));
        let lines = obstacle.refusal(&site).join("\n");
        assert!(lines.contains("too long"), "{lines}");
        assert!(lines.contains("at most 61 characters"), "{lines}");
        assert!(!lines.contains("MySQL/MariaDB server"), "{lines}");
    }

    #[test]
    fn every_refusal_names_the_site_and_promises_no_change() {
        let (path, name, error) = (
            String::from("/s/x"),
            String::from("wp_x"),
            String::from("e"),
        );
        for obstacle in [
            SpawnObstacle::DatabaseName {
                name: name.clone(),
                error: error.clone(),
            },
            SpawnObstacle::SslDirectory { path: path.clone() },
            SpawnObstacle::SslDirectoryUnknown {
                path,
                error: error.clone(),
            },
            SpawnObstacle::Database { name: name.clone() },
            SpawnObstacle::DatabaseUnknown { name, error },
        ] {
            let lines = obstacle.refusal(SITE);
            assert!(
                lines[0].starts_with(&format!("✗ Cannot create site '{SITE}': ")),
                "{lines:?}"
            );
            assert!(lines[1].contains("Nothing was changed."), "{lines:?}");
        }
    }

    /// The suggested command removes only the obstacle; the note on
    /// `delete --force` names the rest it would take along.
    #[test]
    fn removal_hints_are_exact() {
        let ssl = SpawnObstacle::SslDirectory {
            path: "/etc/nginx/ssl/a-b.example.com".into(),
        };
        let lines = ssl.refusal(SITE).join("\n");
        assert!(
            lines.contains("sudo rm -r /etc/nginx/ssl/a-b.example.com\n"),
            "{lines}"
        );
        assert!(
            lines.contains(&format!(
                "also its database '{DB}' and acme.sh registration"
            )),
            "{lines}"
        );

        let lines = SpawnObstacle::Database { name: DB.into() }
            .refusal(SITE)
            .join("\n");
        assert!(lines.contains(&format!("DROP DATABASE `{DB}`;")), "{lines}");
        assert!(
            lines.contains("also its SSL directory and acme.sh registration"),
            "{lines}"
        );
        // A static site of that name would own the database: `delete` drops it.
        assert!(!lines.contains("--no-wp"), "{lines}");
    }
}
