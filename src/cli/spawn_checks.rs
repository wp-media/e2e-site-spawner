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

use crate::cli::commands::ssl_dir_in_use_lines;
use crate::cli::outcome::ErrorCode;
use crate::constants::SITES_PATH;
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
    /// [`Self::SslDirectory`], but an Nginx config uses it, or that cannot be
    /// ruled out: nobody may be told to remove it.
    SslDirectoryInUse {
        /// The path.
        path: String,
        /// What [`ssl_dir_in_use_lines`] says about it.
        why: Vec<String>,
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
        /// The `wp-config.php` files that name it or cannot be read
        /// ([`crate::utils::wp_config_scan::wp_configs_naming_db`]).
        maybe_used_by: Vec<String>,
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
/// * `configs_naming_db` - Finds the sites that may use an existing database
///   ([`crate::utils::wp_config_scan::wp_configs_naming_db`]).
///
/// # Errors
///
/// The obstacle; a check that cannot be done counts as one (fail closed).
pub(super) fn check_spawn_obstacles(
    site_name: &str,
    ssl_root: Option<&str>,
    wordpress: bool,
    database_exists: impl FnOnce(&str) -> Result<bool, DbError>,
    configs_naming_db: impl FnOnce(&str) -> Vec<String>,
) -> Result<(), SpawnObstacle> {
    let db_name = wordpress.then(|| create_db_name(site_name));
    if let Some(name) = &db_name {
        check_database_name(name)?;
    }
    if let Some(path) = ssl_root {
        check_ssl_directory(path)?;
    }
    match db_name {
        Some(name) => check_database(name, database_exists, configs_naming_db),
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
/// * `configs_naming_db` - Finds the sites that may use it (asked only if it
///   exists).
///
/// # Errors
///
/// [`SpawnObstacle::Database`] or [`SpawnObstacle::DatabaseUnknown`].
fn check_database(
    name: String,
    database_exists: impl FnOnce(&str) -> Result<bool, DbError>,
    configs_naming_db: impl FnOnce(&str) -> Vec<String>,
) -> Result<(), SpawnObstacle> {
    match database_exists(&name) {
        Ok(false) => Ok(()),
        Ok(true) => Err(SpawnObstacle::Database {
            maybe_used_by: configs_naming_db(&name),
            name,
        }),
        Err(e) => Err(SpawnObstacle::DatabaseUnknown {
            name,
            error: e.to_string(),
        }),
    }
}

impl SpawnObstacle {
    /// This obstacle, once it is known who uses an SSL directory that is in the
    /// way.
    ///
    /// # Arguments
    ///
    /// * `users` - Finds the configs that use a directory
    ///   ([`crate::nginx::dir_use::all_dir_users`]); asked only for
    ///   [`Self::SslDirectory`].
    pub(super) fn with_ssl_users(
        self,
        users: impl FnOnce(&str) -> Result<Vec<String>, String>,
    ) -> Self {
        let Self::SslDirectory { path } = self else {
            return self;
        };
        match ssl_dir_in_use_lines(&users(&path)) {
            Some(why) => Self::SslDirectoryInUse { path, why },
            None => Self::SslDirectory { path },
        }
    }

    /// The stable code of this obstacle.
    pub(super) fn code(&self) -> ErrorCode {
        match self {
            Self::DatabaseName { .. } => ErrorCode::InvalidSiteName,
            Self::SslDirectory { .. } => ErrorCode::LeftoversFound,
            Self::SslDirectoryInUse { .. } => ErrorCode::FilesInUse,
            Self::SslDirectoryUnknown { .. } => ErrorCode::FilesystemFailed,
            Self::Database { .. } => ErrorCode::DatabaseExists,
            Self::DatabaseUnknown { .. } => ErrorCode::DatabaseFailed,
        }
    }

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
                "  Nothing was changed. The database is named wp_<site>, so the name of a WordPress site can have at most 61 characters: choose a shorter one (or use --no-wp: a static site has no database, but nginx may need a larger server_names_hash_bucket_size for so long a name).".to_string(),
            ],
            Self::SslDirectory { path } => vec![
                because(format!("its SSL directory '{path}' already exists.")),
                "  Nothing was changed. It may hold certificates another Nginx config uses: look inside first.".to_string(),
                format!("  If nobody needs it, remove only it and retry: sudo rm -r {path}"),
                force_delete_note(site_name),
            ],
            Self::SslDirectoryInUse { path, why } => {
                let mut lines = vec![
                    because(format!("its SSL directory '{path}' already exists.")),
                    "  Nothing was changed.".to_string(),
                ];
                lines.extend_from_slice(why);
                lines
            }
            Self::SslDirectoryUnknown { path, error } => vec![
                because(format!("cannot check whether its SSL directory '{path}' already exists: {error}")),
                "  Nothing was changed.".to_string(),
            ],
            Self::Database { name, maybe_used_by } => {
                let mut lines = vec![because(format!("its database '{name}' already exists."))];
                lines.extend(database_advice(site_name, name, maybe_used_by));
                lines
            }
            Self::DatabaseUnknown { name, error } => vec![
                because(format!("cannot check whether its database '{name}' already exists: {error}")),
                "  Nothing was changed. WordPress needs the MySQL/MariaDB server: make sure it runs and answers, then retry.".to_string(),
            ],
        }
    }
}

/// What to do about an existing database: how to drop it is only told when no
/// `wp-config.php` was found that may use it, and never as proven unused.
///
/// # Arguments
///
/// * `site_name` - The site that was not created.
/// * `name` - The database.
/// * `maybe_used_by` - From [`SpawnObstacle::Database`].
fn database_advice(site_name: &str, name: &str, maybe_used_by: &[String]) -> Vec<String> {
    if maybe_used_by.is_empty() {
        return vec![
            format!(
                "  Nothing was changed. No {SITES_PATH}/<site>/wp-config.php was found naming it, but that does not prove it is unused: look inside first, or choose another site name."
            ),
            format!(
                "  If nobody needs it, back it up, drop only it as MySQL root and retry: DROP DATABASE `{name}`;"
            ),
            force_delete_note(site_name),
        ];
    }
    let mut lines = vec![
        "  Nothing was changed. Another site may use it; these files name it or cannot be read:"
            .to_string(),
    ];
    lines.extend(maybe_used_by.iter().map(|path| format!("  - {path}")));
    lines.push(
        "  Do not drop it unless you are sure none of them needs it: choose another site name."
            .to_string(),
    );
    lines
}

/// The line warning that `delete --force` removes more than the obstacle.
///
/// # Arguments
///
/// * `site_name` - The site.
fn force_delete_note(site_name: &str) -> String {
    format!(
        "  Careful: `e2sp delete {site_name} --force` can remove more than this: anything left under the name (site and SSL directory, database, acme.sh registration)."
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

    /// A search for sites using the database that must not run.
    fn no_scan(name: &str) -> Vec<String> {
        panic!("searched for users of {name}")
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
            check_spawn_obstacles(SITE, Some(&ssl), true, absent, no_scan),
            Ok(())
        );
        assert_eq!(queries.get(), 1);
    }

    #[test]
    fn static_site_never_asks_the_server_nor_limits_the_name() {
        let long = "a".repeat(63);
        assert_eq!(
            check_spawn_obstacles(&long, None, false, no_query, no_scan),
            Ok(())
        );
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
                check_spawn_obstacles(SITE, Some(&path), true, no_query, no_scan),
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
        let obstacle =
            check_spawn_obstacles(SITE, Some(&path), false, no_query, no_scan).unwrap_err();
        assert!(
            matches!(&obstacle, SpawnObstacle::SslDirectoryUnknown { path: p, .. } if *p == path),
            "{obstacle:?}"
        );
    }

    #[test]
    fn existing_database_is_an_obstacle() {
        assert_eq!(
            check_spawn_obstacles(SITE, None, true, |_| Ok(true), |name| vec![name.into()]),
            Err(SpawnObstacle::Database {
                name: DB.into(),
                maybe_used_by: vec![DB.into()]
            })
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
            let obstacle =
                check_spawn_obstacles(SITE, None, true, |_| Err(error), no_scan).unwrap_err();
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
            check_spawn_obstacles(&"a".repeat(61), None, true, ok, no_scan),
            Ok(())
        );
        let site = "a".repeat(62);
        let tmp = TempDir::new().unwrap();
        let existing = tmp.path().to_str();
        let obstacle = check_spawn_obstacles(&site, existing, true, no_query, no_scan).unwrap_err();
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
            SpawnObstacle::SslDirectoryInUse {
                path: path.clone(),
                why: vec![],
            },
            SpawnObstacle::SslDirectoryUnknown {
                path: path.clone(),
                error: error.clone(),
            },
            SpawnObstacle::Database {
                name: name.clone(),
                maybe_used_by: vec![],
            },
            SpawnObstacle::Database {
                name: name.clone(),
                maybe_used_by: vec![path.clone()],
            },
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

    /// The refusal text for an existing database used by `maybe_used_by`.
    fn database_refusal(maybe_used_by: &[&str]) -> String {
        SpawnObstacle::Database {
            name: DB.into(),
            maybe_used_by: maybe_used_by.iter().map(|s| s.to_string()).collect(),
        }
        .refusal(SITE)
        .join("\n")
    }

    /// The suggested command removes only the obstacle, with a warning that
    /// `delete --force` removes more.
    #[test]
    fn removal_hints_are_exact() {
        let ssl = SpawnObstacle::SslDirectory {
            path: "/etc/nginx/ssl/a-b.example.com".into(),
        };
        let ssl = ssl.refusal(SITE).join("\n");
        assert!(
            ssl.contains("sudo rm -r /etc/nginx/ssl/a-b.example.com\n"),
            "{ssl}"
        );
        let db = database_refusal(&[]);
        assert!(db.contains(&format!("DROP DATABASE `{DB}`;")), "{db}");
        assert!(db.contains("does not prove it is unused"), "{db}");
        // `delete` of a static site of that name would drop the database.
        assert!(!db.contains("--no-wp"), "{db}");
        for lines in [ssl, db] {
            assert!(
                lines.contains("--force` can remove more than this"),
                "{lines}"
            );
        }
    }

    #[test]
    fn a_database_that_may_be_in_use_gets_no_drop_command() {
        let file = "/var/www/html/other.test/wp-config.php";
        let lines = database_refusal(&[file]);
        assert!(lines.contains(&format!("\n  - {file}\n")), "{lines}");
        for removal in ["DROP DATABASE", "--force"] {
            assert!(!lines.contains(removal), "{lines}");
        }
    }

    #[test]
    fn an_ssl_directory_that_may_be_in_use_gets_no_removal_command() {
        let obstacle = || SpawnObstacle::SslDirectory {
            path: "/s/x".into(),
        };
        assert_eq!(obstacle().with_ssl_users(|_| Ok(vec![])), obstacle());
        for (users, text) in [
            (
                Ok(vec!["/etc/nginx/other".to_string()]),
                "\n  - /etc/nginx/other\n",
            ),
            (Err("no nginx".to_string()), "uses it: no nginx\n"),
        ] {
            let refused = obstacle().with_ssl_users(|path| {
                assert_eq!(path, "/s/x");
                users
            });
            let lines = refused.refusal(SITE).join("\n");
            assert!(lines.contains("'/s/x' already exists"), "{lines}");
            assert!(lines.contains(text), "{lines}");
            for removal in ["rm -r", "--force"] {
                assert!(!lines.contains(removal), "{lines}");
            }
        }
        // Nobody asks about anything else.
        let database = SpawnObstacle::DatabaseUnknown {
            name: DB.into(),
            error: "x".into(),
        };
        let same = database.with_ssl_users(|_| panic!("asked"));
        assert!(matches!(same, SpawnObstacle::DatabaseUnknown { .. }));
    }

    #[test]
    fn obstacle_codes() {
        let text = String::new;
        let database = SpawnObstacle::Database {
            name: text(),
            maybe_used_by: Vec::new(),
        };
        for (obstacle, code) in [
            (
                SpawnObstacle::DatabaseName {
                    name: text(),
                    error: text(),
                },
                ErrorCode::InvalidSiteName,
            ),
            (
                SpawnObstacle::SslDirectory { path: text() },
                ErrorCode::LeftoversFound,
            ),
            (
                SpawnObstacle::SslDirectoryInUse {
                    path: text(),
                    why: vec![],
                },
                ErrorCode::FilesInUse,
            ),
            (
                SpawnObstacle::SslDirectoryUnknown {
                    path: text(),
                    error: text(),
                },
                ErrorCode::FilesystemFailed,
            ),
            (database, ErrorCode::DatabaseExists),
            (
                SpawnObstacle::DatabaseUnknown {
                    name: text(),
                    error: text(),
                },
                ErrorCode::DatabaseFailed,
            ),
        ] {
            assert_eq!(obstacle.code(), code, "{obstacle:?}");
        }
    }
}
