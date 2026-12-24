//! The `--wp` step of `update`: files, database, `wp-config.php`, uploads
//! directory, owner.

use std::path::Path;

use crate::cli::commands::{install_failure_code, leftover_hint};
use crate::cli::outcome::{ErrorCode, RollbackStep, StepCode};
use crate::cli::update_steps::StepError;
use crate::constants::{DB_CHARSET, DB_HOST, DB_PASSWORD, DB_USER, SITES_PATH, WEB_SERVER_USER};
use crate::nginx::config::NginxConfig;
use crate::utils::db::{self, DbError, DropOutcome};
use crate::utils::diag::{error_line, record_undone};
use crate::utils::download_url::DownloadUrl;
use crate::utils::sites::{self, FileCreationError, GRANT_LEFT};
use crate::utils::term::out;
use crate::utils::wp_config_scan::wp_configs_naming_db;
use crate::utils::wp_guard::{Access, has_wp_config, is_closed};

/// What the step does to the host. A trait, so that the tests can make each
/// part fail.
pub(super) trait WordpressHost {
    /// See [`sites::check_site_root`].
    fn check_root(&self, root: &str) -> Result<(), FileCreationError>;
    /// See [`db::database_exists`].
    fn database_exists(&self, db_name: &str) -> Result<bool, DbError>;
    /// See [`db::database_is_empty`].
    fn database_is_empty(&self, db_name: &str) -> Result<bool, DbError>;
    /// See [`sites::put_wordpress_in_site_directory`].
    fn install_files(&self, root: &str, url: &DownloadUrl) -> Result<(), FileCreationError>;
    /// See [`db::create_wordpress_database`].
    fn create_database(&self, db_name: &str) -> Result<String, DbError>;
    /// See [`db::drop_database`].
    fn drop_database(&self, db_name: &str) -> Result<DropOutcome, DbError>;
    /// See [`sites::create_wp_config_file`].
    fn write_wp_config(&self, root: &str, db_name: &str) -> Result<(), FileCreationError>;
    /// See [`sites::create_wp_uploads_directory`].
    fn create_uploads_directory(&self, root: &str) -> Result<(), FileCreationError>;
    /// See [`sites::set_web_server_ownership`].
    fn hand_over_files(&self, root: &str) -> Result<(), FileCreationError>;
}

/// This host, for a new WordPress that is open or closed to visitors.
pub(super) struct NewWordpress(pub(super) Access);

impl WordpressHost for NewWordpress {
    fn check_root(&self, root: &str) -> Result<(), FileCreationError> {
        sites::check_site_root(root)
    }

    fn database_exists(&self, db_name: &str) -> Result<bool, DbError> {
        db::database_exists(db_name, None)
    }

    fn database_is_empty(&self, db_name: &str) -> Result<bool, DbError> {
        db::database_is_empty(db_name)
    }

    fn install_files(&self, root: &str, url: &DownloadUrl) -> Result<(), FileCreationError> {
        sites::put_wordpress_in_site_directory(root, url, self.0)
    }

    fn create_database(&self, db_name: &str) -> Result<String, DbError> {
        db::create_wordpress_database(db_name, false)
    }

    fn drop_database(&self, db_name: &str) -> Result<DropOutcome, DbError> {
        db::drop_database(db_name)
    }

    fn write_wp_config(&self, root: &str, db_name: &str) -> Result<(), FileCreationError> {
        sites::create_wp_config_file(
            root,
            db_name,
            DB_USER,
            DB_PASSWORD,
            DB_HOST,
            DB_CHARSET,
            self.0,
        )
    }

    fn create_uploads_directory(&self, root: &str) -> Result<(), FileCreationError> {
        sites::create_wp_uploads_directory(root)
    }

    fn hand_over_files(&self, root: &str) -> Result<(), FileCreationError> {
        sites::set_web_server_ownership(root)
    }
}

/// Installs WordPress on an existing static site: files, database (named by
/// [`db::create_db_name`]), `wp-config.php`, `wp-content/uploads`, owner.
///
/// Existing files such as `index.html` stay. An existing `wp-config.php` is
/// refused before, by [`refuse_existing_wordpress`]. The nginx config is not
/// touched: every site passes PHP on.
///
/// # Arguments
///
/// * `host` - Does the work.
/// * `nginx_config` - The site.
/// * `next` - Hint printed on success: the browser wizard, or (with
///   `--setup`) a note that WP-CLI finishes the install after the update.
/// * `url` - The validated archive URL (wordpress.org or the mirror).
///
/// # Errors
///
/// Already printed. Nothing is changed as long as the checks of
/// [`check_wordpress_fits`] run. After that a failure is always `partial`: the
/// files stay (the site's own are among them), only a database without
/// `wp-config.php` is dropped again.
pub(super) fn update_with_wordpress(
    host: &impl WordpressHost,
    nginx_config: &NginxConfig,
    next: WpNextSteps,
    url: &DownloadUrl,
) -> Result<(), StepError> {
    let (site_name, root) = (&nginx_config.site_name, &nginx_config.root);
    let db_name = check_wordpress_fits(host, nginx_config)?;

    out!("Attempting to install WordPress on this site...");
    out!("  Site directory: {}", root);
    out!("  Database name: {}", db_name);
    out!("  Download from: {}", url.host());
    install_files(host, root, url)?;
    create_database(host, &db_name)?;
    write_wp_config(host, root, &db_name)?;
    create_uploads_directory(host, root)?;
    hand_over_files(host, root)?;

    out!("✓ WordPress successfully installed on site '{}'", site_name);
    next.print(site_name);
    Ok(())
}

/// Refuses a site in which WordPress cannot be installed, before anything is
/// changed.
///
/// # Returns
///
/// The name its database will have.
///
/// # Errors
///
/// `filesystem_failed` if the site root could not be handed over at the end, or the
/// uploads directory would be created through a symlink; `database_exists`, or see
/// [`database_check_code`].
fn check_wordpress_fits(
    host: &impl WordpressHost,
    nginx_config: &NginxConfig,
) -> Result<String, StepError> {
    let root = &nginx_config.root;
    let checked = host.check_root(root);
    if let Err(e) = checked.and_then(|()| sites::check_wp_uploads_path(root)) {
        error_line(&format!("✗ Cannot install WordPress: {e}"));
        error_line("  WordPress was not installed. Correct the path named above, then retry.");
        return Err(StepError::unchanged(ErrorCode::FilesystemFailed));
    }
    let site_name = &nginx_config.site_name;
    let db_name = db::create_db_name(site_name);
    match host.database_exists(&db_name) {
        Ok(false) => Ok(db_name),
        Ok(true) => {
            error_line(&format!(
                "✗ Database '{db_name}' already exists for site '{site_name}'. Cannot update."
            ));
            error_line("  This may indicate a previous WordPress installation.");
            let advice = if is_closed(Path::new(root)) {
                let is_empty = host.database_is_empty(&db_name).unwrap_or(false);
                let maybe_used_by = wp_configs_naming_db(SITES_PATH, &db_name);
                interrupted_advice(&db_name, is_empty, &maybe_used_by)
            } else {
                vec!["  Please check and clean up any existing database if needed.".to_string()]
            };
            advice.iter().for_each(|line| error_line(line));
            Err(StepError::unchanged(ErrorCode::DatabaseExists))
        }
        Err(e) => {
            error_line(&format!("✗ Failed to check database existence: {e}"));
            error_line("  Cannot proceed without verifying database state.");
            Err(StepError::unchanged(database_check_code(&e)))
        }
    }
}

/// What to do about the database of a site that is still closed (pure): most likely e2sp
/// was killed right after it had made the database, which is empty then. How to drop it is
/// only told if it is, and if no `wp-config.php` was found that may use it.
///
/// # Arguments
///
/// * `db_name` - The database.
/// * `is_empty` - It is proven to hold nothing ([`db::database_is_empty`]).
/// * `maybe_used_by` - From [`wp_configs_naming_db`].
fn interrupted_advice(db_name: &str, is_empty: bool, maybe_used_by: &[String]) -> Vec<String> {
    if !is_empty {
        let line = "  A person must look first: it holds data, or e2sp cannot tell, so it is not what an interrupted --setup leaves.";
        return vec![line.to_string()];
    }
    if !maybe_used_by.is_empty() {
        let files = maybe_used_by.join(", ");
        return vec![format!(
            "  A person must look first: these files name it or cannot be read: {files}"
        )];
    }
    vec![
        "  Probably an interrupted --setup has left it: the site is still closed, the database is empty, and no wp-config.php was found that names it."
            .to_string(),
        format!(
            "  If nobody needs it, drop only it as MySQL root, then run the same e2sp command again: DROP DATABASE `{db_name}`;"
        ),
    ]
}

/// The stable code of a failed check for the database (pure):
/// `invalid_site_name` if the site's name makes no database name (too long),
/// else `database_failed`.
fn database_check_code(error: &DbError) -> ErrorCode {
    match error {
        DbError::InvalidDatabaseName(_) => ErrorCode::InvalidSiteName,
        _ => ErrorCode::DatabaseFailed,
    }
}

/// Downloads and extracts WordPress into the site directory `root`.
///
/// # Errors
///
/// See [`install_failure_code`]; some files may be there.
fn install_files(
    host: &impl WordpressHost,
    root: &str,
    url: &DownloadUrl,
) -> Result<(), StepError> {
    host.install_files(root, url).map_err(|e| {
        error_line(&format!("✗ Failed to install WordPress files: {e}"));
        if !e.is_not_closed() {
            error_line("  Ensure the site directory exists and is writable.");
        }
        StepError::partial(install_failure_code(&e))
    })?;
    out!("✓ WordPress files installed successfully in site directory");
    Ok(())
}

/// Creates the site's database `db_name`.
///
/// # Errors
///
/// `database_exists` if someone else created it after the check, else
/// `database_failed`.
fn create_database(host: &impl WordpressHost, db_name: &str) -> Result<(), StepError> {
    let created = host.create_database(db_name).map_err(|e| {
        error_line(&format!("✗ Failed to create database: {e}"));
        error_line("  WordPress files have been installed but database creation failed.");
        error_line("  You may need to manually clean up the WordPress files.");
        StepError::partial(match e {
            DbError::DatabaseExists(_) => ErrorCode::DatabaseExists,
            _ => ErrorCode::DatabaseFailed,
        })
    })?;
    out!("✓ Database '{}' created successfully", created);
    Ok(())
}

/// Writes `wp-config.php`, or drops the database that nothing would use then.
///
/// # Errors
///
/// `filesystem_failed`.
fn write_wp_config(host: &impl WordpressHost, root: &str, db_name: &str) -> Result<(), StepError> {
    host.write_wp_config(root, db_name).map_err(|e| {
        error_line(&format!("✗ Failed to create wp-config.php file: {e}"));
        print_leftover_hint(&e);
        error_line("  Attempting to clean up database...");
        drop_unused_database(host, db_name);
        error_line("  WordPress files remain in the directory and need manual cleanup.");
        StepError::partial(ErrorCode::FilesystemFailed)
    })?;
    out!("✓ WordPress configuration file (wp-config.php) created successfully");
    Ok(())
}

/// Drops the database this step created, reports and records it.
fn drop_unused_database(host: &impl WordpressHost, db_name: &str) {
    let dropped = host.drop_database(db_name);
    record_undone(drop_step(&dropped));
    match dropped {
        Ok(_) => out!("  Database '{}' has been removed.", db_name),
        Err(e) => {
            error_line(&format!(
                "  WARNING: Failed to remove database '{db_name}': {e}"
            ));
            error_line("  Manual cleanup of the database may be required.");
        }
    }
}

/// The rollback step of a dropped database (pure): it failed also if the grant
/// is still there, as in `spawn`.
fn drop_step(dropped: &Result<DropOutcome, DbError>) -> RollbackStep {
    let step = StepCode::Database;
    match dropped {
        Ok(DropOutcome::Clean) => RollbackStep::done(step),
        Ok(DropOutcome::GrantLeft) => RollbackStep::failed(step, GRANT_LEFT),
        Err(e) => RollbackStep::failed(step, &e.to_string()),
    }
}

/// Creates the uploads directory, which WordPress does not ship.
///
/// # Errors
///
/// `filesystem_failed`.
fn create_uploads_directory(host: &impl WordpressHost, root: &str) -> Result<(), StepError> {
    host.create_uploads_directory(root).map_err(|e| {
        error_line(&format!(
            "✗ Failed to create WordPress uploads directory: {e}"
        ));
        print_leftover_hint(&e);
        error_line("  WordPress is installed but media uploads will ask for FTP credentials.");
        StepError::partial(ErrorCode::FilesystemFailed)
    })?;
    out!("✓ WordPress uploads directory created successfully");
    Ok(())
}

/// Hands the tree to the web server, which did not write all of these files.
///
/// If that fails, no command to do it by hand is given: it would go by path, so root
/// would give away whatever somebody has put in the place of the site.
///
/// # Errors
///
/// `filesystem_failed`.
fn hand_over_files(host: &impl WordpressHost, root: &str) -> Result<(), StepError> {
    host.hand_over_files(root).map_err(|e| {
        error_line(&format!("✗ Failed to set site directory ownership: {e}"));
        error_line(&format!(
            "  WordPress is installed, but some files may not belong to {WEB_SERVER_USER}, so it may be unable to change them."
        ));
        error_line("  Look at the path named above first: somebody may have replaced it, e.g. by a symbolic link.");
        error_line(&format!(
            "  Once the real site is there, this lists those files: sudo find {root} ! -user {WEB_SERVER_USER}"
        ));
        StepError::partial(ErrorCode::FilesystemFailed)
    })?;
    out!("✓ Site files ownership set to {}", WEB_SERVER_USER);
    Ok(())
}

/// Prints [`leftover_hint`], if any, on stderr.
///
/// # Arguments
///
/// * `error` - The creation error, already reported.
fn print_leftover_hint(error: &FileCreationError) {
    if let Some(hint) = leftover_hint(error) {
        error_line(&hint);
    }
}

/// Refuses `update --wp` on a site that already has a `wp-config.php`, before
/// [`update_with_wordpress`] changes anything. One that only keeps the site closed, from
/// an interrupted `--wp --setup`, does not count ([`has_wp_config`]).
///
/// # Arguments
///
/// * `nginx_config` - The site being updated.
///
/// # Errors
///
/// `already_enabled` (already reported) when the file exists.
pub(super) fn refuse_existing_wordpress(nginx_config: &NginxConfig) -> Result<(), StepError> {
    if !has_wp_config(Path::new(&nginx_config.root)) {
        return Ok(());
    }
    let wp_config_path = format!("{}/wp-config.php", nginx_config.root);
    error_line(&format!(
        "✗ WordPress seems to already exist for site '{}'. Cannot update.",
        nginx_config.site_name
    ));
    error_line(&format!(
        "  Found existing wp-config.php at: {wp_config_path}"
    ));
    Err(StepError::already_enabled())
}

/// What the `update --wp` step tells the user to do after installing the
/// WordPress files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WpNextSteps {
    /// No `--setup`: finish the install in the browser wizard.
    Wizard,
    /// The same on a site that is served over HTTPS: the wizard stores the URL
    /// it was opened with.
    HttpsWizard,
    /// `--setup`: WP-CLI finishes it after the update; the login summary
    /// replaces the wizard hint.
    AutomaticSetup,
}

impl WpNextSteps {
    /// Picks the variant for `update`.
    ///
    /// # Arguments
    ///
    /// * `setup` - `--setup` was passed.
    pub(super) fn for_setup(setup: bool) -> Self {
        if setup {
            Self::AutomaticSetup
        } else {
            Self::Wizard
        }
    }

    /// Who may reach the new WordPress until then (pure).
    pub(super) fn access(self) -> Access {
        match self {
            Self::Wizard | Self::HttpsWizard => Access::Open,
            Self::AutomaticSetup => Access::Closed,
        }
    }

    /// The wizard's HTTPS address instead of the other one, if `serves_https` says
    /// that it works; not asked if no address is printed.
    pub(super) fn with_https_if(self, serves_https: impl FnOnce() -> bool) -> Self {
        match self {
            Self::Wizard if serves_https() => Self::HttpsWizard,
            other => other,
        }
    }

    /// Lines printed after the WordPress files are installed (pure).
    ///
    /// # Arguments
    ///
    /// * `site_name` - The updated site.
    fn lines(self, site_name: &str) -> Vec<String> {
        let scheme = match self {
            Self::Wizard => "http",
            Self::HttpsWizard => "https",
            Self::AutomaticSetup => {
                let text = "  WordPress setup (--setup) runs once the update is applied.";
                return vec![text.to_string()];
            }
        };
        vec![
            String::new(),
            "  Next steps:".to_string(),
            format!("  1. Navigate to {scheme}://{site_name} to complete WordPress setup"),
            "  2. Follow the installation wizard to set up your admin account".to_string(),
            "  3. Configure your site settings and install themes/plugins as needed".to_string(),
        ]
    }

    /// Prints [`WpNextSteps::lines`].
    fn print(self, site_name: &str) {
        self.lines(site_name).iter().for_each(|line| out!("{line}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::build_spawn_config;
    use crate::cli::outcome::SiteState::{Partial, Unchanged};
    use crate::cli::update_steps::{StepFailure, ver};
    use crate::utils::diag;
    use crate::utils::wp_guard;
    use std::cell::RefCell;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_refuse_existing_wordpress_only_with_wp_config() {
        let tmp = TempDir::new().unwrap();
        let mut config = build_spawn_config("x.com", false, ver("8.5"));
        config.root = tmp.path().to_string_lossy().into_owned();
        assert_eq!(refuse_existing_wordpress(&config), Ok(()));
        fs::write(tmp.path().join("wp-config.php"), "<?php").unwrap();
        assert_eq!(
            refuse_existing_wordpress(&config),
            Err(StepError::already_enabled())
        );
    }

    #[test]
    fn test_wp_next_steps_wizard_hint_is_unchanged_without_setup() {
        assert_eq!(WpNextSteps::for_setup(false), WpNextSteps::Wizard);
        assert_eq!(
            WpNextSteps::Wizard.lines("x.com"),
            [
                "",
                "  Next steps:",
                "  1. Navigate to http://x.com to complete WordPress setup",
                "  2. Follow the installation wizard to set up your admin account",
                "  3. Configure your site settings and install themes/plugins as needed",
            ]
        );
    }

    #[test]
    fn the_wizard_is_opened_over_https_only_if_that_works() {
        let wizard = WpNextSteps::Wizard;
        assert_eq!(wizard.with_https_if(|| false), wizard);
        let https = wizard.with_https_if(|| true);
        assert!(https.lines("x.com")[2].contains(" https://x.com "));
        let with_setup = WpNextSteps::AutomaticSetup;
        let unasked = with_setup.with_https_if(|| panic!("asked"));
        assert_eq!(unasked, with_setup);
    }

    #[test]
    fn test_wp_next_steps_with_setup_drops_the_wizard_hint() {
        assert_eq!(WpNextSteps::for_setup(true), WpNextSteps::AutomaticSetup);
        let lines = WpNextSteps::AutomaticSetup.lines("x.com");
        assert!(lines.iter().all(|l| !l.contains("wizard")), "{lines:?}");
        assert!(lines[0].contains("--setup"), "{lines:?}");
    }

    /// Where [`FakeHost`] fails. The parts run in this order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Part {
        /// `check_root` refuses the site root.
        Root,
        /// `database_exists` says yes.
        DatabaseTaken,
        /// `database_exists` fails.
        DatabaseCheck,
        /// `install_files` fails at the download.
        Files,
        /// `install_files` cannot write to the site directory.
        Unpack,
        /// `create_database` finds it taken.
        DatabaseTakenMeanwhile,
        /// `create_database` fails.
        Database,
        /// `write_wp_config` fails.
        WpConfig,
        /// `create_uploads_directory` fails.
        Uploads,
        /// `hand_over_files` fails.
        Owner,
        /// Nothing fails.
        Nothing,
    }

    /// A host that fails at one part and records which others ran.
    struct FakeHost {
        /// The part that fails.
        fails: Part,
        /// Calls, by function name.
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeHost {
        /// A host failing at `fails`.
        fn new(fails: Part) -> Self {
            let calls = RefCell::default();
            Self { fails, calls }
        }

        /// Records `call`; an error if `part` is to fail.
        fn part(&self, call: &'static str, part: Part) -> Result<(), FileCreationError> {
            self.calls.borrow_mut().push(call);
            if self.fails == part {
                return Err(FileCreationError::FileWriteFailed("injected".into()));
            }
            Ok(())
        }
    }

    /// A database error that says nothing about the name.
    fn no_server() -> DbError {
        DbError::ConnectionError("injected".into())
    }

    impl WordpressHost for FakeHost {
        fn check_root(&self, _: &str) -> Result<(), FileCreationError> {
            self.part("root", Part::Root)
        }

        fn database_exists(&self, _: &str) -> Result<bool, DbError> {
            self.part("check", Part::DatabaseCheck)
                .map_err(|_| no_server())?;
            Ok(self.fails == Part::DatabaseTaken)
        }

        fn database_is_empty(&self, _: &str) -> Result<bool, DbError> {
            Err(no_server())
        }

        fn install_files(&self, _: &str, _: &DownloadUrl) -> Result<(), FileCreationError> {
            if self.fails == Part::Files {
                self.calls.borrow_mut().push("files");
                return Err(FileCreationError::DownloadFailed("injected".into()));
            }
            self.part("files", Part::Unpack)
        }

        fn create_database(&self, db_name: &str) -> Result<String, DbError> {
            self.part("create", Part::Database)
                .map_err(|_| no_server())?;
            if self.fails == Part::DatabaseTakenMeanwhile {
                return Err(DbError::DatabaseExists(db_name.into()));
            }
            Ok(db_name.into())
        }

        fn drop_database(&self, _: &str) -> Result<DropOutcome, DbError> {
            self.calls.borrow_mut().push("drop");
            Err(no_server())
        }

        fn write_wp_config(&self, _: &str, _: &str) -> Result<(), FileCreationError> {
            self.part("config", Part::WpConfig)
                .map_err(|cause| FileCreationError::Leftover {
                    cause: Box::new(cause),
                    path: "/x/wp-config.php".into(),
                    reason: "injected".into(),
                })
        }

        fn create_uploads_directory(&self, _: &str) -> Result<(), FileCreationError> {
            self.part("uploads", Part::Uploads)
        }

        fn hand_over_files(&self, _: &str) -> Result<(), FileCreationError> {
            self.part("owner", Part::Owner)
        }
    }

    /// The step on an empty site directory with a host failing at `fails`: its
    /// result, the calls and the recorded error lines.
    fn run_failing(fails: Part) -> (Result<(), StepError>, Vec<&'static str>, String) {
        let tmp = TempDir::new().unwrap();
        let mut config = build_spawn_config("x.com", false, ver("8.5"));
        config.root = tmp.path().to_string_lossy().into_owned();
        let host = FakeHost::new(fails);
        let url = DownloadUrl::default();
        let result = update_with_wordpress(&host, &config, WpNextSteps::Wizard, &url);
        let lines = diag::take_error_lines().join("\n");
        (result, host.calls.into_inner(), lines)
    }

    /// Every failing part: code, state, and nothing runs after it.
    #[test]
    fn each_part_fails_with_its_code_and_state() {
        use ErrorCode::*;
        let calls = [
            "root", "check", "files", "create", "config", "uploads", "owner",
        ];
        for (part, code, state, ran) in [
            (Part::Root, FilesystemFailed, Unchanged, 1),
            (Part::DatabaseTaken, DatabaseExists, Unchanged, 2),
            (Part::DatabaseCheck, DatabaseFailed, Unchanged, 2),
            (Part::Files, WordpressDownloadFailed, Partial, 3),
            (Part::Unpack, FilesystemFailed, Partial, 3),
            (Part::DatabaseTakenMeanwhile, DatabaseExists, Partial, 4),
            (Part::Database, DatabaseFailed, Partial, 4),
            (Part::Uploads, FilesystemFailed, Partial, 6),
            (Part::Owner, FilesystemFailed, Partial, 7),
        ] {
            let (result, called, lines) = run_failing(part);
            let expected = StepError {
                failure: StepFailure::ConfigIntact,
                code,
                state,
            };
            assert_eq!(result, Err(expected), "{part:?}");
            assert_eq!(called, calls[..ran], "{part:?}");
            assert!(lines.starts_with("✗ "), "{part:?}: {lines}");
        }
        assert_eq!(
            run_failing(Part::Nothing),
            (Ok(()), calls.to_vec(), String::new())
        );
    }

    /// Without `wp-config.php` nothing uses the database, so it is dropped; if
    /// that fails too, the text names it.
    #[test]
    fn a_failed_wp_config_drops_the_database() {
        let (result, called, lines) = run_failing(Part::WpConfig);
        assert_eq!(result, Err(StepError::partial(ErrorCode::FilesystemFailed)));
        assert_eq!(
            called,
            ["root", "check", "files", "create", "config", "drop"]
        );
        assert!(
            lines.contains("WARNING: Failed to remove database 'wp_x_com': "),
            "{lines}"
        );
        // What the failed write itself left is named too.
        assert!(lines.contains("\n  Remove '/x/wp-config.php'"), "{lines}");
    }

    #[test]
    fn a_dropped_database_is_taken_back() {
        let step = StepCode::Database;
        for (dropped, expected) in [
            (Ok(DropOutcome::Clean), RollbackStep::done(step)),
            (
                Ok(DropOutcome::GrantLeft),
                RollbackStep::failed(step, GRANT_LEFT),
            ),
            (
                Err(no_server()),
                RollbackStep::failed(step, &no_server().to_string()),
            ),
        ] {
            assert_eq!(drop_step(&dropped), expected);
        }
        diag::take_undone();
        assert!(run_failing(Part::WpConfig).0.is_err());
        assert_eq!(diag::take_undone(), [drop_step(&Err(no_server()))]);
        // Files stay, and nothing else is there to take back.
        assert!(run_failing(Part::Uploads).0.is_err());
        assert_eq!(diag::take_undone(), []);
    }

    #[test]
    fn a_symlink_in_the_way_is_refused_first() {
        let tmp = TempDir::new().unwrap();
        std::os::unix::fs::symlink("/tmp", tmp.path().join("wp-content")).unwrap();
        let mut config = build_spawn_config("x.com", false, ver("8.5"));
        config.root = tmp.path().to_string_lossy().into_owned();
        let host = FakeHost::new(Part::Nothing);
        assert_eq!(
            check_wordpress_fits(&host, &config),
            Err(StepError::unchanged(ErrorCode::FilesystemFailed))
        );
        assert_eq!(*host.calls.borrow(), ["root"]);
    }

    #[test]
    fn a_name_too_long_for_a_database_is_the_names_fault() {
        let too_long = db::validate_db_name(&"x".repeat(65)).unwrap_err();
        assert_eq!(database_check_code(&too_long), ErrorCode::InvalidSiteName);
        assert_eq!(database_check_code(&no_server()), ErrorCode::DatabaseFailed);
    }

    /// Closed to visitors only if e2sp itself finishes the installation.
    #[test]
    fn only_a_setup_closes_the_new_wordpress() {
        assert_eq!(WpNextSteps::for_setup(false).access(), Access::Open);
        assert_eq!(WpNextSteps::HttpsWizard.access(), Access::Open);
        assert_eq!(WpNextSteps::for_setup(true).access(), Access::Closed);
    }

    /// The command only if nobody seems to use the database, and never as proven unused.
    #[test]
    fn a_database_that_an_interrupted_setup_left_has_a_way_out() {
        let free = interrupted_advice("wp_x_com", true, &[]).join("\n");
        assert!(free.contains("the database is empty"), "{free}");
        assert!(free.ends_with(": DROP DATABASE `wp_x_com`;"), "{free}");
        let used = interrupted_advice("wp_x_com", true, &["/a".into(), "/b".into()]);
        let used = used.join("\n");
        assert!(used.ends_with("cannot be read: /a, /b") && !used.contains("DROP"));
        let full = interrupted_advice("wp_x_com", false, &[]).join("\n");
        assert!(full.contains("A person must look first"), "{full}");
        assert!(!full.contains("DROP"), "{full}");
    }

    /// PHP has to be restarted: the site directory is fine.
    #[test]
    fn a_site_that_php_does_not_close_has_its_own_code() {
        let error = |cause| FileCreationError::DownloadLeft {
            cause: Box::new(cause),
            path: "/x".into(),
        };
        let not_closed = FileCreationError::NotClosed("restart it".into());
        assert_eq!(not_closed.to_string(), "restart it");
        assert_eq!(
            install_failure_code(&error(not_closed)),
            ErrorCode::PhpUnavailable
        );
        let other = FileCreationError::FileWriteFailed("x".into());
        assert_eq!(
            install_failure_code(&error(other)),
            ErrorCode::FilesystemFailed
        );
    }

    /// What an interrupted `--wp --setup` left does not keep `--wp` from going on.
    #[test]
    fn a_site_that_is_only_closed_has_no_wordpress_yet() {
        let tmp = TempDir::new().unwrap();
        let mut config = build_spawn_config("x.com", false, ver("8.5"));
        config.root = tmp.path().to_string_lossy().into_owned();
        wp_guard::close_new_site(tmp.path()).unwrap();
        assert_eq!(refuse_existing_wordpress(&config), Ok(()));
    }
}
