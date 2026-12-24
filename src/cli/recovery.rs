//! What a failed `spawn` leaves behind: the `state`, `recovery` and `rollback`
//! of its error (pure). `update` shares the commands. Contract and reasons: `docs/plans/json-output.md`, J2.1.

use std::collections::BTreeSet;

use crate::cli::outcome::{RollbackStep, SiteState, StepCode};
use crate::cli::setup::update::shell_quote;
use crate::nginx::config::NginxConfig;
use crate::utils::acme_dir::KeyType;
use crate::utils::db::{LeftByCreate, drop_statement, manual_revoke_sql};
use crate::utils::sites::FileCreationError;

/// Something this run made and did not remove. The order is the one in which
/// `recovery` removes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Left {
    /// A database of this name and the grant on it.
    Database(String),
    /// The grant on a dropped database of this name.
    Grant(String),
    /// Maybe a database, but nothing proves that this run created it: no
    /// command, a person must look.
    UnknownDatabase,
    /// The acme.sh registration for this type of key.
    AcmeRegistration(KeyType),
    /// The webroot of an acme.sh registration that is older than this run: no
    /// command, as removing the registration would take what is not this run's.
    /// The step's message has the line to put back.
    ChangedAcmeWebroot,
    /// The site directory.
    SiteDirectory,
    /// The site directory, where others than root can replace it or a directory
    /// above it: no command, as `rm -r` goes by path and would remove what they
    /// put there. A person must look.
    ExposedSiteDirectory,
    /// The SSL directory.
    SslDirectory,
    /// The private directory of the WordPress download, by path.
    DownloadDirectory(String),
    /// The nginx config file.
    NginxConfig,
    /// nginx may still serve the site.
    NginxReload,
}

impl Left {
    /// What a failed creation left, by the path in its error.
    ///
    /// # Arguments
    ///
    /// * `error` - Why the file or directory was not created.
    /// * `config` - The spawn's config, i.e. its paths.
    ///
    /// # Returns
    ///
    /// `None` if nothing is left. A file inside the site directory counts as
    /// the site directory.
    pub fn by_creation(error: &FileCreationError, config: &NginxConfig) -> Option<Self> {
        match error {
            FileCreationError::DownloadLeft { path, .. } => {
                Some(Self::DownloadDirectory(path.clone()))
            }
            FileCreationError::Leftover { path, .. } => {
                Some(if *path == config.nginx_config_file_path {
                    Self::NginxConfig
                } else if config.ssl_root.as_ref() == Some(path) {
                    Self::SslDirectory
                } else {
                    Self::SiteDirectory
                })
            }
            FileCreationError::InvalidPath(_)
            | FileCreationError::InsufficientPermissions(_)
            | FileCreationError::DirectoryCreationFailed(_)
            | FileCreationError::FileWriteFailed(_)
            | FileCreationError::DownloadFailed(_)
            | FileCreationError::PermissionSetFailed(_)
            | FileCreationError::NotClosed(_)
            | FileCreationError::PathTraversal(_) => None,
        }
    }

    /// What a failed creation of the database `name` left.
    ///
    /// # Arguments
    ///
    /// * `left` - From [`crate::utils::db::CreateFailure`].
    /// * `name` - The database.
    pub fn by_create_database(left: LeftByCreate, name: &str) -> Self {
        match left {
            LeftByCreate::Database => Self::Database(name.to_string()),
            LeftByCreate::Grant => Self::Grant(name.to_string()),
            LeftByCreate::Unknown => Self::UnknownDatabase,
        }
    }

    /// The same, but [`Self::ExposedSiteDirectory`] for a site directory that
    /// others can replace.
    ///
    /// # Arguments
    ///
    /// * `out_of_reach` - Whether they cannot
    ///   ([`crate::utils::safe_dir::is_out_of_reach`]).
    pub fn or_exposed(self, out_of_reach: bool) -> Self {
        match self {
            Self::SiteDirectory if !out_of_reach => Self::ExposedSiteDirectory,
            left => left,
        }
    }

    /// The rollback step that removes it. `None`: no step does.
    pub fn removed_by(&self) -> Option<StepCode> {
        match self {
            Self::Database(_) | Self::Grant(_) => Some(StepCode::Database),
            Self::AcmeRegistration(_) | Self::ChangedAcmeWebroot => {
                Some(StepCode::AcmeRegistration)
            }
            Self::SiteDirectory | Self::ExposedSiteDirectory => Some(StepCode::SiteDirectory),
            Self::SslDirectory => Some(StepCode::SslDirectory),
            Self::NginxConfig => Some(StepCode::NginxConfig),
            Self::NginxReload => Some(StepCode::NginxReload),
            Self::UnknownDatabase | Self::DownloadDirectory(_) => None,
        }
    }

    /// The shell commands that remove it, reloading nginx aside.
    ///
    /// # Arguments
    ///
    /// * `config` - The spawn's config.
    /// * `acme` - Path of acme.sh.
    fn commands(&self, config: &NginxConfig, acme: &str) -> Vec<String> {
        let mysql = |sql: String| format!("mysql -e {}", shell_quote(&sql));
        let remove = |path: &str| format!("rm -r {}", shell_quote(path));
        match self {
            Self::Database(name) => {
                vec![mysql(drop_statement(name)), mysql(manual_revoke_sql(name))]
            }
            Self::Grant(name) => vec![mysql(manual_revoke_sql(name))],
            Self::AcmeRegistration(key_type) => {
                vec![key_type.removal_command(&shell_quote(acme), &config.site_name)]
            }
            Self::SiteDirectory => vec![remove(&config.root)],
            Self::SslDirectory => config.ssl_root.as_deref().map(remove).into_iter().collect(),
            Self::DownloadDirectory(path) => vec![remove(path)],
            Self::NginxConfig => {
                vec![format!(
                    "rm {}",
                    shell_quote(&config.nginx_config_file_path)
                )]
            }
            Self::UnknownDatabase
            | Self::ChangedAcmeWebroot
            | Self::ExposedSiteDirectory
            | Self::NginxReload => Vec::new(),
        }
    }
}

/// Makes nginx load the configuration as it is now, e.g. drop a site whose
/// config is gone; always the last command.
pub const RELOAD_NGINX: &str = "nginx -t && nginx -s reload";

/// What a rollback did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Rollback {
    /// Its steps, in the order they ran.
    pub steps: Vec<RollbackStep>,
    /// What it could not remove.
    pub left: Vec<Left>,
}

impl Rollback {
    /// Records a step that removed its thing.
    pub fn done(&mut self, step: StepCode) {
        self.steps.push(RollbackStep::done(step));
    }

    /// Records a step that failed.
    ///
    /// # Arguments
    ///
    /// * `step` - The step.
    /// * `left` - What stays.
    /// * `cause` - Why, for people.
    pub fn failed(&mut self, step: StepCode, left: Left, cause: &str) {
        self.failed_leaving(step, vec![left], cause);
    }

    /// [`Self::failed`] for a step that left more than one thing.
    pub fn failed_leaving(&mut self, step: StepCode, left: Vec<Left>, cause: &str) {
        self.steps.push(RollbackStep::failed(step, cause));
        self.left.extend(left);
    }

    /// Whether `step` ran and removed its thing.
    fn removed(&self, step: StepCode) -> bool {
        self.steps
            .iter()
            .any(|entry| entry.step() == step && entry.is_ok())
    }
}

/// What a failed run tells about the host after its rollback.
#[derive(Debug, PartialEq, Eq)]
pub struct Aftermath {
    /// `error.state`.
    pub state: SiteState,
    /// `error.recovery`.
    pub recovery: Vec<String>,
    /// `error.rollback`.
    pub rollback: Option<Vec<RollbackStep>>,
}

impl Aftermath {
    /// Judges a failed `spawn`.
    ///
    /// # Arguments
    ///
    /// * `rollback` - What was reverted; `None` if there was nothing to revert.
    /// * `left` - What the failed step itself left, unknown to the rollback
    ///   unless a wider step removed it.
    /// * `panicked` - The failed step ended in a panic, so nobody knows what it
    ///   left.
    /// * `config` - The spawn's config.
    /// * `acme` - Path of acme.sh.
    pub fn new(
        rollback: Option<Rollback>,
        left: Option<Left>,
        panicked: bool,
        config: &NginxConfig,
        acme: &str,
    ) -> Self {
        let changed = rollback.is_some();
        let rollback = rollback.unwrap_or_default();
        let left = left.filter(|left| left.removed_by().is_none_or(|step| !rollback.removed(step)));
        let left: BTreeSet<Left> = rollback.left.into_iter().chain(left).collect();
        Self {
            state: state_after(changed, left.is_empty() && !panicked),
            recovery: recovery_commands(&left, config, acme),
            rollback: changed.then_some(rollback.steps),
        }
    }
}

/// `error.state` of a failed `spawn`.
///
/// # Arguments
///
/// * `changed` - A step had been completed, i.e. there was a rollback.
/// * `clean` - It is proven that nothing is left.
fn state_after(changed: bool, clean: bool) -> SiteState {
    match (clean, changed) {
        (false, _) => SiteState::Partial,
        (true, true) => SiteState::RolledBack,
        (true, false) => SiteState::Unchanged,
    }
}

/// The commands that remove `left`, in order. nginx is reloaded last, also
/// when only its config stayed: the rollback does not reload it then.
///
/// # Arguments
///
/// * `left` - What stays.
/// * `config` - The site's config.
/// * `acme` - Path of acme.sh.
pub fn recovery_commands(left: &BTreeSet<Left>, config: &NginxConfig, acme: &str) -> Vec<String> {
    let mut commands: Vec<String> = left
        .iter()
        .flat_map(|left| left.commands(config, acme))
        .collect();
    if left.contains(&Left::NginxConfig) || left.contains(&Left::NginxReload) {
        commands.push(RELOAD_NGINX.to_string());
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::{SpawnSteps, build_spawn_config};
    use crate::cli::spawn::spawn_site;
    use crate::constants::ACME_CONFIG_HOME;
    use crate::test_support::{
        db_client, e2e_image_or_skip, fake_or_pebble_acme_or_skip, root_test_lock,
    };
    use crate::utils::acme_bin::{AcmeBinary, acme_binary};
    use crate::utils::acme_dir::{AcmeDir, EarlierRegistrations};
    use crate::utils::db::create_site_database;
    use crate::utils::php::PhpVersion;
    use crate::utils::sites::revert_site_spawn;
    use std::path::Path;
    use std::process::Command;

    /// The site of every test here.
    const SITE: &str = "shop.example.com";

    /// Its database.
    const DB: &str = "wp_shop_example_com";

    /// Path of acme.sh in every test here.
    const ACME: &str = "/root/.acme.sh/acme.sh";

    /// The config of [`SITE`] with SSL.
    fn config() -> NginxConfig {
        let paths = ["/var/www/html", "/etc/nginx/conf.d"].map(String::from);
        let [sites, conf_d] = paths;
        NginxConfig::new(SITE.into(), sites, conf_d, true)
    }

    /// [`Aftermath::new`] without a panic.
    fn judge(rollback: Option<Rollback>, left: Option<Left>) -> Aftermath {
        Aftermath::new(rollback, left, false, &config(), ACME)
    }

    /// A rollback in which `done` worked and `failed` did not.
    fn rollback(done: &[StepCode], failed: &[(StepCode, Left)]) -> Rollback {
        let mut rollback = Rollback::default();
        done.iter().for_each(|&step| rollback.done(step));
        for (step, left) in failed {
            rollback.failed(*step, left.clone(), "x");
        }
        rollback
    }

    /// A [`FileCreationError::Leftover`] at `path`.
    fn leftover(path: &str) -> FileCreationError {
        FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("full".into())),
            path: path.into(),
            reason: "busy".into(),
        }
    }

    #[test]
    fn nothing_done_and_nothing_left_is_unchanged() {
        let unchanged = Aftermath {
            state: SiteState::Unchanged,
            recovery: Vec::new(),
            rollback: None,
        };
        assert_eq!(judge(None, None), unchanged);
    }

    #[test]
    fn a_clean_rollback_is_rolled_back() {
        let steps = [StepCode::SiteDirectory, StepCode::NginxConfig];
        let after = judge(Some(rollback(&steps, &[])), None);
        assert_eq!(after.state, SiteState::RolledBack);
        assert_eq!(after.recovery, [""; 0]);
        assert_eq!(after.rollback, Some(steps.map(RollbackStep::done).into()));
    }

    /// `rm -r` would remove what others have put there meanwhile.
    #[test]
    fn an_exposed_site_directory_gets_no_command() {
        let own = Left::SiteDirectory.or_exposed(true);
        assert_eq!(own, Left::SiteDirectory);
        assert_eq!(Left::NginxConfig.or_exposed(false), Left::NginxConfig);
        let exposed = Left::SiteDirectory.or_exposed(false);
        let after = judge(
            Some(rollback(&[], &[(StepCode::SiteDirectory, exposed)])),
            None,
        );
        assert_eq!(after.state, SiteState::Partial);
        assert_eq!(after.recovery, [""; 0]);
    }

    /// However clean the rollback was, and also without one.
    #[test]
    fn after_a_panic_it_is_partial() {
        for reverted in [None, Some(rollback(&[StepCode::NginxConfig], &[]))] {
            let after = Aftermath::new(reverted, None, true, &config(), ACME);
            assert_eq!(after.state, SiteState::Partial);
            assert_eq!(after.recovery, [""; 0]);
        }
    }

    /// Each leftover alone: always partial, and exactly its commands.
    #[test]
    fn every_failed_rollback_step_is_partial_and_has_its_command() {
        let revoke = format!("mysql -e {}", shell_quote(&manual_revoke_sql(DB)));
        let drop = format!("mysql -e 'DROP DATABASE IF EXISTS `{DB}`'");
        let reload = "nginx -t && nginx -s reload".to_string();
        for (step, left, commands) in [
            (
                StepCode::Database,
                Left::Database(DB.into()),
                vec![drop, revoke.clone()],
            ),
            (StepCode::Database, Left::Grant(DB.into()), vec![revoke]),
            (
                StepCode::AcmeRegistration,
                Left::AcmeRegistration(KeyType::Rsa),
                vec![format!("{ACME} --remove -d {SITE}")],
            ),
            (
                StepCode::AcmeRegistration,
                Left::AcmeRegistration(KeyType::Ecc),
                vec![format!("{ACME} --remove -d {SITE} --ecc")],
            ),
            // Not this run's to remove.
            (StepCode::AcmeRegistration, Left::ChangedAcmeWebroot, vec![]),
            (
                StepCode::SiteDirectory,
                Left::SiteDirectory,
                vec![format!("rm -r /var/www/html/{SITE}")],
            ),
            (
                StepCode::SslDirectory,
                Left::SslDirectory,
                vec![format!("rm -r /etc/nginx/ssl/{SITE}")],
            ),
            (
                StepCode::NginxConfig,
                Left::NginxConfig,
                vec![format!("rm /etc/nginx/conf.d/{SITE}.conf"), reload.clone()],
            ),
            (StepCode::NginxReload, Left::NginxReload, vec![reload]),
        ] {
            let after = judge(Some(rollback(&[], &[(step, left.clone())])), None);
            assert_eq!(after.state, SiteState::Partial, "{left:?}");
            assert_eq!(after.recovery, commands, "{left:?}");
            // Same if the failed step left it and the rollback knew nothing.
            let after = judge(Some(Rollback::default()), Some(left.clone()));
            assert_eq!(after.state, SiteState::Partial, "{left:?}");
            assert_eq!(after.recovery, commands, "{left:?}");
        }
    }

    #[test]
    fn commands_are_in_the_fixed_order_with_one_reload_at_the_end() {
        // As the rollback finds them: the last step first.
        let failed = [
            (StepCode::NginxConfig, Left::NginxConfig),
            (StepCode::SiteDirectory, Left::SiteDirectory),
            (StepCode::SslDirectory, Left::SslDirectory),
            (
                StepCode::AcmeRegistration,
                Left::AcmeRegistration(KeyType::Rsa),
            ),
            (StepCode::Database, Left::Database(DB.into())),
            (StepCode::NginxReload, Left::NginxReload),
        ];
        let after = judge(Some(rollback(&[], &failed)), None);
        let starts = [
            "mysql -e 'DROP ",
            "mysql -e 'SET @revoke",
            ACME,
            "rm -r /var/www/html/",
            "rm -r /etc/nginx/ssl/",
            "rm /etc/nginx/conf.d/",
            "nginx -t && nginx -s reload",
        ];
        assert_eq!(after.recovery.len(), starts.len(), "{after:#?}");
        for (command, start) in after.recovery.iter().zip(starts) {
            assert!(command.starts_with(start), "{command} / {start}");
        }
        assert_eq!(after.rollback.unwrap().len(), failed.len());
    }

    /// A path with a space or a quote stays one word.
    #[test]
    fn the_path_of_acme_sh_is_quoted() {
        let left = BTreeSet::from([Left::AcmeRegistration(KeyType::Rsa)]);
        assert_eq!(
            recovery_commands(&left, &config(), "/opt/it's me/acme.sh"),
            [format!(r"'/opt/it'\''s me/acme.sh' --remove -d {SITE}")]
        );
    }

    /// The config file is left before any step was completed.
    #[test]
    fn a_leftover_without_a_rollback_is_partial() {
        let after = judge(None, Some(Left::NginxConfig));
        assert_eq!(after.state, SiteState::Partial);
        assert_eq!(after.recovery.len(), 2);
        assert_eq!(after.rollback, None);
    }

    /// `wp-config.php` lies in the site directory: gone if that was removed,
    /// named once if not.
    #[test]
    fn a_leftover_the_rollback_removed_does_not_count() {
        let error = leftover(&format!("/var/www/html/{SITE}/wp-config.php"));
        let left = Left::by_creation(&error, &config());
        assert_eq!(left, Some(Left::SiteDirectory));

        let removed = rollback(&[StepCode::SiteDirectory], &[]);
        assert_eq!(
            judge(Some(removed), left.clone()).state,
            SiteState::RolledBack
        );

        let failed = rollback(&[], &[(StepCode::SiteDirectory, Left::SiteDirectory)]);
        let after = judge(Some(failed), left);
        assert_eq!(after.state, SiteState::Partial);
        assert_eq!(after.recovery, [format!("rm -r /var/www/html/{SITE}")]);
    }

    /// Only its own step removes something: a grant stays although every other
    /// step worked.
    #[test]
    fn a_leftover_counts_whatever_else_the_rollback_removed() {
        let done = [StepCode::SiteDirectory, StepCode::NginxConfig];
        let left = Left::by_create_database(LeftByCreate::Grant, DB);
        let after = judge(Some(rollback(&done, &[])), Some(left));
        assert_eq!(after.state, SiteState::Partial);
        let revoke = format!("mysql -e {}", shell_quote(&manual_revoke_sql(DB)));
        assert_eq!(after.recovery, [revoke]);
    }

    /// It may be someone else's: never dropped by a command of ours.
    #[test]
    fn a_database_of_unknown_origin_is_partial_without_a_command() {
        let left = Left::by_create_database(LeftByCreate::Unknown, DB);
        let after = judge(Some(rollback(&[StepCode::NginxConfig], &[])), Some(left));
        assert_eq!(after.state, SiteState::Partial);
        assert_eq!(after.recovery, [""; 0]);
    }

    #[test]
    fn a_failed_create_names_what_it_left() {
        for (left, expected) in [
            (LeftByCreate::Database, Left::Database(DB.into())),
            (LeftByCreate::Grant, Left::Grant(DB.into())),
            (LeftByCreate::Unknown, Left::UnknownDatabase),
        ] {
            assert_eq!(Left::by_create_database(left, DB), expected);
        }
    }

    #[test]
    fn a_leftover_is_recognised_by_its_path() {
        let config = config();
        let by_path = |path: &str| Left::by_creation(&leftover(path), &config);
        for (path, left) in [
            (&config.nginx_config_file_path, Left::NginxConfig),
            (&config.root, Left::SiteDirectory),
            (config.ssl_root.as_ref().unwrap(), Left::SslDirectory),
        ] {
            assert_eq!(by_path(path), Some(left), "{path}");
        }
        let plain = FileCreationError::FileWriteFailed("full".into());
        assert_eq!(Left::by_creation(&plain, &config), None);
    }

    /// No rollback step knows the download directory.
    #[test]
    fn a_download_directory_that_stays_is_partial() {
        let error = FileCreationError::DownloadLeft {
            cause: Box::new(FileCreationError::FileWriteFailed("x".into())),
            path: "/tmp/e2sp-wp-download-1-2".into(),
        };
        let left = Left::by_creation(&error, &config());
        let after = judge(Some(rollback(&[StepCode::SiteDirectory], &[])), left);
        assert_eq!(after.state, SiteState::Partial);
        assert_eq!(after.recovery, ["rm -r /tmp/e2sp-wp-download-1-2"]);
    }

    // ===== As root, with the real nginx, database server and acme.sh =====

    /// The site the root tests create.
    const ROOT_SITE: &str = "recovery.e2sp.test";

    /// Its database.
    const ROOT_DB: &str = "wp_recovery_e2sp_test";

    /// Everything a `spawn` can leave.
    fn everything() -> BTreeSet<Left> {
        BTreeSet::from([
            Left::Database(ROOT_DB.into()),
            Left::AcmeRegistration(KeyType::Ecc),
            Left::SiteDirectory,
            Left::SslDirectory,
            Left::NginxConfig,
            Left::NginxReload,
        ])
    }

    /// [`ROOT_SITE`] with a certificate and a database; removed on drop.
    struct Made(NginxConfig);

    impl Made {
        /// Creates it with `spawn` itself.
        fn new() -> Self {
            let php = PhpVersion::default_version();
            let made = Self(build_spawn_config(ROOT_SITE, true, php));
            assert_eq!(made.leftovers(), [""; 0]);
            assert!(spawn_site(ROOT_SITE, true, None, php, None).is_ok());
            assert_eq!(create_site_database(ROOT_DB), Ok(ROOT_DB.to_string()));
            assert_eq!(made.leftovers().len(), 5);
            made
        }

        /// What exists of it.
        fn leftovers(&self) -> Vec<String> {
            let paths = [
                self.0.nginx_config_file_path.clone(),
                self.0.root.clone(),
                self.0.ssl_dir(),
                format!("/root/.acme.sh/{ROOT_SITE}_ecc/{ROOT_SITE}.conf"),
            ];
            let exists = |path: &String| std::fs::symlink_metadata(path).is_ok();
            let mut found: Vec<String> = paths.into_iter().filter(exists).collect();
            found.extend(database_or_grant().then(|| ROOT_DB.to_string()));
            found
        }
    }

    impl Drop for Made {
        /// Removes what a failed test left, then what acme.sh always keeps.
        fn drop(&mut self) {
            if !self.leftovers().is_empty() {
                let commands = recovery_commands(&everything(), &self.0, &acme());
                commands.iter().for_each(|command| _ = run(command));
            }
            let _ = std::fs::remove_dir_all(format!("/root/.acme.sh/{ROOT_SITE}_ecc"));
        }
    }

    /// Path of the acme.sh in use.
    fn acme() -> String {
        match acme_binary() {
            AcmeBinary::Found(path) => path.display().to_string(),
            other => panic!("{other:?}"),
        }
    }

    /// Runs `command` as pasted into a shell; whether it worked.
    fn run(command: &str) -> bool {
        let out = Command::new("sh").args(["-c", command]).output().unwrap();
        if !out.status.success() {
            eprintln!("{command}: {out:?}");
        }
        out.status.success()
    }

    /// Whether [`ROOT_DB`] exists or `mysql.db` has a grant on it.
    fn database_or_grant() -> bool {
        let query = format!(
            "SELECT 1 FROM information_schema.schemata WHERE schema_name = '{ROOT_DB}' \
             UNION ALL SELECT 1 FROM mysql.db WHERE Db = '{ROOT_DB}'"
        );
        let out = db_client().args(["-N", "-e", &query]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        !out.stdout.is_empty()
    }

    /// Each command works as it is, in order, and together they leave nothing.
    /// The rollback does the same and proves it. (One test: they share a site.)
    #[test]
    #[ignore]
    fn test_recovery_commands_and_rollback_leave_nothing_as_root() {
        let _root = root_test_lock();
        let test = "test_recovery_commands_and_rollback_leave_nothing_as_root";
        if !fake_or_pebble_acme_or_skip(test) {
            return;
        }
        let made = Made::new();
        for command in recovery_commands(&everything(), &made.0, &acme()) {
            assert!(run(&command), "{command}");
        }
        assert_eq!(made.leftovers(), [""; 0]);
        drop(made);

        let dirs = AcmeDir::both(Path::new(ACME_CONFIG_HOME), ROOT_SITE);
        let before = EarlierRegistrations::read(dirs).unwrap();
        let made = Made::new();
        let steps = [
            SpawnSteps::CreateNginxConfig,
            SpawnSteps::CreateSiteDirectory,
            SpawnSteps::NginxReloaded,
            SpawnSteps::CreateSSLDirectory,
            SpawnSteps::AcmeRegistration { before },
            SpawnSteps::CreateDatabase(ROOT_DB.into()),
        ];
        let rollback = revert_site_spawn(ROOT_SITE, &steps, &made.0);
        assert_eq!(made.leftovers(), [""; 0]);
        let after = Aftermath::new(Some(rollback), None, false, &made.0, &acme());
        let expected = Aftermath {
            state: SiteState::RolledBack,
            recovery: Vec::new(),
            rollback: Some(Vec::from(
                [
                    StepCode::Database,
                    StepCode::AcmeRegistration,
                    StepCode::SslDirectory,
                    StepCode::SiteDirectory,
                    StepCode::NginxConfig,
                    StepCode::NginxReload,
                ]
                .map(RollbackStep::done),
            )),
        };
        assert_eq!(after, expected);
    }

    /// The commands about the database also work if nothing, or only the
    /// grant, is there; a grant alone is found by its own command.
    #[test]
    #[ignore]
    fn test_recovery_of_a_database_works_whatever_is_left_as_root() {
        let _root = root_test_lock();
        assert!(!database_or_grant());
        let config = config();
        let recover = |left| {
            let commands = recovery_commands(&BTreeSet::from([left]), &config, ACME);
            assert!(commands.iter().all(|command| run(command)));
            assert!(!database_or_grant());
        };
        recover(Left::Database(ROOT_DB.into()));
        recover(Left::Grant(ROOT_DB.into()));

        assert!(create_site_database(ROOT_DB).is_ok());
        recover(Left::Database(ROOT_DB.into()));

        assert!(create_site_database(ROOT_DB).is_ok());
        assert!(run(&format!("mysql -e 'DROP DATABASE {ROOT_DB}'")));
        assert!(database_or_grant());
        recover(Left::Grant(ROOT_DB.into()));
    }

    /// Steps that really fail: the server is gone, and a directory is in the
    /// place of the config file. The report names both; once the causes are
    /// gone, the commands remove the rest.
    #[test]
    #[ignore]
    fn test_failed_rollback_is_partial_and_recoverable_as_root() {
        /// Moves the MySQL socket away until dropped.
        struct NoServer;
        impl NoServer {
            const SOCKET: &str = "/var/run/mysqld/mysqld.sock";
            const AWAY: &str = "/var/run/mysqld/mysqld.sock.recovery-away";
        }
        impl Drop for NoServer {
            /// Puts it back.
            fn drop(&mut self) {
                std::fs::rename(Self::AWAY, Self::SOCKET).unwrap();
            }
        }

        let _root = root_test_lock();
        let test = "test_failed_rollback_is_partial_and_recoverable_as_root";
        if !e2e_image_or_skip(test, "hides the MySQL socket") {
            return;
        }
        assert!(!database_or_grant());
        assert!(create_site_database(ROOT_DB).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new(ROOT_SITE.into(), path.clone(), path, false);
        std::fs::create_dir(&config.nginx_config_file_path).unwrap();
        std::fs::create_dir(&config.root).unwrap();

        std::fs::rename(NoServer::SOCKET, NoServer::AWAY).unwrap();
        let no_server = NoServer;
        let steps = [
            SpawnSteps::CreateNginxConfig,
            SpawnSteps::CreateSiteDirectory,
            SpawnSteps::NginxReloaded,
            SpawnSteps::CreateDatabase(ROOT_DB.into()),
        ];
        let rollback = revert_site_spawn(ROOT_SITE, &steps, &config);
        drop(no_server);

        let after = Aftermath::new(Some(rollback), None, false, &config, ACME);
        assert_eq!(after.state, SiteState::Partial);
        let steps: Vec<(StepCode, bool)> = after
            .rollback
            .unwrap()
            .iter()
            .map(|step| (step.step(), step.is_ok()))
            .collect();
        assert_eq!(
            steps,
            [
                (StepCode::Database, false),
                (StepCode::SiteDirectory, true),
                (StepCode::NginxConfig, false),
                (StepCode::NginxReload, false),
            ]
        );
        assert_eq!(after.recovery.len(), 4, "{:?}", after.recovery);
        std::fs::remove_dir(&config.nginx_config_file_path).unwrap();
        std::fs::write(&config.nginx_config_file_path, "").unwrap();
        assert!(after.recovery.iter().all(|command| run(command)));
        assert!(!Path::new(&config.nginx_config_file_path).exists());
        assert!(!database_or_grant());
    }
}
