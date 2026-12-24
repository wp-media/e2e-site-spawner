//! What a command reports back and the `--json` document made from it (pure,
//! except [`crate::cli::outcome::CommandError::report`], which also prints).
//!
//! The document is a public contract: `docs/plans/json-output.md`, "Output
//! contract". Fields are serialized in declaration order and all of them,
//! always; "no value" is `null` or `[]`. New fields and codes may be added.
//! Removing, renaming or retyping one needs a new `SCHEMA_VERSION`.

use std::path::Path;

use serde::{Serialize, Serializer};

use crate::cli::recovery::Aftermath;
use crate::utils::setup_profile::Secret;
use crate::utils::term::err;
use crate::utils::untrusted::{clean_line, is_deceptive};

/// Version of the document's format (`schema_version`).
const SCHEMA_VERSION: u32 = 1;

/// Exit code of a run that did what was asked, or had nothing to do.
const EXIT_OK: u8 = 0;

/// Exit code of a refused or failed run.
const EXIT_FAILURE: u8 = 1;

/// Exit code of a command line that does not parse (clap's own).
const EXIT_USAGE: u8 = 2;

/// Exit code of a `--json` run whose document could not be written, however
/// the run itself ended.
pub const EXIT_DOCUMENT_LOST: u8 = 3;

/// Defines an enum of stable codes: each variant, its text in the document
/// and, for the tests, the list of all of them. Add each new code to
/// `tests/golden/json/codes.txt` too.
macro_rules! codes {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $variant:ident = $code:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
        pub enum $name {
            $($(#[$doc])* #[serde(rename = $code)] $variant,)+
        }

        #[cfg(test)]
        impl $name {
            /// Every code.
            const ALL: &'static [Self] = &[$(Self::$variant),+];
        }
    };
}

codes! {
    /// Why a run failed (`error.code`).
    ErrorCode {
        /// The command line does not parse.
        Usage = "usage",
        /// Not started as root.
        NotRoot = "not_root",
        /// No acme.sh that root can use.
        AcmeUnavailable = "acme_unavailable",
        /// WP-CLI is missing or not safe to run.
        WpCliUnavailable = "wp_cli_unavailable",
        /// The config file cannot be used, whatever profile was asked for.
        ConfigInvalid = "config_invalid",
        /// The requested setup profile does not exist, or one of its values
        /// cannot be used for the site.
        ProfileInvalid = "profile_invalid",
        /// The host cannot run `--setup`: a check of WP-CLI or PHP failed or
        /// could not run.
        SetupPreflightFailed = "setup_preflight_failed",
        /// `update --setup` on a site without WordPress.
        NotWordpress = "not_wordpress",
        /// `update --setup` on a site whose WordPress is installed.
        WordpressAlreadyInstalled = "wordpress_already_installed",
        /// `update --setup` on a site whose database has tables, but no
        /// installed WordPress. If `recovery` is set, it empties the database
        /// and a repeat works; if not, a person must look.
        WordpressIncomplete = "wordpress_incomplete",
        /// A file or directory cannot be read, created or changed.
        FilesystemFailed = "filesystem_failed",
        /// e2sp panicked: a bug.
        InternalError = "internal_error",
        /// Another e2sp run is active.
        Busy = "busy",
        /// The lock file cannot be used.
        LockFailed = "lock_failed",
        /// The nginx configuration is broken already.
        NginxInvalid = "nginx_invalid",
        /// Not a domain name, or too long for a database name.
        InvalidSiteName = "invalid_site_name",
        /// `spawn` of a site whose config exists.
        SiteExists = "site_exists",
        /// The site is deactivated.
        SiteDeactivated = "site_deactivated",
        /// `update` or `activate` of a site without any config.
        SiteNotFound = "site_not_found",
        /// The site's config is not e2sp's, or a symlink.
        SiteNotManaged = "site_not_managed",
        /// Another site has this name in other letter case, or the same
        /// database name.
        NameConflict = "name_conflict",
        /// Something of the site is there already although no nginx config
        /// uses it.
        LeftoversFound = "leftovers_found",
        /// The site's database exists.
        DatabaseExists = "database_exists",
        /// Another nginx config uses files that `delete` would remove, or that
        /// are in the way of `--ssl`; or that cannot be checked.
        FilesInUse = "files_in_use",
        /// `activate` or `deactivate` would overwrite a config.
        TargetExists = "target_exists",
        /// PHP-FPM of the requested version does not run, or one still runs an old file
        /// in place of what keeps a new WordPress closed: restart it.
        PhpUnavailable = "php_unavailable",
        /// Nobody can tell which PHP version the site uses.
        PhpUndetectable = "php_undetectable",
        /// nginx rejects the configuration after e2sp changed it.
        NginxConfigFailed = "nginx_config_failed",
        /// nginx cannot be reloaded.
        NginxReloadFailed = "nginx_reload_failed",
        /// No certificate was issued or installed.
        SslFailed = "ssl_failed",
        /// Nginx does not serve the directory in which acme.sh would put the
        /// challenge files, so no certificate was asked for.
        ChallengeNotServed = "challenge_not_served",
        /// Of a site of `migrate-acme`: acme.sh still writes into an open directory: one
        /// that is not the site's, or the site's again, as acme.sh has written its old
        /// record back.
        ChallengeDirExposed = "challenge_dir_exposed",
        /// WordPress was not downloaded or not extracted.
        WordpressDownloadFailed = "wordpress_download_failed",
        /// A step of `--setup` failed.
        WordpressSetupFailed = "wordpress_setup_failed",
        /// The database server cannot be asked, or refuses.
        DatabaseFailed = "database_failed",
        /// `update` was asked for something the site has already, in a form that
        /// e2sp did not make or does not recognise.
        AlreadyEnabled = "already_enabled",
        /// The site has e2sp's HTTPS block, but it is commented out, or nginx
        /// does not serve the site with a valid certificate, or that cannot be
        /// checked.
        HttpsNotWorking = "https_not_working",
        /// HTTPS works, but a WordPress URL was not switched to it, or cannot be
        /// read.
        WordpressUrlsFailed = "wordpress_urls_failed",
        /// `delete` could not remove everything.
        DeleteIncomplete = "delete_incomplete",
        /// Several things `update` was asked for failed.
        UpdateFailed = "update_failed",
        /// `migrate-acme` failed for a site, or had no time left for one.
        MigrationIncomplete = "migration_incomplete",
    }
}

codes! {
    /// Why `delete` kept something on purpose (`code` of a step whose `status`
    /// is `kept`).
    KeepReason {
        /// Another configured site uses it, or may.
        UsedByOtherSite = "used_by_other_site",
    }
}

codes! {
    /// A part of a site, as `error.rollback` and `result.steps` name it.
    StepCode {
        /// The site's nginx config file.
        NginxConfig = "nginx_config",
        /// The site directory.
        SiteDirectory = "site_directory",
        /// The SSL directory.
        SslDirectory = "ssl_directory",
        /// The acme.sh registration.
        AcmeRegistration = "acme_registration",
        /// The database and the grant on it.
        Database = "database",
        /// nginx loading the configuration again.
        NginxReload = "nginx_reload",
        /// `update --php`: the PHP version in the config.
        Php = "php",
        /// `update --wp`: WordPress files and database.
        Wordpress = "wordpress",
        /// `update --ssl`: certificate and HTTPS block.
        Ssl = "ssl",
        /// `update --ssl`: the URLs WordPress has stored.
        WordpressUrls = "wordpress_urls",
        /// `update --setup`: the installation of WordPress.
        Setup = "setup",
    }
}

codes! {
    /// What a run noticed and went on without (`warnings[].code`).
    WarningCode {
        /// The nginx configuration directory does not exist.
        ConfDirMissing = "conf_dir_missing",
        /// A config file that cannot be read: maybe a site that `list` misses.
        ConfigUnreadable = "config_unreadable",
        /// A config file without a `server` block, e.g. global settings.
        ConfigNotASite = "config_not_a_site",
        /// A config file that may well be a site, but whose name e2sp cannot
        /// use as a site name.
        ConfigNameInvalid = "config_name_invalid",
        /// WP-CLI runs with another PHP version than the site.
        PhpCliFallback = "php_cli_fallback",
        /// A dropped database left its grant behind.
        GrantNotRevoked = "grant_not_revoked",
        /// A MySQL statement e2sp gave up on may still take effect.
        MysqlSessionNotEnded = "mysql_session_not_ended",
        /// The certificate files do not belong to the user behind `sudo`.
        SslOwnershipFailed = "ssl_ownership_failed",
        /// Files in the site keep their owner (not the web server), as others may not read them.
        FilesNotHandedOver = "files_not_handed_over",
        /// A static site has no page yet.
        IndexNotCreated = "index_not_created",
        /// acme.sh cannot be asked whether it knows the domain; no trace of it
        /// was found on the disk.
        AcmeUnusable = "acme_unusable",
        /// `update --ssl` left a WordPress URL as it is, on purpose.
        WordpressUrlKept = "wordpress_url_kept",
        /// `update --ssl` never changes the URLs of a multisite.
        WordpressMultisite = "wordpress_multisite",
        /// The URLs of WordPress cannot be read, so they may still be `http`.
        WordpressUrlsUnknown = "wordpress_urls_unknown",
        /// `update --setup` installs WordPress with an `http` address, as the
        /// site's HTTPS block is not active.
        HttpsBlockInactive = "https_block_inactive",
        /// acme.sh still writes the challenge files of this registration into the
        /// site, where local users can redirect them.
        ChallengeDirExposed = "challenge_dir_exposed",
        /// Nginx does not serve the directory in which acme.sh puts the challenge
        /// files of this registration, so its renewals may fail.
        ChallengeNotServed = "challenge_not_served",
    }
}

/// What a failed run left behind (`error.state`). Ordered: the greatest of
/// several states is that of all of them together.
///
/// Five harmless leftovers never count, whatever the command:
/// - the shared WP-CLI state directory ([`crate::constants::WP_CLI_STATE_DIR`]),
///   which `--setup` creates on first use and nothing removes;
/// - the directory for HTTP-01 tokens ([`crate::constants::ACME_CHALLENGE_ROOT`]),
///   which `--ssl` creates on first use and nothing removes; and in it the public
///   token of an acme.sh that was killed at its time limit;
/// - an acme.sh registration from before the run: its updated settings (install
///   paths, reload command), and the locations for challenges that `update --ssl`
///   has added to an old config, as its renewals may need them;
/// - the webroot of such a registration, once an `update --ssl` has moved it out of the
///   site, which is wanted, and another part fails;
/// - what acme.sh keeps under `/root/.acme.sh` once a failed `--ssl` has
///   unregistered the domain: `<site>_ecc/` (key, certificates,
///   `<site>.conf.removed`), which a later `--ssl` reuses or replaces, and its
///   account at the CA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteState {
    /// This run changed nothing.
    Unchanged,
    /// This run changed something, and all of it is proven to be undone.
    RolledBack,
    /// A change remains, or it is not known that none does.
    Partial,
}

/// Most bytes of one [`SafeText`], [`TRUNCATED`] included.
const LINE_LIMIT: usize = 4 * 1024;

/// Most bytes of all lines of one text together, [`TRUNCATED`] included.
const LIST_LIMIT: usize = 64 * 1024;

/// Ends a line or a list of lines that was cut.
const TRUNCATED: &str = "[truncated]";

/// One line of text for people, safe to show anywhere: cleaned by
/// [`clean_line`], trimmed, at most [`LINE_LIMIT`] long. The only type for free
/// text in the document, so text from others (file names, child output, the
/// command line) cannot get in uncleaned. Never use it for exact values such as
/// names, paths, commands or passwords.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SafeText(String);

impl SafeText {
    /// The non-empty lines of `text`; at [`LIST_LIMIT`] the rest is replaced
    /// by [`TRUNCATED`].
    fn lines(text: &str) -> Vec<Self> {
        let mut lines = Vec::new();
        let mut room = LIST_LIMIT - TRUNCATED.len();
        let cleaned = text
            .split('\n')
            .map(|line| Self::cut(clean_line(line).trim()));
        for line in cleaned.filter(|line| !line.0.is_empty()) {
            let Some(left) = room.checked_sub(line.0.len()) else {
                lines.push(Self(TRUNCATED.to_string()));
                break;
            };
            room = left;
            lines.push(line);
        }
        lines
    }

    /// `text` as one line: its non-empty lines, joined with a space.
    fn one_line(text: &str) -> Self {
        let lines: Vec<String> = Self::lines(text).into_iter().map(|line| line.0).collect();
        Self::cut(&lines.join(" "))
    }

    /// The clean `line`; one over [`LINE_LIMIT`] is cut between two characters
    /// and ends with [`TRUNCATED`].
    fn cut(line: &str) -> Self {
        if line.len() <= LINE_LIMIT {
            return Self(line.to_string());
        }
        let end = line.floor_char_boundary(LINE_LIMIT - TRUNCATED.len() - 1);
        Self(format!("{} {TRUNCATED}", &line[..end]))
    }
}

/// Something worth knowing that did not stop the run (`warnings[]`).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Warning {
    /// Stable code.
    code: WarningCode,
    /// The file or directory it is about, exactly (not cleaned). Bytes that are
    /// not UTF-8 become `U+FFFD`.
    path: Option<String>,
    /// The same for people.
    message: SafeText,
}

impl Warning {
    /// A warning told by `text` as it is printed; its leading mark (`⚠`, `✗`,
    /// `Warning:`) is left out.
    ///
    /// # Arguments
    ///
    /// * `code` - Stable code.
    /// * `path` - The file or directory it is about, if any.
    /// * `text` - Message for people, maybe untrusted.
    pub fn new(code: WarningCode, path: Option<&Path>, text: &str) -> Self {
        // Before cleaning, which would escape the emoji selector U+FE0F. A
        // `--json` run has no colour codes in front of the mark.
        let unmarked = text.trim_start_matches(['⚠', '✗', '\u{fe0f}', ' ']);
        let message = unmarked.strip_prefix("Warning: ").unwrap_or(unmarked);
        Self {
            code,
            path: path.map(|path| path.to_string_lossy().into_owned()),
            message: SafeText::one_line(message),
        }
    }

    /// A warning about the file or directory `path`; `message` may hold
    /// untrusted text.
    pub fn about(path: &Path, code: WarningCode, message: &str) -> Self {
        Self {
            code,
            path: Some(path.to_string_lossy().into_owned()),
            message: SafeText::one_line(message),
        }
    }
}

/// One site of `list` (`result.sites[]`).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SiteReport {
    /// Site name.
    pub name: String,
    /// `.conf` (`true`) or `.conf.deactivated`.
    pub active: bool,
    /// Whether e2sp manages the config.
    pub managed: bool,
    /// Whether the config is a symlink (never managed).
    pub symlink: bool,
    /// Whether HTTPS is configured; `None` if unmanaged, i.e. not inspected.
    pub ssl: Option<bool>,
    /// Whether `wp-config.php` exists; `None` if unmanaged or it cannot
    /// be determined.
    pub has_wordpress: Option<bool>,
    /// PHP version `X.Y`; `None` if unmanaged or not detectable.
    pub php_version: Option<String>,
}

/// `result` of `spawn`: the site it created.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct SpawnReport {
    /// Site name.
    pub site: String,
    /// Its address; `https` iff it has a certificate.
    pub url: String,
    /// Site directory.
    pub docroot: String,
    /// Nginx config file.
    pub nginx_config: String,
    /// PHP version `X.Y`.
    pub php_version: String,
    /// Whether HTTPS is configured.
    pub ssl: bool,
    /// `None` for a static site.
    pub wordpress: Option<WordpressReport>,
}

/// The WordPress of a site (`result.wordpress`).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct WordpressReport {
    /// Whether it is installed, i.e. needs no wizard; `None` if unknown.
    pub installed: Option<bool>,
    /// The requested setup profile; `None` without `--setup`.
    pub profile: Option<String>,
    /// Login page (the wizard, if not installed).
    pub login_url: String,
    /// Its database.
    pub database: DatabaseReport,
    /// The users this run was to create, the administrator first.
    pub users: Vec<UserReport>,
}

/// A database (`result.wordpress.database`). Its password is no part of the
/// contract: `wp-config.php` has it.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DatabaseReport {
    /// Database name.
    pub name: String,
    /// MySQL user.
    pub user: &'static str,
    /// MySQL host.
    pub host: &'static str,
}

/// A WordPress user with its login (`result.wordpress.users[]`). All values are
/// exact, i.e. not cleaned.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct UserReport {
    /// Login.
    pub username: String,
    /// Email address.
    pub email: String,
    /// WordPress role.
    pub role: &'static str,
    /// Password. The one place that writes a [`Secret`] into the document.
    #[serde(serialize_with = "plain")]
    pub password: Secret,
    /// Where the password comes from.
    pub password_source: PasswordSource,
    /// Whether the user exists; `None` if unknown.
    pub created: Option<bool>,
}

/// Origin of a password (`password_source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordSource {
    /// Made by this run and stored nowhere.
    Generated,
    /// Set in the setup profile.
    Profile,
}

/// Serializes a password as it is. [`Secret`] itself has no `Serialize`, so no
/// other field can show one by accident.
fn plain<S: Serializer>(password: &Secret, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(password.expose())
}

/// `result` of `delete`.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct DeleteReport {
    /// Site name.
    pub site: String,
    /// Whether there was anything to delete.
    pub existed: bool,
    /// What happened to each part, in the order of the run. If there was nothing
    /// to delete, only a database kept for another site and a failed reload.
    pub steps: Vec<StepReport>,
}

/// `result` of `update`: what the site has now, whatever was asked for.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct UpdateReport {
    /// Site name.
    pub site: String,
    /// Its address; `https` only if its HTTPS block is active. This and the next
    /// two: `None` if the config cannot be read, or nothing was requested.
    pub url: Option<String>,
    /// PHP version `X.Y`; `None` also if not detectable.
    pub php_version: Option<String>,
    /// Whether HTTPS is configured, as in [`SiteReport::ssl`].
    pub ssl: Option<bool>,
    /// What became of each part of the run, in order.
    pub steps: Vec<StepReport>,
    /// The WordPress this run was to add or to install; `None` if neither was
    /// asked for, or there is no `wp-config.php` (and no login to report).
    pub wordpress: Option<WordpressReport>,
}

/// One entry of `result.steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepReport {
    /// The part of the site it is about.
    step: StepCode,
    /// How it ended.
    status: StepStatus,
    /// Why it `failed` or was `kept`; `None` for every other status.
    code: Option<StepReason>,
    /// The same for people.
    messages: Vec<SafeText>,
}

/// How a step ended (`status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// It was there and is gone.
    Removed,
    /// It was not there: nothing to do, the goal is reached. Not `skipped`.
    Absent,
    /// Left alone on purpose, which is no failure: it is, or may be, there.
    Kept,
    /// It did not work.
    Failed,
    /// It changed something, which is still there.
    Changed,
    /// Nothing had to be changed: the goal is reached.
    Unchanged,
    /// It worked, but its change was taken back because of something else.
    Undone,
    /// Wanted, but not done: the goal is not reached. No failure of its own.
    Skipped,
}

/// `code` of a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
enum StepReason {
    /// Of a `failed` step.
    Error(ErrorCode),
    /// Of a `kept` one.
    Kept(KeepReason),
}

impl StepReport {
    /// A step that removed its thing.
    pub fn removed(step: StepCode) -> Self {
        Self::new(step, StepStatus::Removed, None, "")
    }

    /// A step without anything to remove. `note` tells more, if not empty.
    pub fn absent(step: StepCode, note: &str) -> Self {
        Self::new(step, StepStatus::Absent, None, note)
    }

    /// A step that kept its thing for `reason`, which `note` explains.
    pub fn kept(step: StepCode, reason: KeepReason, note: &str) -> Self {
        let reason = Some(StepReason::Kept(reason));
        Self::new(step, StepStatus::Kept, reason, note)
    }

    /// A step that failed with `code` because of `cause`, maybe untrusted text.
    pub fn failed(step: StepCode, code: ErrorCode, cause: &str) -> Self {
        let reason = Some(StepReason::Error(code));
        Self::new(step, StepStatus::Failed, reason, cause)
    }

    /// A step whose change is there. This and the next three: `note` tells more,
    /// if not empty.
    pub fn changed(step: StepCode, note: &str) -> Self {
        Self::new(step, StepStatus::Changed, None, note)
    }

    /// A step that had nothing to change.
    pub fn unchanged(step: StepCode, note: &str) -> Self {
        Self::new(step, StepStatus::Unchanged, None, note)
    }

    /// A step whose change was taken back.
    pub fn undone(step: StepCode, note: &str) -> Self {
        Self::new(step, StepStatus::Undone, None, note)
    }

    /// A step that was wanted, but not done.
    pub fn skipped(step: StepCode, note: &str) -> Self {
        Self::new(step, StepStatus::Skipped, None, note)
    }

    /// An entry whose `text` becomes `messages`, without a leading `✗ `.
    fn new(step: StepCode, status: StepStatus, code: Option<StepReason>, text: &str) -> Self {
        Self {
            step,
            status,
            code,
            messages: SafeText::lines(text.strip_prefix("✗ ").unwrap_or(text)),
        }
    }

    /// The part of the site it is about.
    pub fn step(&self) -> StepCode {
        self.step
    }

    /// How it ended.
    pub fn status(&self) -> StepStatus {
        self.status
    }

    /// The error code of a failed step.
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self.code {
            Some(StepReason::Error(code)) => Some(code),
            Some(StepReason::Kept(_)) | None => None,
        }
    }

    /// `messages` as one text.
    pub fn text(&self) -> String {
        let lines: Vec<&str> = self.messages.iter().map(|line| line.0.as_str()).collect();
        lines.join("\n")
    }
}

/// `result` of `activate` and `deactivate`.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ToggleReport {
    /// Site name.
    pub site: String,
    /// Whether the site has an nginx config, active or deactivated.
    pub exists: bool,
    /// Whether its config is the active one, as in [`SiteReport::active`];
    /// `None` if there is no such site.
    pub active: Option<bool>,
    /// Whether this run renamed the config.
    pub changed: bool,
}

/// What became of one site of `migrate-acme` (`result.sites[]`).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct MigrationReport {
    /// Site name.
    pub site: String,
    /// `Changed`, `Unchanged`, `Failed` or `Skipped` (not begun: no time left).
    pub status: StepStatus,
    /// Why it `Failed`.
    pub code: Option<ErrorCode>,
    /// If it `Failed`: what is left of this run's changes to it. The state of the
    /// error is no answer to that, as every site that was moved makes it `partial`.
    pub state: Option<SiteState>,
    /// The same for people, and what was left alone.
    messages: Vec<SafeText>,
    /// Not in the document: running the command again is all that this site needs, so
    /// `error.recovery` has it.
    #[serde(skip)]
    pub needs_repeat: bool,
}

impl MigrationReport {
    /// The report on `site`.
    ///
    /// # Arguments
    ///
    /// * `site`, `status`, `code` - See the fields.
    /// * `text` - Lines for people, maybe untrusted.
    pub fn new(site: &str, status: StepStatus, code: Option<ErrorCode>, text: &str) -> Self {
        let unmarked = text
            .split('\n')
            .map(|line| line.strip_prefix("✗ ").unwrap_or(line));
        let unmarked: Vec<_> = unmarked.collect();
        Self {
            site: site.to_string(),
            status,
            code,
            state: None,
            messages: SafeText::lines(&unmarked.join("\n")),
            needs_repeat: false,
        }
    }

    /// Makes it a failure, whatever it was. What it says already stays.
    ///
    /// # Arguments
    ///
    /// * `code` - Why.
    /// * `text` - See [`Self::new`]; added.
    pub fn fail(&mut self, code: ErrorCode, text: &str) {
        let failed = Self::new(&self.site, StepStatus::Failed, Some(code), text);
        self.status = failed.status;
        self.code = failed.code;
        self.messages.extend(failed.messages);
    }
}

/// `result`, by command.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Report {
    /// `spawn`.
    Spawn(Box<SpawnReport>),
    /// `list`.
    List {
        /// Every listed config, sorted by name.
        sites: Vec<SiteReport>,
    },
    /// `delete`.
    Delete(DeleteReport),
    /// `activate` and `deactivate`.
    Toggle(ToggleReport),
    /// `update`.
    Update(Box<UpdateReport>),
    /// `migrate-acme`.
    Migration {
        /// Every site that was to be moved, sorted by name.
        sites: Vec<MigrationReport>,
    },
}

/// What a command reports besides an error: also a part of [`CommandError`].
/// The default (nothing) is for commands without `--json`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CommandOutput {
    /// The command's `result`.
    pub result: Option<Report>,
    /// `warnings`, in the order they came up.
    pub warnings: Vec<Warning>,
    /// Not in the document: lines for stderr if it cannot be written, i.e. how
    /// to replace a password that only the document holds. Never a password.
    pub if_lost: Vec<String>,
}

/// One step of a rollback (`error.rollback[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RollbackStep {
    /// What the step was to remove.
    step: StepCode,
    /// Whether that is gone.
    ok: bool,
    /// Why it is not; `None` if it is.
    message: Option<SafeText>,
}

impl RollbackStep {
    /// A step that worked.
    pub fn done(step: StepCode) -> Self {
        Self {
            step,
            ok: true,
            message: None,
        }
    }

    /// A step that failed because of `cause`, maybe untrusted text.
    pub fn failed(step: StepCode, cause: &str) -> Self {
        Self {
            step,
            ok: false,
            message: Some(SafeText::one_line(cause)),
        }
    }

    /// The step's code.
    pub fn step(&self) -> StepCode {
        self.step
    }

    /// Whether the step worked.
    pub fn is_ok(&self) -> bool {
        self.ok
    }
}

/// Why a run was refused or failed (`error`). The text for people is already
/// printed when one exists: whoever gets it only passes it on.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[must_use = "a failed command must end the run"]
pub struct CommandError {
    /// Stable code.
    code: ErrorCode,
    /// The cause in one line.
    message: SafeText,
    /// More lines.
    details: Vec<SafeText>,
    /// What this run left behind.
    state: SiteState,
    /// Shell commands that finish or undo what this run touched, or that make a
    /// repeat possible (`wordpress_incomplete`), or the repeat itself if that is all it
    /// takes (`migration_incomplete`).
    recovery: Vec<String>,
    /// The rollback's steps, in the order they ran; `None` without a rollback.
    rollback: Option<Vec<RollbackStep>>,
    /// What the document has outside `error`: the `result` so far, `warnings`,
    /// and `if_lost`. Boxed, so that the type stays small enough to be returned
    /// by value.
    #[serde(skip)]
    output: Box<CommandOutput>,
}

impl CommandError {
    /// An error with nothing to recover.
    ///
    /// # Arguments
    ///
    /// * `code` - Stable code.
    /// * `state` - What the run left behind.
    /// * `text` - Message for people, maybe untrusted. Its first non-empty line
    ///   becomes `message`, without a leading `✗ ` or clap's `error: `, the
    ///   others `details`.
    pub fn new(code: ErrorCode, state: SiteState, text: &str) -> Self {
        let text = ["✗ ", "error: "]
            .iter()
            .find_map(|prefix| text.strip_prefix(prefix))
            .unwrap_or(text);
        let mut lines = SafeText::lines(text).into_iter();
        Self {
            code,
            message: lines.next().unwrap_or_default(),
            details: lines.collect(),
            state,
            recovery: Vec::new(),
            rollback: None,
            output: Box::default(),
        }
    }

    /// Prints `text` to stderr as it is, then returns [`Self::new`] of it.
    pub fn report(code: ErrorCode, state: SiteState, text: &str) -> Self {
        err!("{text}");
        Self::new(code, state, text)
    }

    /// [`Self::report`] of a refusal before anything was changed.
    ///
    /// # Arguments
    ///
    /// * `code` - Stable code.
    /// * `lines` - The complete message, one line of output each.
    pub fn refusal(code: ErrorCode, lines: &[String]) -> Self {
        Self::report(code, SiteState::Unchanged, &lines.join("\n"))
    }

    /// The error of a run that was rolled back, or tried to.
    ///
    /// # Arguments
    ///
    /// * `code`, `text` - See [`Self::new`].
    /// * `after` - What the run left behind.
    pub fn after_rollback(code: ErrorCode, text: &str, after: Aftermath) -> Self {
        Self {
            recovery: after.recovery,
            rollback: after.rollback,
            ..Self::new(code, after.state, text)
        }
    }

    /// The same error with what the document has outside `error`, for a run
    /// that got past its checks: `result` says what exists now.
    pub fn with_output(mut self, output: CommandOutput) -> Self {
        *self.output = output;
        self
    }

    /// The same error with the shell `commands` that finish or undo what this
    /// run touched, in order.
    pub fn with_recovery(mut self, commands: Vec<String>) -> Self {
        self.recovery = commands;
        self
    }

    /// The same error with the `steps` that took changes back; none means that
    /// there was no rollback.
    pub fn with_rollback(mut self, steps: Vec<RollbackStep>) -> Self {
        self.rollback = Some(steps).filter(|steps| !steps.is_empty());
        self
    }

    /// The `recovery` commands with what to do with them, for stderr; empty
    /// without commands.
    fn recovery_lines(&self) -> Vec<String> {
        if self.recovery.is_empty() {
            return Vec::new();
        }
        let what = match self.state {
            SiteState::Unchanged => {
                "  Run these commands at once, as root, in this order, then try again:"
            }
            SiteState::RolledBack | SiteState::Partial => {
                "  Something of this run is left. Run these commands at once, as root, in this order:"
            }
        };
        let commands = self.recovery.iter().map(|command| format!("    {command}"));
        std::iter::once(what.to_string()).chain(commands).collect()
    }

    /// The stable code, for tests of the commands that choose it.
    #[cfg(test)]
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// `state`, for tests of the commands that choose it.
    #[cfg(test)]
    pub fn state(&self) -> SiteState {
        self.state
    }
}

/// How a command ended.
pub type Outcome = Result<CommandOutput, CommandError>;

/// `outcome` with the `recorded` warnings before its own, however it ended.
///
/// # Arguments
///
/// * `outcome` - How the command ended.
/// * `recorded` - From [`crate::utils::diag::take`].
pub fn with_warnings(mut outcome: Outcome, mut recorded: Vec<Warning>) -> Outcome {
    let output = match &mut outcome {
        Ok(output) => output,
        Err(error) => &mut *error.output,
    };
    recorded.append(&mut output.warnings);
    output.warnings = recorded;
    outcome
}

/// What the command reports besides an error, however it ended.
fn output_of(outcome: &Outcome) -> &CommandOutput {
    match outcome {
        Ok(output) => output,
        Err(error) => &error.output,
    }
}

/// What stderr says if the document of `outcome` cannot be written: whatever
/// only the document knows and somebody must act on.
///
/// # Returns
///
/// The `recovery` commands of an error, then [`CommandOutput::if_lost`]; empty
/// if there is nothing to do.
pub fn lost_document_lines(outcome: &Outcome) -> Vec<String> {
    let recovery = outcome.as_ref().err().map(CommandError::recovery_lines);
    let if_lost = output_of(outcome).if_lost.iter().cloned();
    recovery.into_iter().flatten().chain(if_lost).collect()
}

/// The process exit code of `outcome`, unless its document is lost
/// ([`EXIT_DOCUMENT_LOST`]).
pub fn exit_code(outcome: &Outcome) -> u8 {
    match outcome {
        Ok(_) => EXIT_OK,
        Err(error) if error.code == ErrorCode::Usage => EXIT_USAGE,
        Err(_) => EXIT_FAILURE,
    }
}

/// The document around every command's result.
#[derive(Serialize)]
struct Envelope<'a> {
    /// [`SCHEMA_VERSION`].
    schema_version: u32,
    /// Version of this binary.
    e2sp_version: &'static str,
    /// Subcommand; `None` when the command line did not parse.
    command: Option<&'a str>,
    /// Whether the exit code is 0.
    ok: bool,
    /// What the command found or made.
    result: Option<&'a Report>,
    /// Set exactly when `ok` is false; `result` may be set as well.
    error: Option<&'a CommandError>,
    /// What the run went on without.
    warnings: &'a [Warning],
}

impl<'a> Envelope<'a> {
    /// The envelope of `command`'s `outcome`.
    fn new(command: Option<&'a str>, outcome: &'a Outcome) -> Self {
        let output = output_of(outcome);
        Self {
            schema_version: SCHEMA_VERSION,
            e2sp_version: env!("CARGO_PKG_VERSION"),
            command,
            ok: exit_code(outcome) == EXIT_OK,
            result: output.result.as_ref(),
            error: outcome.as_ref().err(),
            warnings: &output.warnings,
        }
    }
}

/// The complete `--json` output: one compact JSON line with its line end.
///
/// # Arguments
///
/// * `command` - Subcommand; `None` when the command line did not parse.
/// * `outcome` - How it ended.
///
/// # Errors
///
/// When a value cannot be serialized; no type here can cause that.
pub fn document(command: Option<&str>, outcome: &Outcome) -> serde_json::Result<String> {
    let json = serde_json::to_string(&Envelope::new(command, outcome))?;
    Ok(escape_breaks(&json) + "\n")
}

/// Escapes what JSON allows raw in a string but others act on: U+0085, U+2028
/// and U+2029, at which some readers split lines (Python's `splitlines`), the
/// control characters from U+007F to U+009F, which a terminal may obey, and
/// invisible or text-reversing characters ([`is_deceptive`]). The parsed values
/// stay the same.
///
/// # Arguments
///
/// * `json` - A compact document: outside its strings it is ASCII without
///   control characters.
fn escape_breaks(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_control() || is_deceptive(c) {
            let units = c.encode_utf16(&mut [0; 2]).to_vec();
            escaped.extend(units.iter().map(|unit| format!("\\u{unit:04x}")));
        } else {
            escaped.push(c);
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The texts of `lines`.
    fn texts(lines: &[SafeText]) -> Vec<&str> {
        lines.iter().map(|line| line.0.as_str()).collect()
    }

    /// The document of `outcome`, whose version is replaced by `V`.
    fn rendered(command: Option<&str>, outcome: &Outcome) -> String {
        let version = concat!("\"", env!("CARGO_PKG_VERSION"), "\"");
        document(command, outcome)
            .unwrap()
            .replacen(version, "\"V\"", 1)
    }

    /// Byte for byte: field names, their order, `null` for "no value".
    #[test]
    fn document_of_a_success_with_a_warning() {
        let site = |name: &str, php_version: Option<&str>| SiteReport {
            name: name.into(),
            active: true,
            managed: php_version.is_some(),
            symlink: false,
            ssl: php_version.map(|_| true),
            has_wordpress: php_version.map(|_| false),
            php_version: php_version.map(str::to_string),
        };
        let sites = vec![site("a.test", None), site("b.test", Some("8.5"))];
        let outcome = Ok(CommandOutput {
            result: Some(Report::List { sites }),
            warnings: vec![Warning::about(
                Path::new("/a\u{1b}\"b"),
                WarningCode::ConfigUnreadable,
                "x \"y\" \\ z\u{7}",
            )],
            if_lost: vec!["not in the document".into()],
        });
        assert_eq!(
            rendered(Some("list"), &outcome),
            concat!(
                r#"{"schema_version":1,"e2sp_version":"V","command":"list","ok":true,"#,
                r#""result":{"sites":[{"name":"a.test","active":true,"managed":false,"#,
                r#""symlink":false,"ssl":null,"has_wordpress":null,"php_version":null},"#,
                r#"{"name":"b.test","active":true,"managed":true,"symlink":false,"#,
                r#""ssl":true,"has_wordpress":false,"php_version":"8.5"}]},"#,
                r#""error":null,"#,
                r#""warnings":[{"code":"config_unreadable","path":"/a\u001b\"b","#,
                r#""message":"x \"y\" \\ z"}]}"#,
                "\n"
            )
        );
    }

    /// Every kind of step entry, byte for byte.
    #[test]
    fn document_of_a_delete() {
        let shared = KeepReason::UsedByOtherSite;
        let steps = vec![
            StepReport::removed(StepCode::SiteDirectory),
            StepReport::absent(StepCode::SslDirectory, ""),
            StepReport::kept(StepCode::Database, shared, "used by\n b.test"),
            StepReport::failed(
                StepCode::AcmeRegistration,
                ErrorCode::SslFailed,
                "✗ \u{1b}[31mbusy",
            ),
        ];
        assert_eq!(steps[2].text(), "used by\nb.test");
        assert_eq!(steps[2].error_code(), None);
        let report = DeleteReport {
            site: "a.test".into(),
            existed: true,
            steps,
        };
        let outcome = Ok(CommandOutput {
            result: Some(Report::Delete(report)),
            ..CommandOutput::default()
        });
        assert_eq!(
            rendered(Some("delete"), &outcome),
            concat!(
                r#"{"schema_version":1,"e2sp_version":"V","command":"delete","ok":true,"#,
                r#""result":{"site":"a.test","existed":true,"steps":["#,
                r#"{"step":"site_directory","status":"removed","code":null,"messages":[]},"#,
                r#"{"step":"ssl_directory","status":"absent","code":null,"messages":[]},"#,
                r#"{"step":"database","status":"kept","code":"used_by_other_site","#,
                r#""messages":["used by","b.test"]},"#,
                r#"{"step":"acme_registration","status":"failed","code":"ssl_failed","#,
                r#""messages":["busy"]}]},"error":null,"warnings":[]}"#,
                "\n"
            )
        );
    }

    #[test]
    fn document_of_an_error() {
        let text = "error: bad\n\n  tip: x\n";
        let error = CommandError::new(ErrorCode::Usage, SiteState::Unchanged, text);
        assert_eq!(
            rendered(None, &Err(error)),
            concat!(
                r#"{"schema_version":1,"e2sp_version":"V","command":null,"ok":false,"#,
                r#""result":null,"error":{"code":"usage","message":"bad","details":["tip: x"],"#,
                r#""state":"unchanged","recovery":[],"rollback":null},"warnings":[]}"#,
                "\n"
            )
        );
    }

    #[test]
    fn document_of_an_error_after_a_rollback() {
        let after = Aftermath {
            state: SiteState::Partial,
            recovery: vec!["rm -r /a".into(), "nginx -t && nginx -s reload".into()],
            rollback: Some(vec![
                RollbackStep::failed(StepCode::SiteDirectory, "\u{1b}[31mbusy\n  x"),
                RollbackStep::done(StepCode::NginxConfig),
            ]),
        };
        let error = CommandError::after_rollback(ErrorCode::SslFailed, "✗ bad\n\nwhy", after);
        assert_eq!(
            rendered(Some("spawn"), &Err(error)),
            concat!(
                r#"{"schema_version":1,"e2sp_version":"V","command":"spawn","ok":false,"#,
                r#""result":null,"error":{"code":"ssl_failed","message":"bad","#,
                r#""details":["why"],"state":"partial","#,
                r#""recovery":["rm -r /a","nginx -t && nginx -s reload"],"#,
                r#""rollback":[{"step":"site_directory","ok":false,"message":"busy x"},"#,
                r#"{"step":"nginx_config","ok":true,"message":null}]},"warnings":[]}"#,
                "\n"
            )
        );
        let state = |state| serde_json::to_value(state).unwrap();
        assert_eq!(state(SiteState::RolledBack), "rolled_back");
        assert_eq!(state(SiteState::Unchanged), "unchanged");
    }

    #[test]
    fn a_lost_document_leaves_what_to_do() {
        let output = CommandOutput {
            if_lost: vec!["  a".into()],
            ..CommandOutput::default()
        };
        assert_eq!(lost_document_lines(&Ok(output)), ["  a"]);
        assert_eq!(lost_document_lines(&Ok(CommandOutput::default())), [""; 0]);

        let error = |recovery: &[&str]| {
            let after = Aftermath {
                state: SiteState::Partial,
                recovery: recovery.iter().map(ToString::to_string).collect(),
                rollback: None,
            };
            Err(CommandError::after_rollback(
                ErrorCode::SslFailed,
                "x",
                after,
            ))
        };
        assert_eq!(lost_document_lines(&error(&[])), [""; 0]);
        let lines = lost_document_lines(&error(&["rm -r /a", "nginx -t && nginx -s reload"]));
        assert!(lines[0].contains("at once, as root, in this order:"));
        let commands = ["    rm -r /a", "    nginx -t && nginx -s reload"];
        assert_eq!(lines[1..], commands);

        let with_output = |recovery: Vec<String>| {
            let error = CommandError::new(ErrorCode::SslFailed, SiteState::Partial, "x");
            let output = CommandOutput {
                if_lost: vec!["  a".into()],
                ..CommandOutput::default()
            };
            Err(error.with_recovery(recovery).with_output(output))
        };
        assert_eq!(lost_document_lines(&with_output(Vec::new())), ["  a"]);
        let both = lost_document_lines(&with_output(vec!["rm -r /a".into()]));
        assert_eq!(both[1..], ["    rm -r /a", "  a"]);
    }

    /// Nothing is of this run then, so the text must not say so.
    #[test]
    fn commands_of_a_run_that_changed_nothing_allow_a_repeat() {
        let state = SiteState::Unchanged;
        let error = CommandError::new(ErrorCode::WordpressIncomplete, state, "x");
        let lines = lost_document_lines(&Err(error.with_recovery(vec!["reset".into()])));
        let what = "  Run these commands at once, as root, in this order, then try again:";
        assert_eq!(lines, [what, "    reset"]);
    }

    /// `result`, `error` and the error's own warnings in one document.
    #[test]
    fn document_of_an_error_with_a_result() {
        let warning = |text| Warning::new(WarningCode::GrantNotRevoked, None, text);
        let output = CommandOutput {
            result: Some(Report::List { sites: Vec::new() }),
            warnings: vec![warning("own")],
            if_lost: vec!["not in the document".into()],
        };
        let error = CommandError::new(ErrorCode::NginxReloadFailed, SiteState::Partial, "✗ bad")
            .with_recovery(vec!["nginx -t".into()])
            .with_output(output);
        let outcome = with_warnings(Err(error), vec![warning("recorded")]);
        assert_eq!(exit_code(&outcome), 1);
        assert_eq!(
            rendered(Some("x"), &outcome),
            concat!(
                r#"{"schema_version":1,"e2sp_version":"V","command":"x","ok":false,"#,
                r#""result":{"sites":[]},"error":{"code":"nginx_reload_failed","#,
                r#""message":"bad","details":[],"state":"partial","#,
                r#""recovery":["nginx -t"],"rollback":null},"#,
                r#""warnings":[{"code":"grant_not_revoked","path":null,"message":"recorded"},"#,
                r#"{"code":"grant_not_revoked","path":null,"message":"own"}]}"#,
                "\n"
            )
        );
    }

    /// Passwords are exact: nothing is cleaned, trimmed or cut, and the
    /// document stays one line for every reader.
    #[test]
    fn document_of_a_spawn_with_logins() {
        let hostile =
            "\t\"q\" \\ é \u{2028}\u{85}\u{9b}\u{7f}\u{202e}\u{e0001}\u{1f600}\u{1b}[31m ";
        let long = "x".repeat(2 * LINE_LIMIT);
        let user = |password: &str, password_source, created| UserReport {
            username: "test".into(),
            email: "a@b.test".into(),
            role: "editor",
            password: Secret::new(password.into()),
            password_source,
            created,
        };
        let report = SpawnReport {
            site: "b.test".into(),
            url: "http://b.test".into(),
            docroot: "/w/b.test".into(),
            nginx_config: "/n/b.test.conf".into(),
            php_version: "8.5".into(),
            ssl: false,
            wordpress: Some(WordpressReport {
                installed: Some(true),
                profile: Some("qa".into()),
                login_url: "http://b.test/wp-admin".into(),
                database: DatabaseReport {
                    name: "wp_b_test".into(),
                    user: "u",
                    host: "h",
                },
                users: vec![
                    user(hostile, PasswordSource::Profile, Some(true)),
                    user(&long, PasswordSource::Generated, None),
                ],
            }),
        };
        let output = CommandOutput {
            result: Some(Report::Spawn(Box::new(report))),
            ..CommandOutput::default()
        };
        let debug = format!("{output:?}");
        assert!(
            !debug.contains(&long) && !debug.contains("q\\\""),
            "{debug}"
        );
        let text = rendered(Some("spawn"), &Ok(output));
        let expected = concat!(
            r#"{"schema_version":1,"e2sp_version":"V","command":"spawn","ok":true,"#,
            r#""result":{"site":"b.test","url":"http://b.test","docroot":"/w/b.test","#,
            r#""nginx_config":"/n/b.test.conf","php_version":"8.5","ssl":false,"#,
            r#""wordpress":{"installed":true,"profile":"qa","#,
            r#""login_url":"http://b.test/wp-admin","#,
            r#""database":{"name":"wp_b_test","user":"u","host":"h"},"users":["#,
            r#"{"username":"test","email":"a@b.test","role":"editor","#,
            r#""password":"\t\"q\" \\ é \u2028\u0085\u009b\u007f"#,
            r#"\u202e\udb40\udc01"#,
            "\u{1f600}",
            r#"\u001b[31m ","password_source":"profile","created":true},"#,
        );
        assert!(text.starts_with(expected), "{text}");
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let users = &parsed["result"]["wordpress"]["users"];
        assert_eq!(users[0]["password"], hostile);
        assert_eq!(users[1]["password"], *long);
        assert_eq!(users[1]["password_source"], "generated");
        assert!(users[1]["created"].is_null());
    }

    /// Only [`UserReport`] may write a password. The call compiles as long as
    /// exactly one of the two impls fits [`Secret`].
    #[test]
    fn a_secret_cannot_be_serialized() {
        trait NotSerialize<Marker> {
            fn check() {}
        }
        impl<T> NotSerialize<()> for T {}
        impl<T: Serialize> NotSerialize<u8> for T {}
        <Secret as NotSerialize<_>>::check();
    }

    #[test]
    fn warnings_are_cleaned_and_lose_their_mark() {
        let code = WarningCode::GrantNotRevoked;
        for (text, message) in [
            ("⚠️  Warning: a\n  b", "a b"),
            ("⚠ \u{1b}[31ma", "a"),
            ("✗ a ⚠", "a ⚠"),
            ("a", "a"),
        ] {
            let warning = Warning::new(code, None, text);
            assert_eq!((warning.message.0.as_str(), warning.path), (message, None));
        }
        let path = "/a\u{1b}b";
        let warning = Warning::new(code, Some(Path::new(path)), "x");
        assert_eq!(warning.path.as_deref(), Some(path));
    }

    /// Recorded ones first, after a success and after a failure.
    #[test]
    fn recorded_warnings_get_into_every_document() {
        let warning = |text| Warning::new(WarningCode::GrantNotRevoked, None, text);
        let output = CommandOutput {
            warnings: vec![warning("own")],
            ..CommandOutput::default()
        };
        let error = CommandError::new(ErrorCode::SslFailed, SiteState::Partial, "x");
        for (outcome, expected) in [
            (Ok(output), &["one", "two", "own"][..]),
            (Err(error), &["one", "two"]),
        ] {
            let outcome = with_warnings(outcome, vec![warning("one"), warning("two")]);
            let text = rendered(None, &outcome);
            let document: serde_json::Value = serde_json::from_str(&text).unwrap();
            let messages: Vec<&str> = document["warnings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|warning| warning["message"].as_str().unwrap())
                .collect();
            assert_eq!(messages, expected);
            assert!(document["error"].get("warnings").is_none());
        }
    }

    #[test]
    fn exit_codes_and_ok_agree() {
        let error = |code| Err(CommandError::new(code, SiteState::Unchanged, "x"));
        assert_eq!(exit_code(&Ok(CommandOutput::default())), 0);
        assert!(Envelope::new(None, &Ok(CommandOutput::default())).ok);
        for &code in ErrorCode::ALL {
            let expected = if code == ErrorCode::Usage { 2 } else { 1 };
            assert_eq!(exit_code(&error(code)), expected, "{code:?}");
            assert!(!Envelope::new(None, &error(code)).ok, "{code:?}");
        }
    }

    #[test]
    fn error_text_is_split_into_message_and_details() {
        for (text, message, details) in [
            ("✗ Failed: x", "Failed: x", &[][..]),
            ("error: x", "x", &[]),
            ("no prefix", "no prefix", &[]),
            ("✗ a\r\n\n  b \n\u{1b}[31m✗ c\u{1b}[0m", "a", &["b", "✗ c"]),
            ("\n a\nb", "a", &["b"]),
            ("", "", &[]),
        ] {
            let error = CommandError::report(ErrorCode::NotRoot, SiteState::Unchanged, text);
            assert_eq!(error.message.0, message, "{text:?}");
            assert_eq!(texts(&error.details), details, "{text:?}");
        }
    }

    #[test]
    fn refusal_is_unchanged_and_keeps_every_line() {
        let lines = ["✗ a", "", "  b", "c\n    | d"].map(String::from);
        let error = CommandError::refusal(ErrorCode::ConfigInvalid, &lines);
        assert_eq!(error.code, ErrorCode::ConfigInvalid);
        assert_eq!(error.state, SiteState::Unchanged);
        assert_eq!(error.message.0, "a");
        assert_eq!(texts(&error.details), ["b", "c", "| d"]);
        assert!(error.recovery.is_empty() && error.rollback.is_none());
    }

    #[test]
    fn safe_text_is_cleaned_and_split() {
        let hostile = "\u{1b}]0;title\u{7} a\u{0}\u{9b}31m\tb \n\r\n\u{202e}c\u{7f}\n";
        assert_eq!(texts(&SafeText::lines(hostile)), ["a\tb", "\\u{202e}c"]);
        assert_eq!(SafeText::one_line(hostile).0, "a\tb \\u{202e}c");
        assert!(SafeText::lines(" \n\t\n").is_empty());
        assert_eq!(SafeText::one_line("").0, "");
    }

    /// Lists of lines at, below and above both limits.
    #[test]
    fn long_text_is_cut_visibly_and_only_then() {
        let full = "x".repeat(LINE_LIMIT);
        assert_eq!(texts(&SafeText::lines(&full)), [&full]);
        let cut = SafeText::lines(&format!("{full}y\nnext"));
        assert_eq!(cut[0].0.len(), LINE_LIMIT);
        assert!(cut[0].0.ends_with("x [truncated]"));
        assert_eq!(cut[1].0, "next");

        let many = |lines| SafeText::lines(&format!("{full}\n").repeat(lines));
        assert_eq!(texts(&many(15)), [&full; 15]);
        let cut = many(17); // 16 fill the limit, the mark needs room too.
        assert_eq!(texts(&cut[..15]), [&full; 15]);
        assert_eq!(texts(&cut[15..]), [TRUNCATED]);

        // Whatever the alignment, characters stay whole.
        for shift in 0..4 {
            let line = "a".repeat(shift) + &"\u{1f600}".repeat(LINE_LIMIT);
            let text = SafeText::one_line(&line).0;
            assert!(text.len() <= LINE_LIMIT && text.len() > LINE_LIMIT - 4);
            let kept = text.strip_suffix(" [truncated]").unwrap();
            assert!(line.starts_with(kept));
        }
        let joined = SafeText::one_line(&"word\n".repeat(LINE_LIMIT)).0;
        assert_eq!(joined.len(), LINE_LIMIT);
        assert!(joined.starts_with("word word ") && joined.ends_with(TRUNCATED));
    }

    /// The limits apply to what is shown: removed characters do not count, the
    /// escapes of invisible ones do.
    #[test]
    fn limits_count_the_cleaned_text() {
        let coloured = "\u{1b}[31mx\u{1b}[0m\u{0}".repeat(LINE_LIMIT);
        assert_eq!(SafeText::one_line(&coloured).0, "x".repeat(LINE_LIMIT));
        let bidi = SafeText::one_line(&"\u{202e}".repeat(LINE_LIMIT / 3)).0;
        assert!(bidi.len() <= LINE_LIMIT && bidi.ends_with(TRUNCATED));
    }

    /// Paths are exact values: never cut.
    #[test]
    fn a_long_path_stays_whole() {
        let path = "/p".repeat(LINE_LIMIT);
        let code = WarningCode::ConfigUnreadable;
        let warning = Warning::about(Path::new(&path), code, &path);
        assert_eq!(warning.path, Some(path));
        assert_eq!(warning.message.0.len(), LINE_LIMIT);
    }

    /// The source and the published list name the same codes, so a code cannot
    /// change in the source alone. That nobody removes a line from the list as
    /// well is up to the review.
    #[test]
    fn codes_match_the_published_list() {
        fn named<T: Serialize>(kind: &str, codes: &[T]) -> Vec<String> {
            let text = |code| serde_json::to_value(code).unwrap();
            let line = |code| format!("{kind} {}", text(code).as_str().unwrap());
            codes.iter().map(line).collect()
        }
        let published = include_str!("../../tests/golden/json/codes.txt").lines();
        let published: Vec<&str> = published.filter(|line| !line.starts_with('#')).collect();
        let mut source = named("error", ErrorCode::ALL);
        source.extend(named("warning", WarningCode::ALL));
        source.extend(named("step", StepCode::ALL));
        source.extend(named("kept", KeepReason::ALL));

        let unique: BTreeSet<&str> = published.iter().copied().collect();
        assert_eq!(unique.len(), published.len(), "duplicate line");
        assert_eq!(unique, source.iter().map(String::as_str).collect());
    }
}
