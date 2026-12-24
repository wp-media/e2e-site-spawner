//! `spawn`: checks everything first (`check_spawn`), then creates the site
//! (`provision`). `transact` is the only place that rolls back, and does so
//! at most once.

use std::panic::{self, AssertUnwindSafe};
use std::path::Path;

use crate::cli::commands::{
    NewSiteAction, SpawnSteps, build_spawn_config, check_fpm_available, check_name_and_paths,
    check_name_conflict, check_nginx_configuration, check_site_name, check_spawn_obstacle,
    check_way_to_site, database_report, deactivated_spawn_refusal, install_failure_code,
    leftover_hint,
};
use crate::cli::outcome::{
    CommandError, CommandOutput, ErrorCode, Outcome, Report, SiteState, SpawnReport, WarningCode,
    WordpressReport,
};
use crate::cli::recovery::{Aftermath, Left, Rollback};
use crate::cli::renewal::settle_renewals;
use crate::cli::setup::{
    PreparedSetup, SetupCommand, login_url, prepare_setup, print_setup_done, print_setup_summary,
    run_spawn_setup, setup_failure_text, spawn_setup_url,
};
use crate::constants::{
    ACME_CHALLENGE_ROOT, DB_CHARSET, DB_HOST, DB_PASSWORD, DB_USER, HTML_DEFAULT_INDEX_FILE,
    WEB_SERVER_USER,
};
use crate::nginx::config::{
    ConfigCheckError, NginxConfig, NginxProtocol, validate_nginx_configuration,
};
use crate::nginx::managed::{ConfigFileState, SiteConfigs};
use crate::nginx::{ReloadError, append_to_nginx_file, create_nginx_file, reload_nginx};
use crate::utils::acme_bin::{AcmeBinary, acme_binary};
use crate::utils::challenge_dir::ensure_challenge_dir;
use crate::utils::db::{self, CreateFailure, DbError};
use crate::utils::diag;
use crate::utils::download_url::DownloadUrl;
use crate::utils::php::PhpVersion;
use crate::utils::safe_dir;
use crate::utils::setup_profile::NamedProfile;
use crate::utils::sites::{self, FileCreationError, revert_site_spawn};
use crate::utils::ssl;
use crate::utils::term::{err, out};
use crate::utils::wp_guard::Access;
use crate::utils::wp_setup::SiteUrl;

/// Spawns a new site with the given configuration.
///
/// This function orchestrates the entire process of creating a new site,
/// including:
/// - Creating Nginx configuration files
/// - Setting up site directories with proper permissions
/// - Generating SSL certificates (if requested)
/// - Installing WordPress (unless disabled)
/// - Creating a MySQL database
/// - Configuring WordPress with database credentials
///
/// The function tracks each completed step and automatically reverts
/// all changes if any step fails, ensuring the system remains in a
/// clean state.
///
/// # Arguments
///
/// * `site_name` - The name of the site to create. Must be a valid domain name.
/// * `ssl` - If `true`, generates SSL certificates and configures HTTPS.
/// * `wordpress` - `Some(url)` installs WordPress downloaded from `url`
///   (wordpress.org or the configured mirror, validated by `main` before
///   anything is created); `None` (`--no-wp`) creates a static site.
/// * `php` - PHP-FPM version written into `fastcgi_pass`; its socket must exist.
/// * `setup` - `Some(profile)` (`--setup`, loaded by `main` from the config
///   file or the built-ins) also installs and configures WordPress through
///   WP-CLI; `None` leaves the install wizard to the user.
///   Never `Some` together with a `None` `wordpress` (clap enforces it).
///
/// # Process Flow
///
/// 1. **Validation Phase**
///    - Validates Nginx configuration health
///    - Validates site name format
///    - Refuses a name whose site directory, `.conf` or `.conf.deactivated`
///      already exists, or that clashes with another configured site
///      (letter case, shared database name)
///    - Preflights the chosen PHP-FPM socket (`php`); if it is missing,
///      refuses, listing the installed versions, before anything is written
///    - Refuses an existing SSL directory (`ssl`) or database (`wordpress`),
///      a site name too long for a database name, and a MySQL server that
///      cannot be asked: whatever a rollback removes was made by this run
///    - With `setup`: resolves the profile and runs the WP-CLI preflight
///      (`wp cli version`, PHP `mysqli`, timezone) as `www-data`; before
///      anything is created, refuses, listing every profile error or the
///      first failed check (only the shared WP-CLI state dir may be created)
///    - Displays SSL warnings if applicable
///
/// 2. **Nginx Setup**
///    - Creates HTTP configuration
///    - Validates configuration syntax
///
/// 3. **Directory Creation**
///    - Creates site root directory
///    - Sets ownership to www-data:www-data
///    - Creates SSL directory if needed
///
/// 4. **SSL Configuration** (if enabled)
///    - Generates Let's Encrypt certificates
///    - Updates Nginx config with HTTPS
///
/// 5. **Going live**, before WordPress, which anybody could install meanwhile
///    - Reloads Nginx service
///    - With `ssl`: checks that renewals will work without the site directory
///      ([`crate::cli::renewal`]); never fails the spawn
///
/// 6. **WordPress Installation** (unless disabled)
///    - Downloads and extracts WordPress
///    - Creates MySQL database
///    - Generates wp-config.php (debug logging on, `FS_METHOD` direct)
///    - Creates the `wp-content/uploads` directory WordPress does not ship
///
/// 7. **Finalization**
///    - Re-applies web server ownership to every file just written
///    - With `setup`: runs `wp core install` and the profile's options as
///      `www-data` (URL `https://` iff `ssl`); a failure reverts the spawn. Last,
///      so that nothing comes between the generated passwords and their output
///
/// # Rollback Behavior
///
/// If any step fails or panics, the function:
/// 1. Stops execution immediately
/// 2. Reverts all completed steps in reverse order, once
/// 3. Reloads Nginx if it may already have loaded the site
/// 4. Returns the error with what is left ([`Aftermath`])
///
/// # Directory Structure Created
///
/// ```text
/// /var/www/html/{site_name}/        # Site root
/// ├── (WordPress files)              # If WordPress enabled
/// │   └── wp-content/uploads/        # Created here, not shipped by WordPress
/// └── index.html                     # If static site
///
/// /etc/nginx/conf.d/{site_name}.conf # Nginx config
///
/// /etc/nginx/ssl/{site_name}/        # If SSL enabled
/// ├── privkey.pem                    # Private key
/// └── fullchain.pem                  # Certificate chain
/// ```
///
/// # Permissions
///
/// - Site directory: 777 (www-data:www-data ownership, applied recursively to
///   every file once the last one is written)
/// - `wp-content/uploads`: 777 (www-data:www-data ownership)
/// - SSL directory: 750 (current_user:root ownership)
/// - Configuration files: Created with default umask
///
/// # Returns
///
/// The site. Its login is not shown yet: call [`Spawned::report`].
///
/// # Errors
///
/// Already printed: a refusal by [`check_spawn`] (nothing changed), or the
/// failed step after the rollback.
///
/// # Example
///
/// ```no_run
/// // Create a WordPress site with SSL
/// spawn_site("example.local", true, Some(DownloadUrl::default()), PhpVersion::default_version(), None)?;
///
/// // Create a static site without SSL or WordPress, served by PHP-FPM 8.3
/// // (static sites still need a live PHP-FPM socket)
/// let php = PhpVersion::parse("8.3").expect("8.3 is a valid PHP version");
/// spawn_site("static.local", false, None, php, None)?;
///
/// // Create a fully installed WordPress site (no wizard)
/// let setup = NamedProfile { name: "default".into(), profile: SetupProfile::default() };
/// spawn_site("wp.local", false, Some(DownloadUrl::default()), php, Some(setup))?;
/// ```
///
/// # See Also
///
/// * [`crate::cli::delete::delete_site`] - To remove a created site
/// * [`crate::cli::toggle::deactivate_site`] - To temporarily disable a site
pub fn spawn_site(
    site_name: &str,
    ssl: bool,
    wordpress: Option<DownloadUrl>,
    php: PhpVersion,
    setup: Option<NamedProfile>,
) -> Result<Spawned, CommandError> {
    out!("Preparing to create site: {}", site_name);
    out!();
    let plan = check_spawn(site_name, ssl, wordpress, php, setup)?;
    announce(&plan);
    transact(
        &plan.config,
        |steps| provision(&plan, steps),
        |steps| revert_site_spawn(site_name, steps, &plan.config),
    )?;
    Ok(Spawned(plan))
}

/// The site [`spawn_site`] created: everything of the plan exists.
#[must_use = "it holds the only copy of the generated passwords"]
pub struct Spawned(SpawnPlan);

impl Spawned {
    /// Reports the site and hands over its logins. Nothing is reverted here.
    ///
    /// # Arguments
    ///
    /// * `json` - Put the passwords into the document and nowhere else.
    ///   Otherwise print the login URL and each user's login, role and (if
    ///   generated) password.
    ///
    /// # Errors
    ///
    /// Only without `json`: generated passwords could not be printed and are
    /// lost. How to set new ones is printed.
    pub fn report(&self, json: bool) -> Outcome {
        match &self.0.setup {
            Some(_) if json => print_setup_done(),
            Some(setup) => {
                print_setup_summary(setup, &site_url(&self.0.config)).map_err(|()| lost_login())?;
            }
            None => {}
        }
        Ok(CommandOutput {
            result: Some(Report::Spawn(Box::new(self.result()))),
            warnings: Vec::new(),
            if_lost: self.lost_document_lines(),
        })
    }

    /// The document's `result`.
    fn result(&self) -> SpawnReport {
        let config = &self.0.config;
        SpawnReport {
            site: config.site_name.clone(),
            url: site_url(config).to_string(),
            docroot: config.root.clone(),
            nginx_config: config.nginx_config_file_path.clone(),
            php_version: config.php_version.to_string(),
            ssl: config.ssl_root.is_some(),
            wordpress: self.0.wordpress.as_ref().map(|_| self.wordpress()),
        }
    }

    /// `result.wordpress` of a site that has WordPress.
    fn wordpress(&self) -> WordpressReport {
        let config = &self.0.config;
        let setup = self.0.setup.as_ref();
        WordpressReport {
            installed: Some(setup.is_some()),
            profile: setup.map(|setup| setup.profile_name().to_string()),
            login_url: login_url(&site_url(config)),
            database: database_report(&config.site_name),
            users: setup.map(PreparedSetup::users).unwrap_or_default(),
        }
    }

    /// What stderr says if the document cannot be written.
    fn lost_document_lines(&self) -> Vec<String> {
        let site_name = &self.0.config.site_name;
        let created = format!("  Site '{site_name}' was created and works; nothing is reverted.");
        let setup = self.0.setup.iter();
        std::iter::once(created)
            .chain(setup.flat_map(PreparedSetup::lost_document_lines))
            .collect()
    }
}

/// The address of the spawned site: `https` iff `--ssl`.
fn site_url(config: &NginxConfig) -> SiteUrl {
    spawn_setup_url(&config.site_name, config.ssl_root.is_some())
}

/// The error after a login summary that could not be written (the text is
/// already printed): the site works, so nothing is rolled back. Only without
/// `--json`, which does not print the summary, so code and text reach nobody.
fn lost_login() -> CommandError {
    CommandError::new(
        ErrorCode::WordpressSetupFailed,
        SiteState::Partial,
        "The site was created, but its login could not be shown.",
    )
}

/// What `spawn` is going to create; every check has passed.
struct SpawnPlan {
    /// Site name, paths and PHP version; `ssl_root` is set with `--ssl` only.
    config: NginxConfig,
    /// Where WordPress comes from; `None` for a static site.
    wordpress: Option<DownloadUrl>,
    /// The WordPress setup; `None` without `--setup`.
    setup: Option<PreparedSetup>,
}

impl SpawnPlan {
    /// Who may reach the new WordPress before it is installed (pure).
    fn access(&self) -> Access {
        match self.setup {
            Some(_) => Access::Closed,
            None => Access::Open,
        }
    }
}

/// Runs every check of `spawn`. Changes nothing, apart from the shared WP-CLI
/// state directory.
///
/// # Arguments
///
/// See [`spawn_site`].
///
/// # Errors
///
/// The first check that failed, printed.
fn check_spawn(
    site_name: &str,
    ssl: bool,
    wordpress: Option<DownloadUrl>,
    php: PhpVersion,
    setup: Option<NamedProfile>,
) -> Result<SpawnPlan, CommandError> {
    check_nginx_configuration("spawning a new site")?;
    check_site_name(site_name)?;
    let config = build_spawn_config(site_name, ssl, php);
    check_name_unused(&config)?;
    check_name_and_paths(&config)?;
    check_way_to_site(&config)?;
    let wp = wordpress.is_some();
    check_name_conflict(site_name, NewSiteAction::Spawn { wp })?;
    check_fpm_available(config.php_version)?;
    check_spawn_obstacle(&config, wp)?;
    let setup = setup
        .map(|profile| prepare_spawn_setup(&profile, site_name, &config))
        .transpose()?;
    Ok(SpawnPlan {
        config,
        wordpress,
        setup,
    })
}

/// Refuses a name whose site directory or config exists. A deactivated site
/// normally still has its directory, so its config is looked at first; with an
/// active config next to it, `activate` would not help.
///
/// # Arguments
///
/// * `config` - The spawn's config.
///
/// # Errors
///
/// `site_deactivated`, or `site_not_managed` if the deactivated config is not
/// e2sp's, which `activate` refuses; `site_exists` for an active config;
/// `leftovers_found` for a directory without any config: no other command takes
/// that for a site either. Printed.
fn check_name_unused(config: &NginxConfig) -> Result<(), CommandError> {
    let site_name = &config.site_name;
    let configs = SiteConfigs::inspect(&config.nginx_config_file_path);
    let has_active = configs.active != ConfigFileState::Absent;
    if !has_active && let Some(lines) = deactivated_spawn_refusal(site_name, &configs) {
        let code = match configs.deactivated {
            ConfigFileState::Managed => ErrorCode::SiteDeactivated,
            _ => ErrorCode::SiteNotManaged,
        };
        return Err(CommandError::refusal(code, &lines));
    }
    // An active config that cannot be looked up counts as one.
    if has_active {
        let line = format!("✗ Site '{site_name}' seems to already exist. Cannot continue.");
        return Err(CommandError::refusal(ErrorCode::SiteExists, &[line]));
    }
    if sites::check_if_site_exists(config) {
        let lines = directory_left_refusal(site_name, &config.root);
        return Err(CommandError::refusal(ErrorCode::LeftoversFound, &lines));
    }
    Ok(())
}

/// Message for a name whose site directory exists without any config (pure).
///
/// # Arguments
///
/// * `site_name` - The site that was not created.
/// * `root` - Its directory.
fn directory_left_refusal(site_name: &str, root: &str) -> [String; 2] {
    [
        format!(
            "✗ Site '{site_name}' seems to already exist: '{root}' is there, but no Nginx config. Cannot continue."
        ),
        format!(
            "  Nothing was changed. `e2sp delete {site_name}` lists what is left under the name; or choose another name."
        ),
    ]
}

/// `spawn --setup` preflight, before any mutation: resolves `profile` for
/// the site and checks WP-CLI with
/// the site's PHP version.
///
/// # Arguments
///
/// * `profile` - Raw setup profile and its name.
/// * `site_name` - Validated site name.
/// * `nginx_config` - The spawn's config (site root and PHP version).
///
/// # Errors
///
/// See [`crate::cli::setup::prepare_setup`].
fn prepare_spawn_setup(
    profile: &NamedProfile,
    site_name: &str,
    nginx_config: &NginxConfig,
) -> Result<PreparedSetup, CommandError> {
    prepare_setup(
        &profile.profile,
        &profile.name,
        site_name,
        Path::new(&nginx_config.root),
        nginx_config.php_version,
        SetupCommand::Spawn,
    )
}

/// Says what is about to be created.
///
/// # Arguments
///
/// * `plan` - The checked plan.
fn announce(plan: &SpawnPlan) {
    if plan.config.ssl_root.is_some() {
        ssl::print_ssl_warning(&plan.config.site_name);
    }
    match &plan.wordpress {
        Some(url) => out!(
            "WordPress will be installed on this site (downloaded from {}).",
            url.host()
        ),
        None => out!("WordPress will not be installed on this site."),
    }
}

/// Why [`provision`] stopped. Already printed.
#[derive(Debug)]
struct ProvisionError {
    /// Stable code.
    code: ErrorCode,
    /// The printed text, with nginx's output if that was printed apart.
    text: String,
    /// What the failed step left although it is not in the recorded steps.
    left: Option<Left>,
    /// The step panicked: nobody knows what it left.
    panicked: bool,
}

impl ProvisionError {
    /// Prints `text`, which may be untrusted, and returns it as an error of a
    /// step that left nothing.
    fn report(code: ErrorCode, text: String) -> Self {
        err!("{text}");
        Self {
            code,
            text,
            left: None,
            panicked: false,
        }
    }

    /// [`Self::report`] of a panic, which the panic hook has described.
    fn of_panic() -> Self {
        let text = "✗ e2sp stopped because of an internal error. This is a bug in e2sp.\n  \
                    What it has recorded is reverted, but something may be left: check the site before you run e2sp for it again.";
        Self {
            panicked: true,
            ..Self::report(ErrorCode::InternalError, text.to_string())
        }
    }

    /// The same error of a step that left `left`.
    fn leaving(self, left: Option<Left>) -> Self {
        Self { left, ..self }
    }

    /// The command's error.
    ///
    /// # Arguments
    ///
    /// * `rollback` - What was reverted; `None` if there was nothing to revert.
    /// * `config` - The spawn's config.
    fn after(self, rollback: Option<Rollback>, config: &NginxConfig) -> CommandError {
        let acme = acme_path(acme_binary());
        let out_of_reach = safe_dir::is_out_of_reach(Path::new(&config.root));
        let checked = |left: Left| left.or_exposed(out_of_reach);
        let rollback = rollback.map(|done| Rollback {
            left: done.left.into_iter().map(checked).collect(),
            ..done
        });
        let left = self.left.map(checked);
        let after = Aftermath::new(rollback, left, self.panicked, config, &acme);
        CommandError::after_rollback(self.code, &self.text, after)
    }
}

/// The path of acme.sh for a command to run by hand.
///
/// # Arguments
///
/// * `binary` - The acme.sh this run uses.
pub(super) fn acme_path(binary: &AcmeBinary) -> String {
    match binary {
        AcmeBinary::Found(path) => path.to_string_lossy().into_owned(),
        // Then nothing was registered and no command names it.
        AcmeBinary::Missing | AcmeBinary::Untrusted { .. } => "acme.sh".to_string(),
    }
}

/// Creates something in steps, and reverts the completed ones if it fails or
/// panics. A panic in `rollback` itself goes on to the caller
/// ([`crate::cli::panic_guard`]): there is never a second rollback.
///
/// # Arguments
///
/// * `config` - The spawn's config.
/// * `provision` - Does the work and records each completed step.
/// * `rollback` - Reverts the recorded steps; not called without any.
///
/// # Returns
///
/// The result of `provision`.
///
/// # Errors
///
/// The error of `provision`, or `internal_error`, with what is left.
fn transact<T>(
    config: &NginxConfig,
    provision: impl FnOnce(&mut Vec<SpawnSteps>) -> Result<T, ProvisionError>,
    rollback: impl FnOnce(&[SpawnSteps]) -> Rollback,
) -> Result<T, CommandError> {
    let mut steps = Vec::new();
    // Unwind safe: a panic between two steps leaves `steps` complete, one within
    // a step only misses that step, and the state says so.
    let result = panic::catch_unwind(AssertUnwindSafe(|| provision(&mut steps)))
        .unwrap_or_else(|_| Err(ProvisionError::of_panic()));
    result.map_err(|error| {
        let rollback = (!steps.is_empty()).then(|| rollback(&steps));
        error.after(rollback, config)
    })
}

/// Creates the site. Never rolls back: that is up to [`transact`].
///
/// # Arguments
///
/// * `plan` - What to create.
/// * `steps` - Receives each completed step.
///
/// # Errors
///
/// The first step that failed, printed.
fn provision(plan: &SpawnPlan, steps: &mut Vec<SpawnSteps>) -> Result<(), ProvisionError> {
    let config = &plan.config;
    create_http_config(config, steps)?;
    create_site_directory(config, steps)?;
    load_site(steps)?;
    if let Some(ssl_root) = &config.ssl_root {
        enable_https(config, ssl_root, steps)?;
    }
    reload_nginx().map_err(|e| reload_failed(&e))?;
    // A later failure puts a reused registration back.
    if config.ssl_root.is_some() {
        settle_renewals(config);
    }
    // Nginx serves the site already, so with `--setup` it stays closed until WordPress
    // is installed (`utils::wp_guard`). Nothing that takes time may come after the
    // setup, whose passwords nobody has seen yet.
    match &plan.wordpress {
        Some(url) => install_wordpress(config, url, plan.access(), steps)?,
        None => create_default_page(config),
    }
    hand_over_files(config)?;
    if let Some(setup) = &plan.setup {
        set_up_wordpress(setup, config)?;
    }
    Ok(())
}

/// Creates the config file with the HTTP block.
///
/// # Errors
///
/// `filesystem_failed`.
fn create_http_config(
    config: &NginxConfig,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    let path = &config.nginx_config_file_path;
    create_nginx_file(path, &config.generate_config(NginxProtocol::Http)).map_err(|e| {
        not_created(
            "Failed to create Nginx configuration file for HTTP",
            &e,
            config,
        )
    })?;
    out!("✓ Nginx configuration file for HTTP created successfully");
    steps.push(SpawnSteps::CreateNginxConfig);
    Ok(())
}

/// The error for a file or directory that was not created: names what is left,
/// as nothing else may remove it.
///
/// # Arguments
///
/// * `what` - What failed.
/// * `error` - Why.
/// * `config` - The spawn's config.
fn not_created(what: &str, error: &FileCreationError, config: &NginxConfig) -> ProvisionError {
    let mut text = format!("✗ {what}: {error}");
    if let Some(hint) = leftover_hint(error) {
        text = format!("{text}\n{hint}");
    }
    ProvisionError::report(ErrorCode::FilesystemFailed, text)
        .leaving(Left::by_creation(error, config))
}

/// Creates the site directory, owned by the web server: a static site is
/// writable from the start. The tree is handed over again once every file is
/// written ([`hand_over_files`]).
///
/// # Errors
///
/// `filesystem_failed`.
fn create_site_directory(
    config: &NginxConfig,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    sites::create_directory_if_not_exists(&config.root, Some(0o777))
        .map_err(|e| not_created("Failed to create site directory", &e, config))?;
    steps.push(SpawnSteps::CreateSiteDirectory);
    sites::set_web_server_ownership(&config.root).map_err(|e| {
        let text = format!("✗ Failed to set Sites directory ownership: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
    })?;
    out!("✓ Site directory created successfully");
    Ok(())
}

/// Makes nginx serve the site over HTTP, which the certificate needs.
///
/// # Errors
///
/// `nginx_config_failed` or `nginx_reload_failed`.
fn load_site(steps: &mut Vec<SpawnSteps>) -> Result<(), ProvisionError> {
    check_changed_configuration("HTTP")?;
    record_first_reload(reload_nginx(), steps)
}

/// Records the first reload also when it was killed at its time limit: Nginx
/// may have got the signal, so the rollback must reload it.
///
/// # Arguments
///
/// * `reloaded` - From [`reload_nginx`].
/// * `steps` - Receives the step.
///
/// # Errors
///
/// `nginx_reload_failed`.
fn record_first_reload(
    reloaded: Result<(), ReloadError>,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    if matches!(reloaded, Ok(()) | Err(ReloadError::TimedOut(_))) {
        steps.push(SpawnSteps::NginxReloaded);
    }
    reloaded.map_err(|e| reload_failed(&e))
}

/// Runs `nginx -t` after a change of the site's config.
///
/// # Arguments
///
/// * `block` - `HTTP` or `HTTPS`: what was added.
///
/// # Errors
///
/// `nginx_config_failed`.
fn check_changed_configuration(block: &str) -> Result<(), ProvisionError> {
    validate_nginx_configuration().map_err(|e| config_failed(block, &e))
}

/// The error for a failed `nginx -t` after the `block` was added:
/// `nginx_config_failed`.
fn config_failed(block: &str, error: &ConfigCheckError) -> ProvisionError {
    let text =
        format!("✗ Nginx configuration validation failed after creating {block} config. \n{error}");
    ProvisionError::report(ErrorCode::NginxConfigFailed, text)
}

/// The error for a failed reload: `nginx_reload_failed`. nginx's output is
/// already printed, so only the document gets it.
fn reload_failed(error: &ReloadError) -> ProvisionError {
    let text = |error: &str| format!("✗ Failed to reload Nginx: {error}");
    let printed = ProvisionError::report(ErrorCode::NginxReloadFailed, text(&error.to_string()));
    ProvisionError {
        text: text(&error.with_output()),
        ..printed
    }
}

/// Gets a certificate and adds the HTTPS block. acme.sh reloads nginx.
///
/// # Arguments
///
/// * `config` - The spawn's config.
/// * `ssl_root` - Its SSL directory.
/// * `steps` - Receives each completed step.
///
/// # Errors
///
/// `filesystem_failed`, `ssl_failed` or `nginx_config_failed`.
fn enable_https(
    config: &NginxConfig,
    ssl_root: &str,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    out!("SSL will be enabled for this site.");
    sites::create_directory_if_not_exists(ssl_root, Some(0o750))
        .map_err(|e| not_created("Failed to create SSL directory", &e, config))?;
    out!("✓ SSL directory created successfully");
    steps.push(SpawnSteps::CreateSSLDirectory);

    issue_certificate(config, steps)?;
    add_https_block(config, steps)?;
    check_changed_configuration("HTTPS")?;
    hand_over_ssl_directory(ssl_root);
    Ok(())
}

/// Gives the SSL directory to the user behind `sudo`. A failure is not worth a
/// rollback, as nginx reads the files as root, and only the document tells it.
fn hand_over_ssl_directory(ssl_root: &str) {
    let owner = sites::get_sudo_user();
    let changed = sites::set_path_owner_recursive(Some(&owner), Some("root"), ssl_root);
    if let Err(e) = changed {
        let text = format!("The owner of '{ssl_root}' was not changed: {e}");
        diag::record(
            WarningCode::SslOwnershipFailed,
            Some(Path::new(ssl_root)),
            &text,
        );
    }
}

/// Has acme.sh issue and install the certificate, with its tokens outside the
/// site: the config of [`create_http_config`], which nginx has loaded by now,
/// serves them. The registration is recorded first: acme.sh keeps it when issuing
/// fails.
///
/// # Errors
///
/// `filesystem_failed` if the directory for the tokens cannot be used (acme.sh did
/// not run); `ssl_failed`.
fn issue_certificate(
    config: &NginxConfig,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    ensure_challenge_dir().map_err(|e| {
        let text = format!("✗ The directory for ACME challenges cannot be used: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
    })?;
    let before = ssl::registrations_before_run(&config.site_name).map_err(|e| ssl_failed(&e))?;
    steps.push(SpawnSteps::AcmeRegistration { before });
    ssl::generate_ssl(config, ACME_CHALLENGE_ROOT).map_err(|e| ssl_failed(&e))?;
    out!("✓ SSL certificates generated and installed successfully");
    steps.push(SpawnSteps::CreateSSL);
    Ok(())
}

/// The error for a certificate that was not issued or installed: `ssl_failed`.
fn ssl_failed(error: &str) -> ProvisionError {
    let text = format!("✗ SSL generation failed: {error}");
    ProvisionError::report(ErrorCode::SslFailed, text)
}

/// Appends the HTTPS block to the config file.
///
/// # Errors
///
/// `filesystem_failed`.
fn add_https_block(
    config: &NginxConfig,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    let block = config.generate_config(NginxProtocol::Https);
    append_to_nginx_file(&config.nginx_config_file_path, &block).map_err(|e| {
        let text = format!("✗ Failed to update Nginx configuration file for HTTPS: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
    })?;
    out!("✓ Nginx configuration file updated for HTTPS successfully");
    steps.push(SpawnSteps::CreateNginxConfigWithSSL);
    Ok(())
}

/// Installs WordPress: files, database, `wp-config.php`, uploads directory.
///
/// # Arguments
///
/// * `config` - The spawn's config.
/// * `url` - Where the archive comes from.
/// * `access` - Who may reach it from the start.
/// * `steps` - Receives each completed step.
///
/// # Errors
///
/// See [`install_failure_code`]; `database_exists`, `database_failed` or
/// `filesystem_failed`.
fn install_wordpress(
    config: &NginxConfig,
    url: &DownloadUrl,
    access: Access,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    out!("Installing WordPress on the site.");
    download_wordpress(config, url, access)?;
    let db_name = create_database(&config.site_name, steps)?;
    write_wp_config(config, &db_name, access, steps)?;
    create_uploads_directory(config)
}

/// Creates the uploads directory: WordPress ships none and cannot create one
/// itself while the tree still belongs to root, so this comes before the site
/// is handed over.
///
/// # Errors
///
/// `filesystem_failed`.
fn create_uploads_directory(config: &NginxConfig) -> Result<(), ProvisionError> {
    sites::create_wp_uploads_directory(&config.root).map_err(|e| {
        let text = format!("✗ Failed to create WordPress uploads directory: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
    })?;
    out!("✓ WordPress uploads directory created successfully");
    Ok(())
}

/// Downloads and extracts WordPress into the site directory.
///
/// # Errors
///
/// See [`install_failure_code`].
fn download_wordpress(
    config: &NginxConfig,
    url: &DownloadUrl,
    access: Access,
) -> Result<(), ProvisionError> {
    sites::put_wordpress_in_site_directory(&config.root, url, access)
        .map_err(|e| files_not_installed(&e, config))?;
    out!("✓ WordPress installed successfully in site directory");
    Ok(())
}

/// The error for WordPress files that were not installed, with the download
/// directory if that is left.
fn files_not_installed(error: &FileCreationError, config: &NginxConfig) -> ProvisionError {
    let text = format!("✗ Failed to install WordPress: {error}");
    ProvisionError::report(install_failure_code(error), text)
        .leaving(Left::by_creation(error, config))
}

/// Creates the site's database.
///
/// # Returns
///
/// Its name.
///
/// # Errors
///
/// See [`database_error`].
fn create_database(site_name: &str, steps: &mut Vec<SpawnSteps>) -> Result<String, ProvisionError> {
    let db_name = db::create_db_name(site_name);
    out!("Creating database '{}'...", db_name);
    let db_name = db::create_site_database(&db_name).map_err(|e| database_error(&e, &db_name))?;
    out!("✓ Database created successfully: {}", db_name);
    steps.push(SpawnSteps::CreateDatabase(db_name.clone()));
    Ok(db_name)
}

/// The error for a database that was not created: `database_exists` if someone
/// else created it after the checks, else `database_failed`.
///
/// # Arguments
///
/// * `failure` - From [`db::create_site_database`].
/// * `db_name` - The database.
fn database_error(failure: &CreateFailure, db_name: &str) -> ProvisionError {
    let code = match failure.cause {
        DbError::DatabaseExists(_) => ErrorCode::DatabaseExists,
        _ => ErrorCode::DatabaseFailed,
    };
    let text = format!("✗ Failed to create database: {}", failure.cause);
    let left = failure
        .left
        .map(|left| Left::by_create_database(left, db_name));
    ProvisionError::report(code, text).leaving(left)
}

/// Writes `wp-config.php`.
///
/// # Errors
///
/// `filesystem_failed`.
fn write_wp_config(
    config: &NginxConfig,
    db_name: &str,
    access: Access,
    steps: &mut Vec<SpawnSteps>,
) -> Result<(), ProvisionError> {
    sites::create_wp_config_file(
        &config.root,
        db_name,
        DB_USER,
        DB_PASSWORD,
        DB_HOST,
        DB_CHARSET,
        access,
    )
    .map_err(|e| {
        let text = format!("✗ Failed to create wp-config.php file: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
            .leaving(Left::by_creation(&e, config))
    })?;
    out!("✓ WordPress configuration file created successfully");
    steps.push(SpawnSteps::CreateWPConfigFile);
    Ok(())
}

/// Creates the page of a static site. A failure is only a warning: the site is
/// served, it just has no page yet.
fn create_default_page(config: &NginxConfig) {
    let path = default_page(&config.root);
    if let Err(e) = sites::create_site_file(&path, HTML_DEFAULT_INDEX_FILE) {
        warn_about_default_page(&e, &config.root);
    }
}

/// Path of the page of the static site in `root`.
fn default_page(root: &str) -> String {
    format!("{root}/index.html")
}

/// Warns that a static site has no page.
///
/// # Arguments
///
/// * `error` - Why it was not created.
/// * `root` - The site directory.
fn warn_about_default_page(error: &FileCreationError, root: &str) {
    let failed = format!("⚠️  Warning: the default page was not created: {error}");
    let advice = format!("  The site works; add your own index file to '{root}'.");
    let lines: Vec<String> = [Some(failed), leftover_hint(error), Some(advice)]
        .into_iter()
        .flatten()
        .collect();
    let page = default_page(root);
    let text = lines.join("\n");
    diag::warn(WarningCode::IndexNotCreated, Some(Path::new(&page)), &text);
}

/// Hands the finished tree to the web server. Everything in it was written by
/// root, and PHP-FPM must own it to write uploads, plugins, themes and
/// debug.log.
///
/// # Errors
///
/// `filesystem_failed`.
fn hand_over_files(config: &NginxConfig) -> Result<(), ProvisionError> {
    sites::set_web_server_ownership(&config.root).map_err(|e| {
        let text = format!("✗ Failed to set site directory ownership: {e}");
        ProvisionError::report(ErrorCode::FilesystemFailed, text)
    })?;
    out!("✓ Site files ownership set to {}", WEB_SERVER_USER);
    Ok(())
}

/// Runs the setup of `--setup` for the site's address ([`site_url`]). Needs the
/// database, `wp-config.php` and the web server's ownership.
///
/// # Arguments
///
/// * `setup` - From [`prepare_spawn_setup`].
/// * `config` - The spawn's config.
///
/// # Errors
///
/// `wordpress_setup_failed`.
fn set_up_wordpress(setup: &PreparedSetup, config: &NginxConfig) -> Result<(), ProvisionError> {
    run_spawn_setup(setup, &site_url(config))
        .map_err(|e| setup_failed(setup_failure_text(setup, &e)))
}

/// The error for a failed setup, told by `text`: `wordpress_setup_failed`.
fn setup_failed(text: String) -> ProvisionError {
    ProvisionError::report(ErrorCode::WordpressSetupFailed, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::outcome::StepCode;
    use crate::constants::NGINX_HTTP_CONFIG_MARKER;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;

    /// Any config; nothing here touches its paths.
    fn config() -> NginxConfig {
        let paths = ["/nonexistent/html", "/nonexistent/conf.d"].map(String::from);
        let [sites, conf_d] = paths;
        NginxConfig::new("shop.example.com".into(), sites, conf_d, true)
    }

    /// An error of a step.
    fn failure() -> ProvisionError {
        ProvisionError::report(ErrorCode::SslFailed, "✗ no".into())
    }

    /// Names of `steps`, in order.
    fn names(steps: &[SpawnSteps]) -> Vec<&'static str> {
        let name = |step: &SpawnSteps| match step {
            SpawnSteps::CreateNginxConfig => "config",
            SpawnSteps::CreateSiteDirectory => "site",
            _ => "other",
        };
        steps.iter().map(name).collect()
    }

    /// Runs [`transact`] with `provision` and a rollback that works.
    ///
    /// # Returns
    ///
    /// The result, and the steps each rollback was called with.
    fn run(
        provision: impl FnOnce(&mut Vec<SpawnSteps>) -> Result<u8, ProvisionError>,
    ) -> (Result<u8, CommandError>, Vec<Vec<&'static str>>) {
        let rollbacks = RefCell::new(Vec::new());
        let result = transact(&config(), provision, |steps| {
            rollbacks.borrow_mut().push(names(steps));
            let mut rollback = Rollback::default();
            rollback.done(StepCode::NginxConfig);
            rollback
        });
        (result, rollbacks.into_inner())
    }

    #[test]
    fn success_is_never_rolled_back() {
        let (result, rollbacks) = run(|steps| {
            steps.push(SpawnSteps::CreateNginxConfig);
            Ok(7)
        });
        assert_eq!(result, Ok(7));
        assert!(rollbacks.is_empty());
    }

    #[test]
    fn an_error_is_rolled_back_once_with_every_step() {
        let (result, rollbacks) = run(|steps| {
            steps.push(SpawnSteps::CreateNginxConfig);
            steps.push(SpawnSteps::CreateSiteDirectory);
            Err(failure())
        });
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::SslFailed);
        assert_eq!(error.state(), SiteState::RolledBack);
        assert_eq!(rollbacks, [["config", "site"]]);
    }

    #[test]
    fn a_panic_is_rolled_back_once_and_stays_partial() {
        let (result, rollbacks) = run(|steps| {
            steps.push(SpawnSteps::CreateNginxConfig);
            panic!("test");
        });
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::InternalError);
        assert_eq!(error.state(), SiteState::Partial);
        assert_eq!(rollbacks, [["config"]]);
    }

    #[test]
    fn without_a_step_nothing_is_rolled_back() {
        let (result, rollbacks) = run(|_| Err(failure()));
        assert_eq!(result.unwrap_err().state(), SiteState::Unchanged);
        assert!(rollbacks.is_empty());

        let (result, rollbacks) = run(|_| Err(failure().leaving(Some(Left::NginxConfig))));
        assert_eq!(result.unwrap_err().state(), SiteState::Partial);
        assert!(rollbacks.is_empty());

        let (result, rollbacks) = run(|_| panic!("test"));
        assert_eq!(result.unwrap_err().state(), SiteState::Partial);
        assert!(rollbacks.is_empty());
    }

    /// The panic goes on (to `panic_guard`), without a second rollback.
    #[test]
    fn a_panic_in_the_rollback_does_not_start_another() {
        let runs = Cell::new(0);
        let provision = |steps: &mut Vec<SpawnSteps>| {
            steps.push(SpawnSteps::CreateNginxConfig);
            Err::<(), _>(failure())
        };
        let transaction = || {
            transact(&config(), provision, |_| {
                runs.set(runs.get() + 1);
                panic!("test")
            })
        };
        assert!(panic::catch_unwind(AssertUnwindSafe(transaction)).is_err());
        assert_eq!(runs.get(), 1);
    }

    #[test]
    fn a_failed_rollback_step_makes_it_partial() {
        let provision = |steps: &mut Vec<SpawnSteps>| {
            steps.push(SpawnSteps::CreateSiteDirectory);
            Err::<(), _>(failure())
        };
        let result = transact(&config(), provision, |_| {
            let mut rollback = Rollback::default();
            rollback.failed(StepCode::SiteDirectory, Left::SiteDirectory, "busy");
            rollback
        });
        assert_eq!(result.unwrap_err().state(), SiteState::Partial);
    }

    /// What [`Spawned::report`] says about a site of [`config`].
    fn spawned(ssl: bool, wordpress: bool, setup: Option<PreparedSetup>) -> CommandOutput {
        let paths = ["/var/www/html", "/etc/nginx/conf.d"].map(String::from);
        let [sites, conf_d] = paths;
        let plan = SpawnPlan {
            config: NginxConfig::new("shop.example.com".into(), sites, conf_d, ssl),
            wordpress: wordpress.then(DownloadUrl::default),
            setup,
        };
        Spawned(plan).report(true).unwrap()
    }

    /// The document of a site, without what is the same for every command.
    fn result(output: &CommandOutput) -> serde_json::Value {
        serde_json::to_value(&output.result).unwrap()
    }

    #[test]
    fn report_of_a_static_site() {
        let output = spawned(false, false, None);
        assert_eq!(
            result(&output),
            serde_json::json!({
                "site": "shop.example.com",
                "url": "http://shop.example.com",
                "docroot": "/var/www/html/shop.example.com",
                "nginx_config": "/etc/nginx/conf.d/shop.example.com.conf",
                "php_version": "8.5",
                "ssl": false,
                "wordpress": null,
            })
        );
        assert_eq!(output.if_lost.len(), 1, "{:?}", output.if_lost);
        assert!(output.if_lost[0].contains("'shop.example.com' was created"));
    }

    #[test]
    fn report_of_a_wordpress_that_still_needs_its_wizard() {
        let output = spawned(true, true, None);
        let result = result(&output);
        assert_eq!(result["url"], "https://shop.example.com");
        assert_eq!(result["ssl"], true);
        assert_eq!(
            result["wordpress"],
            serde_json::json!({
                "installed": false,
                "profile": null,
                "login_url": "https://shop.example.com/wp-admin",
                "database": {
                    "name": "wp_shop_example_com", "user": "wordpress", "host": "localhost",
                },
                "users": [],
            })
        );
        assert_eq!(output.if_lost.len(), 1);
    }

    /// If the document is lost, the way to new passwords is told, but none of
    /// the passwords.
    #[test]
    fn report_of_an_installed_wordpress_holds_the_logins() {
        let output = spawned(false, true, Some(PreparedSetup::for_tests()));
        let wordpress = &result(&output)["wordpress"];
        assert_eq!(wordpress["installed"], true);
        assert_eq!(wordpress["profile"], "default");
        let users = wordpress["users"].as_array().unwrap();
        assert_eq!(users.len(), 2);
        let hints = output.if_lost.join("\n");
        let debug = format!("{output:?}");
        for (user, name) in users.iter().zip(["test", "non-admin"]) {
            assert_eq!(user["username"], name);
            assert!(hints.contains(&format!("set a new password for {name}")));
            let password = user["password"].as_str().unwrap();
            assert_eq!(password.len(), 24);
            assert!(!hints.contains(password) && !debug.contains(password));
        }
    }

    #[test]
    fn a_missing_default_page_is_a_warning() {
        let plain = FileCreationError::FileWriteFailed("full".into());
        let leftover = FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("full".into())),
            path: "/site/index.html".into(),
            reason: "busy".into(),
        };
        warn_about_default_page(&plain, "/site");
        warn_about_default_page(&leftover, "/site");
        let warnings = serde_json::to_value(diag::take()).unwrap();
        let message = |n: usize| warnings[n]["message"].as_str().unwrap();
        assert_eq!(warnings[0]["code"], "index_not_created");
        assert_eq!(warnings[0]["path"], "/site/index.html");
        assert!(message(0).starts_with("the default page was not created: "));
        assert!(message(0).ends_with("full The site works; add your own index file to '/site'."));
        assert_eq!(warnings[1]["path"], "/site/index.html");
        assert!(message(1).contains(" Remove '/site/index.html' by hand"));
    }

    #[test]
    fn an_ssl_directory_that_cannot_be_handed_over_is_a_warning() {
        hand_over_ssl_directory("/nonexistent/ssl");
        let warnings = serde_json::to_value(diag::take()).unwrap();
        assert_eq!(warnings.as_array().unwrap().len(), 1);
        assert_eq!(warnings[0]["code"], "ssl_ownership_failed");
        assert_eq!(warnings[0]["path"], "/nonexistent/ssl");
    }

    /// The code and state of `step` when it fails after the config file was
    /// created and the rollback removes everything recorded.
    fn ending(
        step: impl FnOnce(&mut Vec<SpawnSteps>) -> Result<(), ProvisionError>,
    ) -> (ErrorCode, SiteState) {
        let (result, _) = run(|steps| {
            steps.push(SpawnSteps::CreateNginxConfig);
            step(steps).map(|()| 0)
        });
        let error = result.unwrap_err();
        (error.code(), error.state())
    }

    /// Every step that writes files, on paths below a regular file.
    #[test]
    fn steps_that_cannot_write_are_filesystem_failed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        let below = file.to_str().unwrap().to_string();
        let ssl_root = format!("{below}/ssl");
        let mut config = NginxConfig::new("a.test".into(), below.clone(), below, true);
        config.ssl_root = Some(ssl_root.clone());

        let (result, _) = run(|steps| create_http_config(&config, steps).map(|()| 0));
        let error = result.unwrap_err();
        let first = (error.code(), error.state());
        assert_eq!(first, (ErrorCode::FilesystemFailed, SiteState::Unchanged));

        let clean = (ErrorCode::FilesystemFailed, SiteState::RolledBack);
        assert_eq!(ending(|s| create_site_directory(&config, s)), clean);
        assert_eq!(ending(|s| enable_https(&config, &ssl_root, s)), clean);
        assert_eq!(ending(|s| add_https_block(&config, s)), clean);
        assert_eq!(
            ending(|s| write_wp_config(&config, "wp_a", Access::Open, s)),
            clean
        );
        assert_eq!(ending(|_| create_uploads_directory(&config)), clean);
        assert_eq!(ending(|_| hand_over_files(&config)), clean);
    }

    /// The directory exists by then, so it must be recorded.
    #[test]
    fn a_site_directory_that_cannot_be_handed_over_is_recorded() {
        if nix::unistd::geteuid().is_root() {
            return; // Root may change the owner.
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("a.test".into(), path.clone(), path, false);
        let (result, rollbacks) = run(|steps| create_site_directory(&config, steps).map(|()| 0));
        assert_eq!(result.unwrap_err().code(), ErrorCode::FilesystemFailed);
        assert_eq!(rollbacks, [["site"]]);
    }

    /// The errors of the programs a step runs.
    #[test]
    fn steps_whose_program_fails_have_their_own_code() {
        let why = || "x".to_string();
        let plain = || FileCreationError::FileWriteFailed(why());
        let download = || FileCreationError::DownloadFailed(why());
        let left = |cause| FileCreationError::DownloadLeft {
            cause: Box::new(cause),
            path: "/tmp/e2sp-wp-download-1-2".into(),
        };
        let config = config();
        let invalid = ConfigCheckError::Invalid(why());
        let (clean, partial) = (SiteState::RolledBack, SiteState::Partial);
        for (error, code, state) in [
            (
                config_failed("HTTP", &invalid),
                ErrorCode::NginxConfigFailed,
                clean,
            ),
            (
                reload_failed(&ReloadError::Failed(why())),
                ErrorCode::NginxReloadFailed,
                clean,
            ),
            (ssl_failed("x"), ErrorCode::SslFailed, clean),
            (
                files_not_installed(&download(), &config),
                ErrorCode::WordpressDownloadFailed,
                clean,
            ),
            (
                files_not_installed(&left(download()), &config),
                ErrorCode::WordpressDownloadFailed,
                partial,
            ),
            (
                files_not_installed(&plain(), &config),
                ErrorCode::FilesystemFailed,
                clean,
            ),
            (
                files_not_installed(&left(plain()), &config),
                ErrorCode::FilesystemFailed,
                partial,
            ),
            (setup_failed(why()), ErrorCode::WordpressSetupFailed, clean),
        ] {
            assert_eq!(ending(|_| Err(error)), (code, state));
        }
    }

    /// A reload nginx refused.
    fn refused_reload() -> ReloadError {
        ReloadError::Refused {
            message: "status 1".into(),
            output: "\n    | [emerg] y".into(),
        }
    }

    /// The document is read without the log, so it needs nginx's words.
    #[test]
    fn a_refused_reload_is_told_with_nginx_output() {
        let error = reload_failed(&refused_reload());
        let text = "✗ Failed to reload Nginx: status 1\n    | [emerg] y";
        assert_eq!(error.text, text);
        assert_eq!(error.code, ErrorCode::NginxReloadFailed);
    }

    /// Nginx may have got the signal before the time limit; any other failure
    /// counts as "not reloaded".
    #[test]
    fn a_first_reload_killed_at_its_limit_is_recorded() {
        for (reloaded, recorded) in [
            (Ok(()), true),
            (Err(ReloadError::TimedOut("x".into())), true),
            (Err(ReloadError::Failed("x".into())), false),
            (Err(refused_reload()), false),
        ] {
            let mut steps = Vec::new();
            let result = record_first_reload(reloaded.clone(), &mut steps);
            let code = result.err().map(|error| error.code);
            let failed = reloaded.is_err().then_some(ErrorCode::NginxReloadFailed);
            assert_eq!(code, failed);
            let found = matches!(steps[..], [SpawnSteps::NginxReloaded]);
            assert_eq!(found, recorded, "{reloaded:?}");
        }
    }

    /// The code and the leftover of each kind of database failure.
    #[test]
    fn database_errors() {
        use crate::utils::db::LeftByCreate;
        let name = "wp_a";
        for (cause, left, code, expected) in [
            (
                DbError::DatabaseExists(name.into()),
                None,
                ErrorCode::DatabaseExists,
                None,
            ),
            (
                DbError::ConnectionError("down".into()),
                None,
                ErrorCode::DatabaseFailed,
                None,
            ),
            (
                DbError::MySqlError("no user".into()),
                Some(LeftByCreate::Database),
                ErrorCode::DatabaseFailed,
                Some(Left::Database(name.into())),
            ),
        ] {
            let error = database_error(&CreateFailure { cause, left }, name);
            assert_eq!((error.code, error.left), (code, expected));
        }
    }

    #[test]
    fn a_leftover_is_named_with_the_error() {
        let config = config();
        let leftover = FileCreationError::Leftover {
            cause: Box::new(FileCreationError::FileWriteFailed("full".into())),
            path: config.nginx_config_file_path.clone(),
            reason: "busy".into(),
        };
        let error = not_created("No", &leftover, &config);
        assert_eq!(error.left, Some(Left::NginxConfig));
        assert!(
            error.text.ends_with("by hand before retrying."),
            "{}",
            error.text
        );

        let plain = FileCreationError::FileWriteFailed("full".into());
        let error = not_created("No", &plain, &config);
        assert_eq!(error.left, None);
        assert_eq!(error.text, format!("✗ No: {plain}"));
    }

    #[test]
    fn a_lost_login_is_partial_and_keeps_the_site() {
        let error = lost_login();
        assert_eq!(error.state(), SiteState::Partial);
        assert_eq!(crate::cli::outcome::exit_code(&Err(error)), 1);
    }

    #[test]
    fn acme_path_is_the_resolved_one() {
        let found = AcmeBinary::Found(PathBuf::from("/opt/acme.sh"));
        assert_eq!(acme_path(&found), "/opt/acme.sh");
        assert_eq!(acme_path(&AcmeBinary::Missing), "acme.sh");
    }

    #[test]
    fn a_name_is_unused_until_a_path_of_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("a.test".into(), root.clone(), root, false);
        assert_eq!(check_name_unused(&config), Ok(()));

        let deactivated = format!("{}.deactivated", config.nginx_config_file_path);
        std::fs::write(&deactivated, NGINX_HTTP_CONFIG_MARKER).unwrap();
        let refused = check_name_unused(&config).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::SiteDeactivated);

        // Its directory is still there: the normal case.
        let code = |config| check_name_unused(config).unwrap_err().code();
        std::fs::create_dir(&config.root).unwrap();
        assert_eq!(code(&config), ErrorCode::SiteDeactivated);

        // Next to an active config, whatever else exists.
        std::fs::write(&config.nginx_config_file_path, "").unwrap();
        assert_eq!(code(&config), ErrorCode::SiteExists);
        std::fs::remove_dir(&config.root).unwrap();
        assert_eq!(code(&config), ErrorCode::SiteExists);

        std::fs::remove_file(&deactivated).unwrap();
        assert_eq!(code(&config), ErrorCode::SiteExists);

        std::fs::remove_file(&config.nginx_config_file_path).unwrap();
        std::fs::create_dir(&config.root).unwrap();
        assert_eq!(code(&config), ErrorCode::LeftoversFound);
    }

    /// `activate` would refuse it as well, so the code must not promise that.
    #[test]
    fn a_deactivated_config_of_somebody_else_is_not_managed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let config = NginxConfig::new("a.test".into(), root.clone(), root, false);
        let deactivated = format!("{}.deactivated", config.nginx_config_file_path);
        let code = || check_name_unused(&config).unwrap_err().code();
        std::fs::write(&deactivated, "server {}").unwrap();
        assert_eq!(code(), ErrorCode::SiteNotManaged);
        std::fs::remove_file(&deactivated).unwrap();
        std::fs::create_dir(&deactivated).unwrap();
        assert_eq!(code(), ErrorCode::SiteNotManaged);
        // Its directory changes nothing.
        std::fs::create_dir(&config.root).unwrap();
        assert_eq!(code(), ErrorCode::SiteNotManaged);
    }

    #[test]
    fn a_directory_without_config_is_named_and_nothing_is_to_be_removed_blindly() {
        let lines = directory_left_refusal("a.test", "/srv/a.test").join("\n");
        assert!(lines.contains("'/srv/a.test' is there"), "{lines}");
        assert!(lines.contains("`e2sp delete a.test` lists"), "{lines}");
        assert!(
            !lines.contains("--force") && !lines.contains("rm "),
            "{lines}"
        );
    }
}
