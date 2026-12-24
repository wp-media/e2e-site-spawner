//! `update --setup` on a site whose installation was interrupted. e2sp never empties a
//! database itself, but says how to get out:
//!
//! - Before WordPress had its address it refuses its own installer, so every repeat
//!   would fail ([`refine`]).
//! - After that e2sp completes the installation of a closed site, but only if nothing
//!   shows that somebody else has been in ([`check_users`]).

use std::path::Path;

use super::update::{TargetRefusal, shell_command};
use crate::cli::outcome::ErrorCode;
use crate::constants::{NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::conf_scan::{DbDrop, config_site_names, db_drop_decision, site_may_use_db};
use crate::utils::db::create_db_name;
use crate::utils::untrusted::{clean_line, inline};
use crate::utils::wp_cli::WpCli;
use crate::utils::wp_config_scan::wp_configs_naming_db;
use crate::utils::wp_tables::{Doubt, FoundUser, Unfinished, find_unfinished, reset_step};

/// The site and what to do after a reset, for the messages.
#[derive(Debug, Clone, Copy)]
pub(super) struct Target<'a> {
    /// Site name.
    pub(super) site_name: &'a str,
    /// Its root directory.
    pub(super) site_root: &'a Path,
    /// How to go on once the database is empty, e.g. `run: sudo e2sp …`.
    pub(super) then: &'a str,
}

/// A better refusal than `unknown`, if the site is only half installed.
///
/// # Arguments
///
/// * `unknown` - The refusal because `wp core is-installed` failed.
/// * `cli` - The site's WP-CLI.
/// * `target` - The site.
///
/// # Returns
///
/// `wordpress_incomplete`, with the reset in `recovery` only if e2sp finds
/// nothing that it would lose, and sees everything; else `unknown`.
pub(super) fn refine(unknown: TargetRefusal, cli: &WpCli, target: Target) -> TargetRefusal {
    let Some(found) = find_unfinished(cli) else {
        return unknown;
    };
    let foreign = foreign_use(&found.database, target);
    refusal(&found, foreign.as_deref(), cli, target.then)
}

/// Refuses to complete an installation that is not only the one of this setup. An
/// interrupted setup leaves the administrator of its profile, without a trace of use, or
/// nobody. Who has logged in and out again leaves no trace ([`FoundUser::is_used`]).
///
/// # Arguments
///
/// * `users` - From [`crate::utils::wp_tables::find_users`].
/// * `admin` - Login of the administrator of this setup.
/// * `site_name` - The site.
///
/// # Errors
///
/// `wordpress_incomplete`, always without `recovery`: a person must look. If the users
/// are not known, `setup_preflight_failed`.
pub(super) fn check_users(
    users: Option<&[FoundUser]>,
    admin: &str,
    site_name: &str,
) -> Result<(), TargetRefusal> {
    let refused = |code, lines: Vec<String>| {
        Err(TargetRefusal {
            code,
            reason: lines.join("\n"),
            recovery: Vec::new(),
        })
    };
    // Not only a new database: an administrator can add files, too.
    let start_over = format!(
        "If nothing in the site is needed, its files included, remove it and create it again: sudo e2sp delete {site_name}"
    );
    let Some(users) = users else {
        let lines = vec![
            "cannot tell which users an interrupted installation has left: the database cannot be asked, or the table of users is missing or damaged".to_string(),
            format!("  If a repeat says the same, a person must look, or start over. {start_over}"),
        ];
        return refused(ErrorCode::SetupPreflightFailed, lines);
    };
    let advice = match users {
        [] => return Ok(()),
        [user] if !user.is_used && user.login == admin => return Ok(()),
        [user] if !user.is_used => format!(
            "  If the interrupted setup had another profile, run the same command with a profile whose admin_user is '{}'.",
            inline(&user.login)
        ),
        _ => "  A person must look first: somebody else may have installed or used it, and may have added files."
            .to_string(),
    };
    let names: Vec<String> = users.iter().map(user_text).collect();
    let lines = vec![
        format!(
            "WordPress is only half installed, and not only by this setup, which would leave the user '{admin}' alone: there is {}.",
            names.join(", ")
        ),
        advice,
        format!("  Or start over. {start_over}"),
    ];
    refused(ErrorCode::WordpressIncomplete, lines)
}

/// `user` for a message (pure).
fn user_text(user: &FoundUser) -> String {
    let login = inline(&user.login);
    if user.is_used {
        format!("'{login}' (used: logged in, or has a password of an application)")
    } else {
        format!("'{login}'")
    }
}

/// Why `database` may not be this site's alone; `None` if nothing says so.
///
/// # Arguments
///
/// * `database` - The database the site uses.
/// * `target` - The site.
fn foreign_use(database: &str, target: Target) -> Option<String> {
    if database != create_db_name(target.site_name) {
        return Some("it is not the database e2sp makes for this site".to_string());
    }
    let configured = config_site_names(NGINX_CONF_D_PATH);
    let sharers = db_drop_decision(target.site_name, &configured, site_may_use_db);
    let configs = wp_configs_naming_db(SITES_PATH, database);
    shared_with(&sharers, configs, target.site_root)
}

/// Who else may use the database of a site (pure).
///
/// # Arguments
///
/// * `sharers` - The other configured sites with the same database name.
/// * `configs` - The `wp-config.php` files that name it, or cannot be read, from
///   [`wp_configs_naming_db`].
/// * `site_root` - The site, whose own file does not count.
fn shared_with(sharers: &DbDrop, configs: Vec<String>, site_root: &Path) -> Option<String> {
    match sharers {
        DbDrop::Drop => {}
        DbDrop::KeepShared(sites) => {
            return Some(format!("it may be in use by site '{}'", sites.join("', '")));
        }
        DbDrop::KeepUnknown(error) => {
            let error = clean_line(error);
            return Some(format!("the other sites cannot be checked: {error}"));
        }
    }
    let own = clean_line(&site_root.join("wp-config.php").display().to_string());
    let mut others = configs;
    others.retain(|config| *config != own);
    (!others.is_empty()).then(|| format!("it may be in use by {}", others.join(", ")))
}

/// The refusal for a half installed site (pure).
///
/// # Arguments
///
/// * `found` - What is in its database.
/// * `foreign` - From [`foreign_use`].
/// * `cli` - The site's WP-CLI, for the command.
/// * `then` - See [`Target::then`].
///
/// # Returns
///
/// With the command in `recovery` only if there is no doubt at all. It is not
/// even in the text if somebody else may use the database.
fn refusal(found: &Unfinished, foreign: Option<&str>, cli: &WpCli, then: &str) -> TargetRefusal {
    let command = shell_command(cli, &reset_step());
    let mut lines = vec![format!(
        "WordPress is only half installed: the database '{}' has tables, but no '{}' with the address of the site. An installation was interrupted, or the database is damaged.",
        found.database, found.options_table
    )];
    let doubt = found.doubt.map(doubt_text);
    let mut recovery = Vec::new();
    match (foreign, doubt) {
        (Some(foreign), _) => lines.extend([
            format!("  A person must look first: {foreign}."),
            "  `wp db reset` would delete everything in the database, for every site that uses it."
                .to_string(),
        ]),
        (None, Some(doubt)) => lines.extend([
            format!("  A person must look first: {doubt}."),
            "  A reset deletes everything in the database. Only if nothing in it is needed, run:"
                .to_string(),
            format!("    cd / && sudo {command}"),
            format!("  Then {then}"),
        ]),
        (None, None) => {
            lines.extend([
                "  All its tables are empty. Delete them:".to_string(),
                format!("    cd / && sudo {command}"),
                format!("  Then {then}"),
            ]);
            recovery.push(format!("cd / && {command}"));
        }
    }
    TargetRefusal {
        code: ErrorCode::WordpressIncomplete,
        reason: lines.join("\n"),
        recovery,
    }
}

/// `doubt` in words (pure).
fn doubt_text(doubt: Doubt) -> &'static str {
    match doubt {
        Doubt::OtherTables => {
            "there are tables or views that are not from an installation of this site"
        }
        Doubt::Programs => {
            "there are routines, events or triggers, which no installation of WordPress makes"
        }
        Doubt::Rows => "there is data in the tables",
        Doubt::Unknown => "e2sp cannot tell whether there is data in the tables",
        Doubt::Hidden => {
            "there may be more in the database than its user can see (it lacks EXECUTE, EVENT or TRIGGER on the whole database)"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::wp_cli::PhpCliChoice;
    use std::path::PathBuf;

    /// The site's root.
    const ROOT: &str = "/var/www/html/a.test";

    /// What [`refusal`] is told to do after the reset.
    const THEN: &str = "run: sudo e2sp update a.test --setup";

    /// The reset, after `cd / && ` and maybe `sudo `.
    const RESET: &str = "/usr/bin/php8.5 /usr/local/bin/wp --path=/var/www/html/a.test --skip-packages db reset --yes --defaults";

    /// The refusal for a database with `doubt` that `foreign` may use.
    fn refused(doubt: Option<Doubt>, foreign: Option<&str>) -> TargetRefusal {
        let php = PhpCliChoice::Matching(PathBuf::from("/usr/bin/php8.5"));
        let found = Unfinished {
            database: "wp_a_test".into(),
            options_table: "wp_options".into(),
            doubt,
        };
        let refusal = refusal(&found, foreign, &WpCli::new(Path::new(ROOT), php), THEN);
        assert_eq!(refusal.code, ErrorCode::WordpressIncomplete);
        let first = refusal.reason.lines().next().unwrap();
        assert!(first.contains("'wp_a_test'") && first.contains("'wp_options'"));
        refusal
    }

    #[test]
    fn a_proven_empty_database_has_the_reset_in_recovery() {
        let TargetRefusal {
            reason, recovery, ..
        } = refused(None, None);
        let [command] = &recovery[..] else {
            panic!("{recovery:?}");
        };
        assert!(command.starts_with("cd / && /usr/sbin/runuser -u www-data -- "));
        assert!(command.ends_with(RESET), "{command}");
        let pasted = command.replacen("cd / && ", "    cd / && sudo ", 1);
        let expected = [
            "  All its tables are empty. Delete them:",
            &pasted,
            "  Then run: sudo e2sp update a.test --setup",
        ];
        assert_eq!(reason.lines().skip(1).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn any_doubt_leaves_the_reset_to_a_person() {
        for (doubt, why) in [
            (Doubt::OtherTables, "not from an installation"),
            (Doubt::Programs, "routines, events or triggers"),
            (Doubt::Rows, "there is data"),
            (Doubt::Unknown, "cannot tell"),
            (Doubt::Hidden, "than its user can see"),
        ] {
            let refusal = refused(Some(doubt), None);
            assert!(refusal.recovery.is_empty(), "{doubt:?}");
            let lines: Vec<&str> = refusal.reason.lines().collect();
            assert!(lines[1].starts_with("  A person must look first: "));
            assert!(lines[1].contains(why), "{}", lines[1]);
            assert!(lines[2].contains("deletes everything"), "{}", lines[2]);
            assert!(lines[3].ends_with(RESET), "{}", lines[3]);
            assert_eq!(lines[4], format!("  Then {THEN}"));
        }
    }

    #[test]
    fn a_shared_database_has_no_command_at_all() {
        for doubt in [None, Some(Doubt::Rows)] {
            let refusal = refused(doubt, Some("b.test uses it"));
            assert!(refusal.recovery.is_empty());
            let text = &refusal.reason;
            assert!(text.contains("must look first: b.test uses it."), "{text}");
            assert!(text.contains("delete everything"), "{text}");
            assert!(!text.contains("runuser"), "{text}");
        }
    }

    #[test]
    fn only_the_own_config_does_not_count_as_shared() {
        let own = format!("{ROOT}/wp-config.php");
        let shared = |sharers: &DbDrop, configs: &[&str]| {
            let configs = configs.iter().map(ToString::to_string).collect();
            shared_with(sharers, configs, Path::new(ROOT))
        };
        assert_eq!(shared(&DbDrop::Drop, &[]), None);
        assert_eq!(shared(&DbDrop::Drop, &[&own]), None);
        let unreadable = format!("{own} (cannot be read: x)");
        for other in ["/var/www/html/b.test/wp-config.php", &unreadable] {
            let text = shared(&DbDrop::Drop, &[&own, other]).unwrap();
            assert_eq!(text, format!("it may be in use by {other}"));
        }
        let sites = DbDrop::KeepShared(vec!["a-b.test".into(), "a.b.test".into()]);
        let text = shared(&sites, &[&own]).unwrap();
        assert_eq!(text, "it may be in use by site 'a-b.test', 'a.b.test'");
        let unknown = DbDrop::KeepUnknown("no\u{1b}[1m access".into());
        let text = shared(&unknown, &[&own]).unwrap();
        assert_eq!(text, "the other sites cannot be checked: no access");
    }

    #[test]
    fn a_database_of_another_name_is_not_the_sites_own() {
        let target = Target {
            site_name: "a.test",
            site_root: Path::new(ROOT),
            then: THEN,
        };
        let text = foreign_use("wp_b_test", target).unwrap();
        assert!(text.contains("not the database e2sp makes"), "{text}");
    }

    /// [`check_users`] for these users, given with whether they were used, and the
    /// administrator `boss`.
    fn users_checked(users: &[(&str, bool)]) -> Result<(), TargetRefusal> {
        let user = |&(login, is_used): &(&str, bool)| FoundUser {
            login: login.into(),
            is_used,
        };
        let users: Vec<FoundUser> = users.iter().map(user).collect();
        check_users(Some(&users), "boss", "a.test")
    }

    #[test]
    fn only_the_own_unused_administrator_may_be_there() {
        let way_out = ": sudo e2sp delete a.test";
        assert_eq!(users_checked(&[]), Ok(()));
        assert_eq!(users_checked(&[("boss", false)]), Ok(()));
        for users in [
            &[("boss", true)][..],
            &[("test", false)],
            &[("test", true)],
            &[("boss", false), ("evil", false)],
        ] {
            let refusal = users_checked(users).unwrap_err();
            assert_eq!(refusal.code, ErrorCode::WordpressIncomplete);
            assert!(refusal.recovery.is_empty(), "{users:?}");
            assert!(refusal.reason.ends_with(way_out), "{refusal:?}");
        }
        let unknown = check_users(None, "boss", "a.test").unwrap_err();
        assert_eq!(unknown.code, ErrorCode::SetupPreflightFailed);
        assert!(unknown.reason.ends_with(way_out), "{unknown:?}");
        assert!(unknown.recovery.is_empty());
    }

    /// The names come from the database, so they are cleaned.
    #[test]
    fn the_refusal_names_the_users_and_what_they_mean() {
        let text = users_checked(&[("te\u{1b}[1mst", false)])
            .unwrap_err()
            .reason;
        assert!(
            text.contains("user 'boss' alone: there is 'test'."),
            "{text}"
        );
        assert!(text.contains("whose admin_user is 'test'."), "{text}");
        for users in [&[("boss", true)][..], &[("boss", false), ("evil", true)]] {
            let text = users_checked(users).unwrap_err().reason;
            assert!(text.contains("A person must look first"), "{text}");
            assert!(text.contains("(used: logged in"), "{text}");
        }
    }
}
