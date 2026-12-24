//! Looks into the database of a WordPress that cannot say whether it is
//! installed: an installation that was interrupted before the site had its
//! address in the options table leaves tables behind, and WordPress then refuses
//! everything, its own installer included. A damaged site looks the same, so
//! [`find_unfinished`](crate::utils::wp_tables::find_unfinished) also tells
//! whether a reset of the database would lose anything.
//!
//! Every question goes through `wp db`, which reads `wp-config.php` but loads
//! neither WordPress nor plugins: same server, account, database and client as
//! [`reset_step`](crate::utils::wp_tables::reset_step), which is what the answers
//! are about.

use std::time::Duration;

use crate::utils::db::validate_db_name;
use crate::utils::wp_cli::{RunStep, WpCliStep};

/// Limit of one query. Short, as they run after a failed check while the host
/// is locked, and each one reads a few rows at most.
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);

/// Lets the MySQL client read the host's option files, e.g. for the path of the
/// socket. WP-CLI skips them otherwise, and the client may then look elsewhere
/// than PHP.
const HOST_CLIENT_OPTIONS: &str = "--defaults";

/// First the database that is in use, then its tables and views and its programs,
/// one per line: kind ([`PROGRAM`] for a routine, event or trigger), tab, name.
/// Only what the site's account may see: see [`SEES_ALL_SQL`].
const LIST_SQL: &str = "SELECT DATABASE(); \
     SELECT table_type, table_name FROM information_schema.tables WHERE table_schema = DATABASE(); \
     SELECT 'PROGRAM', routine_name FROM information_schema.routines WHERE routine_schema = DATABASE(); \
     SELECT 'PROGRAM', event_name FROM information_schema.events WHERE event_schema = DATABASE(); \
     SELECT 'PROGRAM', trigger_name FROM information_schema.triggers WHERE trigger_schema = DATABASE()";

/// Answers `1` if the site's account has the three rights on the whole database
/// with which the server shows it all routines, events and triggers, and all
/// tables too. A reset also deletes what is hidden from the account (both
/// measured on MariaDB 11.8 and MySQL 8.4).
///
/// Every grant whose name (a pattern) matches the database must have all three, as
/// the server goes by the most specific one. The grant e2sp makes has them. Rights
/// from elsewhere (global, a role) do not count: then a person looks. The cast
/// makes the comparison exact: the names of two accounts may differ only in case.
const SEES_ALL_SQL: &str = "SELECT SUM(privilege_type IN ('EXECUTE', 'EVENT', 'TRIGGER')) \
     = 3 * COUNT(DISTINCT table_schema) FROM information_schema.schema_privileges \
     WHERE CAST(grantee AS BINARY) = CONCAT('''', REPLACE(CURRENT_USER(), '@', '''@'''), '''') \
     AND DATABASE() LIKE table_schema";

/// Kind of a routine, an event or a trigger in the answer to [`LIST_SQL`].
const PROGRAM: &str = "PROGRAM";

/// `table_type` of a real table, in contrast to a view or a sequence.
const BASE_TABLE: &str = "BASE TABLE";

/// Not more users are looked up: more than one is wrong already ([`find_users`]).
const MAX_USERS: usize = 5;

/// Name of the options table, without the prefix.
const OPTIONS: &str = "options";

/// The tables `core install` creates, without the prefix.
const CORE_TABLES: [&str; 12] = [
    OPTIONS,
    "users",
    "usermeta",
    "termmeta",
    "terms",
    "term_taxonomy",
    "term_relationships",
    "commentmeta",
    "comments",
    "links",
    "postmeta",
    "posts",
];

/// A database that has tables, but no installed WordPress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfinished {
    /// Name of the database, a valid one ([`validate_db_name`]).
    pub database: String,
    /// Name of the site's options table.
    pub options_table: String,
    /// Why a reset may lose something; `None` if there are only tables of this
    /// WordPress, all empty as far as the server can tell: it shows neither rows
    /// of an open transaction nor those of a table with a damaged index.
    pub doubt: Option<Doubt>,
}

/// Why it is not proven that a database holds nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doubt {
    /// There are tables or views that no `core install` with this prefix makes.
    OtherTables,
    /// There are routines, events or triggers: WordPress makes none.
    Programs,
    /// A table has rows.
    Rows,
    /// Nobody can tell whether the tables have rows.
    Unknown,
    /// There may be more than the site's account can see.
    Hidden,
}

/// What is in a database, from [`LIST_SQL`].
#[derive(Debug, PartialEq, Eq)]
struct Listing {
    /// Name of the database.
    database: String,
    /// Kind and name of each table and view.
    tables: Vec<(String, String)>,
    /// Whether there is any routine, event or trigger.
    has_programs: bool,
}

impl Listing {
    /// Parses the output of [`LIST_SQL`] (pure); `None` if it is anything else.
    fn parse(stdout: &str) -> Option<Self> {
        let mut lines = stdout.lines();
        let database = lines.next()?.to_string();
        validate_db_name(&database).ok()?;
        let table = |line: &str| {
            let (kind, name) = line.split_once('\t')?;
            Some((kind.to_string(), name.to_string()))
        };
        let found: Vec<(String, String)> = lines.map(table).collect::<Option<_>>()?;
        let (programs, tables): (Vec<_>, _) =
            found.into_iter().partition(|(kind, _)| kind == PROGRAM);
        Some(Self {
            database,
            tables,
            has_programs: !programs.is_empty(),
        })
    }

    /// Whether there is a table or view `name`. In any letter case, as some
    /// servers do not tell them apart.
    fn has(&self, name: &str) -> bool {
        let mut names = self.tables.iter().map(|(_, name)| name);
        names.any(|table| table.eq_ignore_ascii_case(name))
    }

    /// Whether all are tables that `core install` makes with `prefix`.
    fn is_core_only(&self, prefix: &str) -> bool {
        let is_core = |name: &str| {
            let name = name.strip_prefix(prefix);
            name.is_some_and(|name| CORE_TABLES.contains(&name))
        };
        let mut tables = self.tables.iter();
        tables.all(|(kind, name)| kind == BASE_TABLE && is_core(name))
    }

    /// The query that answers `0` if no table has a row, else `1`.
    ///
    /// Only for tables of [`Self::is_core_only`], whose names need no escaping,
    /// and not for an empty list.
    fn any_row_sql(&self) -> String {
        let has_row = |(_, name): &(String, String)| format!("EXISTS(SELECT 1 FROM `{name}`)");
        let checks: Vec<String> = self.tables.iter().map(has_row).collect();
        format!("SELECT {}", checks.join(" OR "))
    }
}

/// Finds out whether the site's database has tables, but no installed WordPress.
/// Only reads.
///
/// # Arguments
///
/// * `runner` - Runs WP-CLI for the site, whose `wp core is-installed` failed.
///
/// # Returns
///
/// `None` if that is not so (no tables, or the site has its address), or if the
/// database cannot be asked. The cause of the failure is another one then.
pub fn find_unfinished(runner: &impl RunStep) -> Option<Unfinished> {
    let prefix = table_prefix(runner)?;
    let listing = Listing::parse(&query(runner, LIST_SQL)?)?;
    if listing.tables.is_empty() {
        return None;
    }
    let options_table = format!("{prefix}{OPTIONS}");
    if listing.has(&options_table) && has_address(runner, &options_table)? {
        return None;
    }
    Some(Unfinished {
        doubt: doubt_about(runner, &listing, &prefix),
        database: listing.database,
        options_table,
    })
}

/// Somebody whom a WordPress knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundUser {
    /// The login; untrusted.
    pub login: String,
    /// There is a trace of use, which an installation does not leave: a session, an
    /// application password, or the key for a new password. No proof of the opposite:
    /// WordPress removes the session of somebody who logs out.
    pub is_used: bool,
}

/// Who has an account in a WordPress that counts as installed. Only reads, and runs no
/// plugin, theme or other code of WordPress.
///
/// # Arguments
///
/// * `runner` - Runs WP-CLI for the site.
///
/// # Returns
///
/// At most [`MAX_USERS`]; `None` if the database cannot be asked.
pub fn find_users(runner: &impl RunStep) -> Option<Vec<FoundUser>> {
    let prefix = table_prefix(runner)?;
    let sql = format!(
        "SELECT user_activation_key <> '' OR EXISTS(SELECT 1 FROM `{prefix}usermeta` WHERE user_id = `{prefix}users`.ID \
         AND meta_key IN ('session_tokens', '_application_passwords')), user_login \
         FROM `{prefix}users` ORDER BY ID LIMIT {MAX_USERS}"
    );
    let user = |line: &str| {
        let (is_used, login) = line.split_once('\t')?;
        Some(FoundUser {
            login: login.to_string(),
            // Whatever is not clear counts as used.
            is_used: is_used != "0",
        })
    };
    query(runner, &sql)?.lines().map(user).collect()
}

/// `wp db reset --yes`: drops the database and creates it again, empty.
pub fn reset_step() -> WpCliStep {
    let args = ["db", "reset", "--yes", HOST_CLIENT_OPTIONS];
    step("reset the database", &args)
}

/// Why the tables may hold something; `None` if it is proven that they do not.
///
/// # Arguments
///
/// * `runner` - See [`find_unfinished`].
/// * `listing` - The tables, at least one.
/// * `prefix` - Of the site's tables.
fn doubt_about(runner: &impl RunStep, listing: &Listing, prefix: &str) -> Option<Doubt> {
    if !listing.is_core_only(prefix) {
        return Some(Doubt::OtherTables);
    }
    if listing.has_programs {
        return Some(Doubt::Programs);
    }
    match query_flag(runner, &listing.any_row_sql()) {
        Some(false) if query_flag(runner, SEES_ALL_SQL) == Some(true) => None,
        Some(false) => Some(Doubt::Hidden),
        Some(true) => Some(Doubt::Rows),
        None => Some(Doubt::Unknown),
    }
}

/// Whether the options table `table` has an address of the site, i.e. WordPress
/// counts as installed; `None` if it cannot be read.
fn has_address(runner: &impl RunStep, table: &str) -> Option<bool> {
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM `{table}` WHERE option_name = 'siteurl' AND option_value <> '')"
    );
    query_flag(runner, &sql)
}

/// The site's table prefix, from `wp-config.php`; `None` if it cannot be read, or
/// is none that WordPress accepts.
fn table_prefix(runner: &impl RunStep) -> Option<String> {
    let args = ["config", "get", "table_prefix", "--type=variable"];
    let stdout = runner.run(&step("read the table prefix", &args)).ok()?;
    let prefix = stdout.trim_end();
    let is_valid = |c: char| c.is_ascii_alphanumeric() || c == '_';
    (!prefix.is_empty() && prefix.chars().all(is_valid)).then(|| prefix.to_string())
}

/// The answer to `sql`, which selects a single truth value; `None` if there is no
/// clear one.
fn query_flag(runner: &impl RunStep, sql: &str) -> Option<bool> {
    match query(runner, sql)?.trim_end() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// What the MySQL client prints for `sql`, without column names; `None` if it
/// fails. The error is dropped: the caller has a better one.
fn query(runner: &impl RunStep, sql: &str) -> Option<String> {
    let args = [
        "db",
        "query",
        sql,
        "--skip-column-names",
        HOST_CLIENT_OPTIONS,
    ];
    runner.run(&step("look into the database", &args)).ok()
}

/// A WP-CLI command without input, limited by [`QUERY_TIMEOUT`].
fn step(label: &str, args: &[&str]) -> WpCliStep {
    WpCliStep {
        label: label.to_string(),
        args: args.iter().map(ToString::to_string).collect(),
        stdin: None,
        timeout: QUERY_TIMEOUT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::bounded_process::truncated;
    use crate::utils::wp_cli::WpCliError;
    use std::cell::RefCell;

    /// The site's WP-CLI: answers per question, `None` for a failure.
    struct Site {
        /// To `config get table_prefix`.
        prefix: Option<&'static str>,
        /// To [`LIST_SQL`].
        list: Option<String>,
        /// To the query for the address.
        address: Option<&'static str>,
        /// To the query for rows.
        flag: Option<&'static str>,
        /// To [`SEES_ALL_SQL`].
        sees_all: Option<&'static str>,
        /// The queries it was asked, apart from [`LIST_SQL`] and
        /// [`SEES_ALL_SQL`].
        asked: RefCell<Vec<String>>,
    }

    impl RunStep for Site {
        /// Answers `step`, which must be bounded and without input.
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            assert_eq!((step.timeout, &step.stdin), (QUERY_TIMEOUT, &None));
            let args: Vec<&str> = step.args.iter().map(String::as_str).collect();
            let answer = match args[..] {
                ["config", "get", "table_prefix", "--type=variable"] => {
                    self.prefix.map(String::from)
                }
                ["db", "query", sql, "--skip-column-names", "--defaults"] if sql == LIST_SQL => {
                    self.list.clone()
                }
                [
                    "db",
                    "query",
                    SEES_ALL_SQL,
                    "--skip-column-names",
                    "--defaults",
                ] => self.sees_all.map(String::from),
                ["db", "query", sql, "--skip-column-names", "--defaults"] => {
                    self.asked.borrow_mut().push(sql.to_string());
                    let is_address = sql.contains("siteurl");
                    let answer = if is_address { self.address } else { self.flag };
                    answer.map(String::from)
                }
                _ => panic!("{args:?}"),
            };
            answer.ok_or(WpCliError::Failed {
                label: step.label.clone(),
                status: 1,
                stderr: "Error: no".into(),
            })
        }
    }

    /// A site without address whose database `wp_a_test` has `tables`; `flag`
    /// answers whether they have rows.
    fn site(tables: &[&str], flag: Option<&'static str>) -> Site {
        let lines = tables.iter().map(|name| format!("BASE TABLE\t{name}\n"));
        Site {
            prefix: Some("wp_\n"),
            list: Some(format!("wp_a_test\n{}", lines.collect::<String>())),
            address: Some("0\n"),
            flag,
            sees_all: Some("1\n"),
            asked: RefCell::default(),
        }
    }

    /// The finding for the database of [`site`].
    fn unfinished(doubt: Option<Doubt>) -> Option<Unfinished> {
        Some(Unfinished {
            database: "wp_a_test".into(),
            options_table: "wp_options".into(),
            doubt,
        })
    }

    #[test]
    fn only_empty_core_tables_leave_no_doubt() {
        let started = ["wp_users", "wp_usermeta"];
        for (flag, doubt) in [
            (Some("0\n"), None),
            (Some("1\n"), Some(Doubt::Rows)),
            (Some("0\n0\n"), Some(Doubt::Unknown)),
            (Some(""), Some(Doubt::Unknown)),
            (Some("NULL\n"), Some(Doubt::Unknown)),
            (None, Some(Doubt::Unknown)),
        ] {
            let site = site(&started, flag);
            assert_eq!(find_unfinished(&site), unfinished(doubt), "{flag:?}");
            let sql =
                "SELECT EXISTS(SELECT 1 FROM `wp_users`) OR EXISTS(SELECT 1 FROM `wp_usermeta`)";
            assert_eq!(*site.asked.borrow(), [sql]);
        }
    }

    #[test]
    fn every_core_table_is_known() {
        let all = CORE_TABLES.map(|name| format!("wp_{name}"));
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        assert_eq!(find_unfinished(&site(&all, Some("0"))), unfinished(None));
    }

    /// Foreign tables are never queried: their names could hold anything.
    #[test]
    fn a_table_of_something_else_is_a_doubt() {
        for other in [
            "wp_shop_orders",
            "b_users",
            "users",
            "WP_users",
            "wp_`x",
            "",
        ] {
            let site = site(&["wp_users", other], Some("0"));
            assert_eq!(find_unfinished(&site), unfinished(Some(Doubt::OtherTables)));
            assert!(site.asked.borrow().is_empty(), "{other}");
        }
        for kind in ["VIEW", "SEQUENCE", "SYSTEM VERSIONED"] {
            let mut site = site(&[], Some("0"));
            site.list = Some(format!("wp_a_test\n{kind}\twp_users\n"));
            assert_eq!(find_unfinished(&site), unfinished(Some(Doubt::OtherTables)));
        }
    }

    /// Whatever the tables are; without a table it is none of our business.
    #[test]
    fn a_routine_event_or_trigger_is_a_doubt() {
        let mut found = site(&["wp_users"], Some("0"));
        found
            .list
            .as_mut()
            .unwrap()
            .push_str("PROGRAM\twp_options\n");
        // Its name is not taken for that of a table.
        found.address = None;
        assert_eq!(find_unfinished(&found), unfinished(Some(Doubt::Programs)));
        assert!(found.asked.borrow().is_empty());
        let mut alone = site(&[], Some("0"));
        alone.list = Some("wp_a_test\nPROGRAM\tp\n".into());
        assert_eq!(find_unfinished(&alone), None);
    }

    #[test]
    fn what_the_account_may_not_see_is_a_doubt() {
        for sees_all in [Some("0\n"), Some("NULL\n"), Some(""), None] {
            let mut site = site(&["wp_users"], Some("0"));
            site.sees_all = sees_all;
            assert_eq!(find_unfinished(&site), unfinished(Some(Doubt::Hidden)));
            // Data that is seen says more.
            site.flag = Some("1");
            assert_eq!(find_unfinished(&site), unfinished(Some(Doubt::Rows)));
        }
    }

    /// WordPress refuses with an options table without address as well. It counts
    /// like every other table: only a row in it, e.g. `cron`, is a doubt.
    #[test]
    fn an_options_table_without_address_must_be_empty() {
        for (rows, doubt) in [("0\n", None), ("1\n", Some(Doubt::Rows))] {
            let site = site(&["wp_users", "wp_options"], Some(rows));
            assert_eq!(find_unfinished(&site), unfinished(doubt), "{rows}");
            let asked = site.asked.borrow();
            assert!(asked[0].contains("`wp_options` WHERE option_name = 'siteurl'"));
            // An empty one does not count for WordPress either.
            assert!(asked[0].ends_with(" AND option_value <> '')"));
            assert!(asked[1].ends_with(" OR EXISTS(SELECT 1 FROM `wp_options`)"));
        }
    }

    /// Also under a name in other letter case, which the server may not tell apart.
    #[test]
    fn a_site_with_an_address_or_unreadable_options_is_no_finding() {
        for name in ["wp_options", "WP_Options"] {
            for address in [Some("1\n"), None, Some("?")] {
                let mut site = site(&["wp_users", name], Some("0"));
                site.address = address;
                assert_eq!(find_unfinished(&site), None, "{name} {address:?}");
            }
        }
    }

    #[test]
    fn the_prefix_of_the_site_counts() {
        let mut site = site(&["b_users"], Some("0"));
        site.prefix = Some("b_\n");
        let found = find_unfinished(&site).unwrap();
        assert_eq!((&*found.options_table, found.doubt), ("b_options", None));
    }

    #[test]
    fn whatever_cannot_be_asked_is_no_finding() {
        assert_eq!(find_unfinished(&site(&[], Some("0"))), None);
        for prefix in [None, Some(""), Some("\n"), Some("w`p"), Some("a\nb")] {
            let mut site = site(&["wp_users"], Some("0"));
            site.prefix = prefix;
            assert_eq!(find_unfinished(&site), None, "{prefix:?}");
        }
        let cut = truncated("wp_a_test\nBASE TABLE\twp_us");
        for list in [
            "",
            "NULL?\n",
            "wp_a_test\nwp_users\n",
            "Warning: x\nwp_a_test\n",
            "Warning: x\nBASE TABLE\twp_users\n",
            &cut,
        ] {
            let mut site = site(&[], Some("0"));
            site.list = Some(list.into());
            assert_eq!(find_unfinished(&site), None, "{list:?}");
        }
        let mut site = site(&[], Some("0"));
        site.list = None;
        assert_eq!(find_unfinished(&site), None);
    }

    #[test]
    fn the_reset_asks_nothing_and_uses_the_same_client_options() {
        let step = reset_step();
        assert_eq!(step.args, ["db", "reset", "--yes", HOST_CLIENT_OPTIONS]);
        assert_eq!(step.stdin, None);
    }

    /// Anything unclear counts as used, and one bad line makes all of it worthless.
    #[test]
    fn users_are_listed_with_whether_they_were_used() {
        let user = |login: &str, is_used| FoundUser {
            login: login.into(),
            is_used,
        };
        for (answer, users) in [
            (Some(""), Some(vec![])),
            (Some("0\ttest\n"), Some(vec![user("test", false)])),
            (
                Some("1\ttest\nNULL\ta\\tb\n0\t\n"),
                Some(vec![
                    user("test", true),
                    user("a\\tb", true),
                    user("", false),
                ]),
            ),
            (Some("0\ttest\nWarning\n"), None),
            (None, None),
        ] {
            let site = site(&[], answer);
            assert_eq!(find_users(&site), users, "{answer:?}");
            let asked = site.asked.borrow();
            assert!(asked[0].contains(" FROM `wp_users` ORDER BY"), "{asked:?}");
        }
        let mut unknown = site(&[], Some(""));
        unknown.prefix = Some("`\n");
        assert_eq!(find_users(&unknown), None);
    }
}
