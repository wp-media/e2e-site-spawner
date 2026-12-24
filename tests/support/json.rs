//! The `--json` contract as a strict reader (`docs/plans/json-output.md`,
//! "Output contract"): [`document`] checks what holds for every run and
//! returns the parsed document. A field that is missing, unknown or of another
//! type fails.
//!
//! serde treats a *missing* `Option` field as `None`; `deserialize_with` turns
//! that off, so every `Option` field here needs it.

#![allow(dead_code, reason = "each including test crate uses a subset")]

use std::process::{Command, Output};

use serde::Deserialize;
use serde::de::DeserializeOwned;

/// Every code ever published, as `<kind> <code>` lines.
const PUBLISHED_CODES: &str = include_str!("../golden/json/codes.txt");

/// The whole document, with `R` as the command's `result`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, bound = "R: DeserializeOwned")]
pub struct Document<R> {
    pub schema_version: u32,
    pub e2sp_version: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub command: Option<String>,
    pub ok: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub result: Option<R>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub error: Option<ErrorObject>,
    pub warnings: Vec<Warning>,
}

/// `error`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorObject {
    pub code: String,
    pub message: String,
    pub details: Vec<String>,
    pub state: String,
    pub recovery: Vec<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rollback: Option<Vec<RollbackStep>>,
}

/// One entry of `error.rollback`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackStep {
    pub step: String,
    pub ok: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub message: Option<String>,
}

/// One entry of `warnings`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    pub code: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub path: Option<String>,
    pub message: String,
}

/// `result` of `list`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListResult {
    pub sites: Vec<Site>,
}

/// One entry of `result.sites`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub name: String,
    pub active: bool,
    pub managed: bool,
    pub symlink: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub ssl: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub has_wordpress: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub php_version: Option<String>,
}

/// `result` of `activate` and `deactivate`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToggleResult {
    pub site: String,
    pub exists: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub active: Option<bool>,
    pub changed: bool,
}

/// `result` of `spawn`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnResult {
    pub site: String,
    pub url: String,
    pub docroot: String,
    pub nginx_config: String,
    pub php_version: String,
    pub ssl: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wordpress: Option<Wordpress>,
}

/// `result.wordpress`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wordpress {
    #[serde(deserialize_with = "Option::deserialize")]
    pub installed: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub profile: Option<String>,
    pub login_url: String,
    pub database: Database,
    pub users: Vec<User>,
}

/// `result.wordpress.database`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub name: String,
    pub user: String,
    pub host: String,
}

/// One entry of `result.wordpress.users`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub username: String,
    pub email: String,
    pub role: String,
    pub password: String,
    pub password_source: PasswordSource,
    #[serde(deserialize_with = "Option::deserialize")]
    pub created: Option<bool>,
}

/// `result` of `delete`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteResult {
    pub site: String,
    pub existed: bool,
    pub steps: Vec<Step>,
}

/// `result` of `update`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateResult {
    pub site: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub url: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub php_version: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub ssl: Option<bool>,
    pub steps: Vec<Step>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub wordpress: Option<Wordpress>,
}

/// One entry of `result.steps`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub step: String,
    pub status: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub code: Option<String>,
    pub messages: Vec<String>,
}

impl Step {
    /// Checks the rules for every entry: published codes, and a `code` exactly
    /// for the statuses in `coded`, each with the kind of its codes.
    ///
    /// # Panics
    ///
    /// When one is broken.
    pub fn assert_valid(&self, coded: &[(&str, &str)]) {
        assert_published("step", &self.step);
        let kind = coded.iter().find(|(status, _)| *status == self.status);
        assert_eq!(self.code.is_some(), kind.is_some(), "{self:?}");
        if let (Some((_, kind)), Some(code)) = (kind, &self.code) {
            assert_published(kind, code);
            assert!(!self.messages.is_empty(), "{self:?}");
        }
        self.messages.iter().for_each(|line| assert_text(line));
    }
}

/// `password_source`.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordSource {
    Generated,
    Profile,
}

/// `result` of `migrate-acme`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationResult {
    pub sites: Vec<Migration>,
}

/// One entry of its `sites`.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub site: String,
    pub status: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub code: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub state: Option<String>,
    pub messages: Vec<String>,
}

impl MigrationResult {
    /// Checks the rules for `sites`: sorted, `code` and `state` exactly for a site that
    /// failed, and a text for each that is not in order.
    ///
    /// # Panics
    ///
    /// When one is broken.
    pub fn assert_valid(&self) {
        assert!(self.sites.is_sorted_by(|a, b| a.site < b.site), "{self:?}");
        for site in &self.sites {
            let known = ["changed", "unchanged", "failed", "skipped"];
            assert!(known.contains(&&*site.status), "{site:?}");
            let failed = site.status == "failed";
            assert_eq!(site.code.is_some(), failed, "{site:?}");
            assert_eq!(site.state.is_some(), failed, "{site:?}");
            if let (Some(code), Some(state)) = (&site.code, &site.state) {
                assert_published("error", code);
                assert_state(state);
            }
            let in_order = ["changed", "unchanged"].contains(&&*site.status);
            assert!(in_order || !site.messages.is_empty(), "{site:?}");
            site.messages.iter().for_each(|line| assert_text(line));
        }
    }

    /// The names of the sites that are not in order.
    pub fn left(&self) -> Vec<&str> {
        let left = self.sites.iter();
        left.filter(|site| ["failed", "skipped"].contains(&&*site.status))
            .map(|site| &*site.site)
            .collect()
    }
}

/// Every subcommand of the program `e2sp`, as its `--help` lists them.
///
/// # Panics
///
/// When the list is missing or empty.
pub fn commands(e2sp: &str) -> Vec<String> {
    let help = Command::new(e2sp).arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).expect("UTF-8");
    let (_, list) = help.split_once("\nCommands:\n").expect("the commands");
    let names = list.lines().take_while(|line| !line.is_empty());
    let names = names.filter_map(|line| line.split_whitespace().next());
    let commands: Vec<String> = names
        .filter(|name| *name != "help") // clap's own
        .map(String::from)
        .collect();
    assert!(!commands.is_empty(), "{help}");
    commands
}

/// The document of a finished `--json` run.
///
/// # Panics
///
/// When stdout is not exactly one JSON line, or the document breaks a rule
/// that holds for every command.
pub fn document<R: DeserializeOwned>(out: &Output) -> Document<R> {
    let stdout = std::str::from_utf8(&out.stdout).expect("UTF-8");
    let line = stdout.strip_suffix('\n').expect("a final newline");
    let breaks = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    assert!(!line.contains(breaks), "not one clean line: {stdout:?}");
    // Refuses text after the value and repeated fields.
    let document: Document<R> =
        serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {stdout}"));

    assert_eq!(document.schema_version, 1);
    assert_eq!(document.e2sp_version, env!("CARGO_PKG_VERSION"));
    let code = out.status.code();
    assert_eq!(document.ok, code == Some(0), "exit code {code:?}: {stdout}");
    assert_eq!(document.ok, document.error.is_none(), "{stdout}");
    if let Some(error) = &document.error {
        assert_error(error);
        let expected = if error.code == "usage" { 2 } else { 1 };
        assert_eq!(code, Some(expected), "{stdout}");
        assert_eq!(document.command.is_none(), error.code == "usage");
    }
    for warning in &document.warnings {
        assert_published("warning", &warning.code);
        assert_text(&warning.message);
    }
    document
}

/// Checks the rules for every `error` object.
fn assert_error(error: &ErrorObject) {
    assert_published("error", &error.code);
    assert_text(&error.message);
    error.details.iter().for_each(|line| assert_text(line));
    assert_state(&error.state);
}

/// Checks that `state` is one of the published values.
fn assert_state(state: &str) {
    let states = ["unchanged", "rolled_back", "partial"];
    assert!(states.contains(&state), "{state}");
}

/// Checks that `code` is in the published list.
fn assert_published(kind: &str, code: &str) {
    let line = format!("{kind} {code}");
    assert!(PUBLISHED_CODES.lines().any(|l| l == line), "new: {line}");
}

/// Checks that `text` is one non-empty line without control characters.
fn assert_text(text: &str) {
    assert!(!text.trim().is_empty());
    assert!(!text.contains(|c: char| c.is_control() && c != '\t'));
}
