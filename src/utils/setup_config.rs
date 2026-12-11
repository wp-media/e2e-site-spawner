//! Loads the optional root-owned TOML config file
//! ([`crate::constants::E2SP_CONFIG_PATH`]): named setup profiles
//! (`[profiles.<name>]`) and the WordPress download mirror
//! (`[wordpress] download_url`).
//!
//! It is read and parsed once per run ([`load_config`](crate::utils::setup_config::load_config)); profiles and the
//! download URL both come from that one
//! [`LoadedConfig`](crate::utils::setup_config::LoadedConfig).
//!
//! The file drives what a root tool executes and may hold secrets (an admin
//! password, option values such as license keys, a mirror URL), so it is
//! trusted only when (D12):
//! - it is opened once with `O_NOFOLLOW` (a symlink is refused), checked with
//!   `fstat` on that fd and read from the same fd (no check/use race);
//! - it is a regular file owned by root, not group/world-writable, and not
//!   group/world-readable when any profile sets `admin_password` or a
//!   non-empty `options` table, or `download_url` is set (see
//!   [`ConfigFile::has_secrets`](crate::utils::setup_config::ConfigFile::has_secrets));
//! - its two parent directories (`/etc/e2sp`, `/etc`) are real directories
//!   owned by root and not group/world-writable.
//!
//! The trust rules and profile selection are pure functions over
//! [`FileFacts`](crate::utils::trust::FileFacts) / [`ConfigFile`](crate::utils::setup_config::ConfigFile); the I/O lives in
//! [`load_config_with`](crate::utils::setup_config::load_config_with),
//! which takes the path, parent chain and expected owner so tests can run
//! against a `TempDir` as a regular user.
//!
//! Errors never contain values from the file: TOML errors are reduced to
//! line/column + reason (no source snippet, which could show the password),
//! and every value is type-checked by name instead of serde's value-quoting
//! "invalid type" error. Key names may appear (e.g. an unknown field).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer};

use crate::constants::DEFAULT_SETUP_PROFILE;
use crate::utils::download_url::DownloadUrl;
use crate::utils::setup_profile::{SetupProfile, validate_profile_name};
use crate::utils::toml_safe::{TomlKind, read_kind, refuse_non_tables, type_error};
use crate::utils::trust::{
    FileFacts, ROOT_UID, check_dir_trust, check_regular_file, trusted_parents,
};

/// Largest config file accepted, in bytes (1 MiB; real files are tiny).
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Group- and world-read permission bits.
const GROUP_WORLD_READ: u32 = 0o044;

/// The whole config file: `[profiles.<name>]` tables and the `[wordpress]`
/// table, nothing else.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Profiles by name; absent → none (an empty file is valid).
    #[serde(default, deserialize_with = "deserialize_profiles")]
    pub profiles: BTreeMap<String, SetupProfile>,
    /// `[wordpress]` download settings; absent → defaults.
    #[serde(default, deserialize_with = "deserialize_wordpress")]
    pub wordpress: WordpressSettings,
}

/// The `[wordpress]` table: where every WordPress install (`spawn`,
/// `update --wp`) downloads the archive from.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WordpressSettings {
    /// Mirror of the archive (a `.tar.gz` whose top-level directory is
    /// `wordpress/`, like wordpress.org's); absent → wordpress.org's latest.
    /// Validated by [`DownloadUrl::parse`] while parsing.
    #[serde(default, deserialize_with = "deserialize_download_url")]
    pub download_url: Option<DownloadUrl>,
}

/// Deserializes `[wordpress]` (a table) without quoting a wrong-typed value.
fn deserialize_wordpress<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<WordpressSettings, D::Error> {
    deserializer.deserialize_any(WordpressVisitor)
}

/// Visitor for the `[wordpress]` table.
struct WordpressVisitor;

impl<'de> Visitor<'de> for WordpressVisitor {
    type Value = WordpressSettings;

    /// Used only by serde's own errors (none reachable for TOML input).
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a wordpress table")
    }

    /// Deserializes the table's entries as [`WordpressSettings`].
    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        WordpressSettings::deserialize(de::value::MapAccessDeserializer::new(map))
    }

    refuse_non_tables!("wordpress");
}

/// Deserializes `download_url`: a string passing [`DownloadUrl::parse`].
/// Errors name the type or the broken rule, never the value (it may hold a
/// token).
fn deserialize_download_url<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<DownloadUrl>, D::Error> {
    match read_kind(deserializer)? {
        TomlKind::Str(url) => DownloadUrl::parse(&url)
            .map(Some)
            .map_err(|e| de::Error::custom(format!("wordpress.download_url {e}"))),
        other => Err(type_error(
            "wordpress.download_url: expected a string",
            &other,
        )),
    }
}

/// Deserializes `profiles` (a table of tables) without ever quoting a
/// wrong-typed value (see [`crate::utils::toml_safe`]). Visitors rather than
/// [`toml::Value`] so errors inside a profile keep their line/column.
fn deserialize_profiles<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, SetupProfile>, D::Error> {
    deserializer.deserialize_any(ProfilesVisitor)
}

/// Visitor for the `profiles` table.
struct ProfilesVisitor;

impl<'de> Visitor<'de> for ProfilesVisitor {
    type Value = BTreeMap<String, SetupProfile>;

    /// Used only by serde's own errors (none reachable for TOML input).
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a table of profiles")
    }

    /// Collects each `[profiles.<name>]` through [`ProfileTable`].
    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut profiles = BTreeMap::new();
        while let Some((name, ProfileTable(profile))) = map.next_entry::<String, ProfileTable>()? {
            profiles.insert(name, profile);
        }
        Ok(profiles)
    }

    refuse_non_tables!("profiles");
}

/// One `[profiles.<name>]` value: a table deserialized as [`SetupProfile`].
struct ProfileTable(SetupProfile);

impl<'de> Deserialize<'de> for ProfileTable {
    /// Accepts only a table (see [`deserialize_profiles`]).
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ProfileVisitor)
    }
}

/// Visitor for one profile table.
struct ProfileVisitor;

impl<'de> Visitor<'de> for ProfileVisitor {
    type Value = ProfileTable;

    /// Used only by serde's own errors (none reachable for TOML input).
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a profile table")
    }

    /// Deserializes the table's entries as a [`SetupProfile`].
    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        SetupProfile::deserialize(de::value::MapAccessDeserializer::new(map)).map(ProfileTable)
    }

    refuse_non_tables!("each profile");
}

impl ConfigFile {
    /// Whether the file may hold a secret: a profile sets `admin_password`
    /// or at least one custom option (values can be license keys), or
    /// `download_url` is set (treated as sensitive: it may reveal internal
    /// hosts/paths; tokens are never allowed in it, see
    /// [`crate::utils::download_url`]).
    /// The file must then be unreadable by group/others (D12). An empty
    /// `options` table holds no value, so it does not count. Extend this for
    /// every new field that may hold a secret (e.g. P7's plugin `source` URLs).
    pub fn has_secrets(&self) -> bool {
        self.wordpress.download_url.is_some()
            || self
                .profiles
                .values()
                .any(|profile| profile.admin_password.is_some() || !profile.options.is_empty())
    }
}

/// Why a profile could not be loaded. Messages never contain values from
/// the file (only key names, positions and types).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file or a parent directory fails the trust rules (D12).
    Insecure(String),
    /// The file or a parent directory could not be opened/inspected/read.
    Unreadable(String),
    /// The file is not valid TOML or does not match the schema
    /// (`line L, column C: reason`, never the source line).
    Parse(String),
    /// `[profiles.<name>]` tables whose names break the profile-name rule.
    InvalidProfileNames(Vec<String>),
    /// The requested profile is not in the file.
    UnknownProfile {
        /// Requested name.
        name: String,
        /// Profiles that can be used instead (file profiles + `default`), sorted.
        available: Vec<String>,
    },
    /// A non-`default` profile was requested but the file does not exist.
    NoConfigFile {
        /// Requested name.
        name: String,
    },
}

impl fmt::Display for ConfigError {
    /// One-line, user-facing description; names from the file are escaped
    /// so control characters never reach the terminal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Insecure(reason) => write!(f, "refusing an insecure config: {reason}"),
            Self::Unreadable(reason) => write!(f, "cannot read the config: {reason}"),
            Self::Parse(reason) => write!(f, "invalid config: {reason}"),
            Self::InvalidProfileNames(names) => write!(
                f,
                "invalid profile names: {} (each must be 1-32 characters of a-z, 0-9, '_' or '-', starting with a letter or digit)",
                quoted_list(names)
            ),
            Self::UnknownProfile { name, available } => write!(
                f,
                "profile '{}' is not defined; available: {}",
                name.escape_default(),
                quoted_list(available)
            ),
            Self::NoConfigFile { name } => write!(
                f,
                "profile '{}' needs the config file, which does not exist (only the built-in '{DEFAULT_SETUP_PROFILE}' profile is available)",
                name.escape_default()
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Formats names as `'a', 'b'` (escaped).
fn quoted_list(names: &[String]) -> String {
    names
        .iter()
        .map(|n| format!("'{}'", n.escape_default()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// D12 rule for the config file itself (pure).
///
/// # Arguments
/// * `facts` - From `fstat` on the opened fd.
/// * `owner_uid` - Required owner (root in production).
/// * `has_secrets` - [`ConfigFile::has_secrets`] of the parsed file (`false`
///   for the pre-parse check).
///
/// # Errors
/// The first broken rule, as a reason without the path.
pub fn check_file_trust(
    facts: &FileFacts,
    owner_uid: u32,
    has_secrets: bool,
) -> Result<(), String> {
    check_regular_file(facts, owner_uid)?;
    if has_secrets && facts.mode & GROUP_WORLD_READ != 0 {
        return Err(format!(
            "sets admin_password, custom options or download_url but is group/world-readable (mode {:04o}); use mode 0600",
            facts.mode
        ));
    }
    Ok(())
}

/// Parses the config text (pure).
///
/// # Errors
/// [`ConfigError::Parse`] with `line L, column C: reason` (or just the
/// reason when TOML gives no position). The source snippet that
/// `toml::de::Error`'s `Display` would print is deliberately left out.
pub fn parse_config(text: &str) -> Result<ConfigFile, ConfigError> {
    toml::from_str(text).map_err(|e| ConfigError::Parse(parse_error_message(text, &e)))
}

/// Builds the snippet-free message for a TOML error.
fn parse_error_message(text: &str, error: &toml::de::Error) -> String {
    let reason = escape_controls(error.message());
    match error.span() {
        Some(span) => {
            let (line, column) = line_column(text, span.start);
            format!("line {line}, column {column}: {reason}")
        }
        None => reason,
    }
}

/// 1-based line and column (in characters) of byte `offset` in `text`.
/// Offsets past the end or inside a character count up to the last full
/// character before them (never panics).
fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let before = text.char_indices().take_while(|(i, _)| *i < offset);
    before.fold((1, 1), |(line, column), (_, c)| match c {
        '\n' => (line + 1, 1),
        _ => (line, column + 1),
    })
}

/// Escapes control characters (keys in messages come from the file).
fn escape_controls(message: &str) -> String {
    message
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Picks profile `name` from a parsed file (pure). Precedence (D4): the
/// file's profile as-is (unset fields later fall back to the built-ins in
/// [`crate::utils::setup_profile::resolve`]); a `default` absent from the
/// file is the built-in one.
///
/// # Errors
/// [`ConfigError::InvalidProfileNames`] if any table name breaks the rule
/// (checked first, whatever `name` is); [`ConfigError::UnknownProfile`]
/// otherwise when `name` is not defined.
pub fn select_profile(config: ConfigFile, name: &str) -> Result<SetupProfile, ConfigError> {
    let mut profiles = config.profiles;
    let invalid: Vec<String> = profiles
        .keys()
        .filter(|n| validate_profile_name(n).is_err())
        .cloned()
        .collect();
    if !invalid.is_empty() {
        return Err(ConfigError::InvalidProfileNames(invalid));
    }
    if let Some(profile) = profiles.remove(name) {
        return Ok(profile);
    }
    if name == DEFAULT_SETUP_PROFILE {
        return Ok(SetupProfile::default());
    }
    let available: BTreeSet<String> = profiles
        .into_keys()
        .chain([DEFAULT_SETUP_PROFILE.to_string()])
        .collect();
    Err(ConfigError::UnknownProfile {
        name: name.to_string(),
        available: available.into_iter().collect(),
    })
}

/// Profile `name` when the config file does not exist (pure): `default` →
/// built-ins; anything else → [`ConfigError::NoConfigFile`].
/// The file's other settings default independently (see [`LoadedConfig`]).
fn profile_without_file(name: &str) -> Result<SetupProfile, ConfigError> {
    if name == DEFAULT_SETUP_PROFILE {
        return Ok(SetupProfile::default());
    }
    Err(ConfigError::NoConfigFile {
        name: name.to_string(),
    })
}

/// The config file as loaded for one run: D12-checked and parsed once, or
/// absent. Every setting falls back to its default independently.
#[derive(Debug, Default)]
pub struct LoadedConfig {
    /// The parsed file; `None` when it does not exist.
    file: Option<ConfigFile>,
}

impl LoadedConfig {
    /// Where to download WordPress from: `[wordpress] download_url`, else
    /// [`crate::constants::LATEST_WORDPRESS_URL`].
    pub fn download_url(&self) -> DownloadUrl {
        self.file
            .as_ref()
            .and_then(|file| file.wordpress.download_url.clone())
            .unwrap_or_default()
    }

    /// Setup profile `name` (see [`select_profile`]; without a file, only
    /// `default`, as the built-ins).
    ///
    /// # Errors
    /// [`ConfigError::InvalidProfileNames`], [`ConfigError::UnknownProfile`],
    /// [`ConfigError::NoConfigFile`].
    pub fn into_profile(self, name: &str) -> Result<SetupProfile, ConfigError> {
        match self.file {
            Some(file) => select_profile(file, name),
            None => profile_without_file(name),
        }
    }
}

/// Loads the config file at `path` with the production trust policy: owner
/// root, parents from [`trusted_parents`].
///
/// # Errors
/// See [`load_config_with`].
pub fn load_config(path: &Path) -> Result<LoadedConfig, ConfigError> {
    load_config_with(path, &trusted_parents(path), ROOT_UID)
}

/// Loads the config file at `path`, trusting it only if it and every dir in
/// `parents` are owned by `owner_uid` and pass the D12 rules.
///
/// A missing file is not an error (every setting then defaults). The file
/// is opened once (`O_NOFOLLOW | O_NONBLOCK`: a symlink fails with
/// `ELOOP`, a FIFO cannot block), checked via `fstat` on that fd and read
/// from it.
///
/// # Errors
/// [`ConfigError::Insecure`] (symlink, not regular, wrong owner, writable,
/// readable with a password, options or `download_url`, untrusted parent),
/// [`ConfigError::Unreadable`] (I/O, over 1 MiB), [`ConfigError::Parse`]
/// (TOML/schema/UTF-8, an invalid `download_url`).
pub fn load_config_with(
    path: &Path,
    parents: &[PathBuf],
    owner_uid: u32,
) -> Result<LoadedConfig, ConfigError> {
    let Some(file) = open_no_follow(path)? else {
        return Ok(LoadedConfig::default());
    };
    let meta = file.metadata().map_err(|e| unreadable(path, &e))?;
    let facts = FileFacts::from_metadata(&meta);
    // Refuse a writable/foreign file before even parsing it.
    check_file_trust(&facts, owner_uid, false).map_err(|r| insecure(path, &r))?;
    check_parents(parents, owner_uid)?;
    let config = parse_config(&read_limited(file, path)?)?;
    check_file_trust(&facts, owner_uid, config.has_secrets()).map_err(|r| insecure(path, &r))?;
    Ok(LoadedConfig { file: Some(config) })
}

/// Opens `path` read-only without following a final symlink.
///
/// # Returns
/// `Ok(None)` when it does not exist.
fn open_no_follow(path: &Path) -> Result<Option<File>, ConfigError> {
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path);
    match opened {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            Err(insecure(path, "is a symbolic link"))
        }
        Err(e) => Err(unreadable(path, &e)),
    }
}

/// Checks every parent dir with `symlink_metadata` + [`check_dir_trust`].
fn check_parents(parents: &[PathBuf], owner_uid: u32) -> Result<(), ConfigError> {
    for dir in parents {
        let meta = fs::symlink_metadata(dir).map_err(|e| unreadable(dir, &e))?;
        check_dir_trust(&FileFacts::from_metadata(&meta), owner_uid)
            .map_err(|r| insecure(dir, &r))?;
    }
    Ok(())
}

/// Reads at most [`MAX_CONFIG_BYTES`] from `file` as UTF-8.
fn read_limited(file: File, path: &Path) -> Result<String, ConfigError> {
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(path, &e))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::Unreadable(format!(
            "{} is larger than {MAX_CONFIG_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| ConfigError::Parse("the file is not valid UTF-8".to_string()))
}

/// [`ConfigError::Insecure`] for `path`.
fn insecure(path: &Path, reason: &str) -> ConfigError {
    ConfigError::Insecure(format!("{} {reason}", path.display()))
}

/// [`ConfigError::Unreadable`] for `path`.
fn unreadable(path: &Path, error: &std::io::Error) -> ConfigError {
    ConfigError::Unreadable(format!("{}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::setup_profile::{OptionValue, resolve};
    use crate::utils::trust::FileKind;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use tempfile::TempDir;

    /// A password that must never appear in any error message.
    const PASSWORD: &str = "Zq9-unique-PASSWORD-7xY";

    /// The plan's example file.
    const EXAMPLE: &str = r#"
[profiles.default]
admin_user = "qa"
admin_password = "Zq9-unique-PASSWORD-7xY"

[profiles.rocket]
title = "Rocket QA {site}"
locale = "fr_FR"
timezone = "Europe/Paris"
blog_public = false
[profiles.rocket.options]
date_format = "Y-m-d"
posts_per_page = 20
"#;

    /// Facts for a `kind` owned by uid 0 with `mode`.
    fn facts(kind: FileKind, uid: u32, mode: u32) -> FileFacts {
        FileFacts { kind, uid, mode }
    }

    // ===== Trust rules (pure) =====

    #[test]
    fn file_trust_matrix() {
        use FileKind::*;
        let cases = [
            (facts(Regular, 0, 0o600), true, true),
            (facts(Regular, 0, 0o400), true, true),
            (facts(Regular, 0, 0o644), false, true),
            (facts(Regular, 0, 0o644), true, false),
            (facts(Regular, 0, 0o640), true, false),
            (facts(Regular, 0, 0o604), true, false),
            (facts(Regular, 0, 0o620), false, false),
            (facts(Regular, 0, 0o602), false, false),
            (facts(Regular, 1000, 0o600), false, false),
            (facts(Directory, 0, 0o600), false, false),
            (facts(Symlink, 0, 0o600), false, false),
            (facts(Other, 0, 0o600), false, false),
        ];
        for (f, has_secrets, ok) in cases {
            assert_eq!(
                check_file_trust(&f, 0, has_secrets).is_ok(),
                ok,
                "{f:?} secrets={has_secrets}"
            );
        }
    }

    #[test]
    fn file_trust_reasons_name_the_rule() {
        let reason = |f, pw| check_file_trust(&f, 0, pw).expect_err("refused");
        assert_eq!(
            reason(facts(FileKind::Other, 0, 0o600), false),
            "is not a regular file"
        );
        assert_eq!(
            reason(facts(FileKind::Regular, 7, 0o600), false),
            "must be owned by uid 0, not uid 7"
        );
        assert_eq!(
            reason(facts(FileKind::Regular, 0, 0o620), false),
            "must not be group/world-writable (mode 0620)"
        );
        assert_eq!(
            reason(facts(FileKind::Regular, 0, 0o644), true),
            "sets admin_password, custom options or download_url but is group/world-readable (mode 0644); use mode 0600"
        );
    }

    #[test]
    fn file_trust_uses_the_given_owner() {
        let f = facts(FileKind::Regular, 1000, 0o600);
        assert!(check_file_trust(&f, 1000, true).is_ok());
        assert!(check_file_trust(&f, 0, true).is_err());
    }

    // ===== Parsing (pure) =====

    #[test]
    fn example_file_parses() {
        let config = parse_config(EXAMPLE).expect("example parses");
        assert_eq!(config.profiles.len(), 2);
        assert!(config.has_secrets());
        let rocket = &config.profiles["rocket"];
        assert_eq!(rocket.title.as_deref(), Some("Rocket QA {site}"));
        assert_eq!(rocket.options["posts_per_page"], OptionValue::Int(20));
    }

    #[test]
    fn empty_file_has_no_profiles_and_no_secrets() {
        for text in ["", "# only a comment\n", "[profiles]\n"] {
            let config = parse_config(text).expect(text);
            assert!(config.profiles.is_empty(), "{text}");
            assert!(!config.has_secrets());
        }
    }

    #[test]
    fn has_secrets_counts_a_password_or_a_non_empty_options_table() {
        let cases = [
            ("[profiles.a]\ntitle = \"x\"\n", false),
            ("[profiles.a]\n[profiles.a.options]\n", false),
            ("[profiles.a]\noptions = {}\n", false),
            ("[profiles.a]\nadmin_password = \"long-enough\"\n", true),
            ("[profiles.a.options]\nlicense_key = \"k\"\n", true),
            ("[profiles.a.options]\nflag = false\n", true),
            (
                "[profiles.a]\ntitle = \"x\"\n[profiles.b.options]\nn = 1\n",
                true,
            ),
        ];
        for (text, secrets) in cases {
            let config = parse_config(text).expect(text);
            assert_eq!(config.has_secrets(), secrets, "{text}");
        }
    }

    #[test]
    fn unknown_keys_are_rejected_with_position() {
        let err = parse_config("setup_by_default = true\n").expect_err("top-level");
        let ConfigError::Parse(msg) = err else {
            panic!("expected Parse, got {err:?}")
        };
        assert!(
            msg.starts_with("line 1, column 1: unknown field `setup_by_default`"),
            "{msg}"
        );

        let err =
            parse_config("[profiles.qa]\nadmin_user = \"qa\"\ntitel = \"x\"\n").expect_err("typo");
        let ConfigError::Parse(msg) = err else {
            panic!("expected Parse, got {err:?}")
        };
        assert!(
            msg.starts_with("line 3, column 1: unknown field `titel`"),
            "{msg}"
        );
    }

    #[test]
    fn wrong_types_and_unsupported_option_values_are_parse_errors() {
        for text in [
            "profiles = 1",
            "[profiles.qa]\nblog_public = \"no\"",
            "[profiles.qa.options]\nratio = 0.5",
            "[profiles.qa.options]\nwhen = 2024-01-01",
            "[profiles.qa.options]\nlist = [\"a\"]",
        ] {
            assert!(
                matches!(parse_config(text), Err(ConfigError::Parse(_))),
                "{text}"
            );
        }
        let Err(ConfigError::Parse(msg)) = parse_config("[profiles.qa.options]\nratio = 0.5")
        else {
            panic!("float must fail")
        };
        assert!(
            msg.ends_with("options.ratio: floats are not supported; quote the value as a string"),
            "{msg}"
        );
    }

    #[test]
    fn parse_errors_never_contain_the_password() {
        // Values never appear; keys may (`unknown field `titel``), which is
        // why the password is only ever tested in value position.
        let p = PASSWORD;
        let inputs = [
            format!("[profiles.qa]\nadmin_password = \"{p}"),
            format!("[profiles.qa]\nadmin_password = \"{p}\\q\""),
            format!("[profiles.qa]\nadmin_password = {p}"),
            format!("[profiles.qa]\nadmin_password = \"{p}\" trailing"),
            format!("[profiles.qa]\nadmin_password = \"{p}\"\nadmin_password = \"{p}\""),
            format!("[profiles.qa]\nadmin_password = [\"{p}\"]"),
            format!("[profiles.qa]\nadmin_password = '''{p}"),
            format!("[profiles.qa]\nadmin_password = \"{p}\"\n[profiles.qa]"),
            format!("[profiles.qa]\nadmin_pass = \"{p}\""),
            format!("[profiles.{p}\nx = 1"),
            // Forgotten or wrong `[profiles.<name>]` headers.
            format!("[profiles]\nadmin_password = \"{p}\""),
            format!("[profiles]\nqa = \"{p}\""),
            format!("profiles = \"{p}\""),
            format!("profiles = [\"{p}\"]"),
            format!("profiles.default = \"{p}\""),
            format!("[[profiles]]\nadmin_password = \"{p}\""),
            format!("[[profiles.qa]]\nadmin_password = \"{p}\""),
            format!("admin_password = \"{p}\""),
            // A password under a wrong-typed key.
            format!("[profiles.qa]\nblog_public = \"{p}\""),
            format!("[profiles.qa]\ntitle = [\"{p}\"]"),
            format!("[profiles.qa]\noptions = \"{p}\""),
            format!("[profiles.qa.options]\nkey = [\"{p}\"]"),
            format!("[profiles.qa.options]\nkey = {{ v = \"{p}\" }}"),
        ];
        for text in inputs {
            let err = parse_config(&text).expect_err(&text);
            assert!(matches!(err, ConfigError::Parse(_)), "{err:?}");
            let shown = err.to_string();
            assert!(!shown.contains(PASSWORD), "{shown}");
            assert!(!shown.contains("Zq9"), "{shown}");
        }
    }

    #[test]
    fn out_of_range_integers_are_never_printed() {
        // toml hands integers beyond 64 bits to visit_i128/u128, whose serde
        // default quotes the number (e.g. a card-number-like password).
        let numbers = [
            "4111111111111111111111",
            "-4111111111111111111111",
            "0xFFFFFFFFFFFFFFFFFF",
            "4_111_111_111_111_111_111_111",
            "18446744073709551615",
        ];
        let templates = [
            "[profiles.qa]\nadmin_password = N",
            "[profiles.qa]\ntitle = N",
            "[profiles.qa]\nblog_public = N",
            "[profiles.qa]\noptions = N",
            "[profiles.qa.options]\nk = N",
            "profiles = N",
            "profiles.qa = N",
            "[profiles]\nadmin_password = N",
            "admin_password = N",
            "[profiles.qa]\nadmin_password = [N]",
            "[profiles.qa]\ntitle = [\"x\", N]",
            "[profiles.qa.options]\nk = [N]",
            "[profiles.qa.options]\nk = { v = N }",
            "profiles = [N]",
            "profiles = { qa = N }",
            "[profiles.qa]\ntitle = { x = [N] }",
        ];
        for number in numbers {
            for template in templates {
                let text = template.replace('N', number);
                let err = parse_config(&text).expect_err(&text);
                let shown = err.to_string();
                assert!(matches!(err, ConfigError::Parse(_)), "{text}: {err:?}");
                for leak in ["41111111", "FFFFFFFF", "111_111", "18446744"] {
                    assert!(!shown.contains(leak), "{text}: {shown}");
                }
            }
        }
    }

    #[test]
    fn out_of_range_integers_are_named_by_type() {
        let n = "4111111111111111111111";
        let cases = [
            (
                format!("[profiles.qa]\nadmin_password = {n}"),
                "line 2, column 18: admin_password: expected a string, got integer (out of range)",
            ),
            (
                format!("[profiles.qa]\ntitle = {n}"),
                "line 2, column 9: expected a string, got integer (out of range)",
            ),
            (
                format!("[profiles.qa.options]\na = 1\nk = {n}"),
                // Reported at the options table, not the entry (see setup_profile).
                "line 1, column 1: options.k: integers must fit in 64 bits; quote the value as a string",
            ),
            (
                format!("profiles = {n}"),
                "line 1, column 12: profiles must be a table, got integer",
            ),
            (
                format!("[profiles]\nadmin_password = {n}"),
                "line 2, column 18: each profile must be a table, got integer",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(
                parse_config(&text).expect_err(&text),
                ConfigError::Parse(expected.to_string()),
                "{text}"
            );
        }
    }

    #[test]
    fn non_table_profiles_are_refused_by_type_only() {
        let cases = [
            (
                "profiles = \"x\"",
                "line 1, column 12: profiles must be a table, got string",
            ),
            (
                "profiles = 5",
                "line 1, column 12: profiles must be a table, got integer",
            ),
            (
                "profiles = 1.5",
                "line 1, column 12: profiles must be a table, got float",
            ),
            (
                "profiles = true",
                "line 1, column 12: profiles must be a table, got boolean",
            ),
            (
                "profiles = [1]",
                "line 1, column 12: profiles must be a table, got array",
            ),
            (
                "[[profiles]]",
                "line 1, column 1: profiles must be a table, got array",
            ),
            (
                "[profiles]\nqa = \"x\"",
                "line 2, column 6: each profile must be a table, got string",
            ),
            (
                "profiles.qa = 5",
                "line 1, column 15: each profile must be a table, got integer",
            ),
            (
                "[[profiles.qa]]",
                "line 1, column 1: each profile must be a table, got array",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(
                parse_config(text).expect_err(text),
                ConfigError::Parse(expected.to_string()),
                "{text}"
            );
        }
    }

    #[test]
    fn errors_inside_a_profile_keep_their_position() {
        let Err(ConfigError::Parse(msg)) =
            parse_config("[profiles.qa]\ntitle = \"x\"\nblog_public = \"no\"")
        else {
            panic!("must fail")
        };
        assert_eq!(msg, "line 3, column 15: expected a boolean, got string");
    }

    #[test]
    fn parse_error_reports_line_and_column() {
        let Err(ConfigError::Parse(msg)) = parse_config("[profiles.qa]\ntitle = \"x\nlocale = 1")
        else {
            panic!("must fail")
        };
        assert!(msg.starts_with("line 2, column "), "{msg}");
    }

    #[test]
    fn line_column_counts_lines_and_characters() {
        let text = "ab\ncé\n";
        assert_eq!(line_column(text, 0), (1, 1));
        assert_eq!(line_column(text, 1), (1, 2));
        assert_eq!(line_column(text, 3), (2, 1));
        assert_eq!(line_column(text, 5), (2, 3)); // past the 2-byte 'é'
        assert_eq!(line_column(text, 4 + 1), (2, 3));
        assert_eq!(line_column(text, 7), (3, 1));
        assert_eq!(line_column(text, 999), (3, 1));
        assert_eq!(line_column("", 3), (1, 1));
    }

    #[test]
    fn escape_controls_escapes_only_control_characters() {
        assert_eq!(escape_controls("a\u{1b}[31mé\n"), "a\\u{1b}[31mé\\n");
    }

    // ===== [wordpress] section (pure) =====

    /// A mirror URL whose path holds a token-like marker.
    const MIRROR: &str = "https://mirror.example/Tk-unique-PATH-55/wp.tar.gz";

    /// The parse error message for `text` (must fail with Parse).
    fn parse_message(text: &str) -> String {
        match parse_config(text) {
            Err(ConfigError::Parse(msg)) => msg,
            other => panic!("{text}: expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn wordpress_download_url_is_parsed_and_validated() {
        let config = parse_config(&format!("[wordpress]\ndownload_url = \"{MIRROR}\"\n"))
            .expect("mirror parses");
        let url = config.wordpress.download_url.as_ref().expect("set");
        assert_eq!(url.as_str(), MIRROR);
        // Dotted keys and an empty table are the same schema.
        let dotted =
            parse_config(&format!("wordpress.download_url = \"{MIRROR}\"")).expect("dotted parses");
        assert_eq!(dotted.wordpress.download_url.as_ref(), Some(url));
        for text in ["", "[wordpress]\n", "[profiles.qa]\n"] {
            let config = parse_config(text).expect(text);
            assert!(config.wordpress.download_url.is_none(), "{text}");
        }
    }

    #[test]
    fn wordpress_section_is_strict_and_typed_without_values() {
        let cases = [
            (
                "[wordpress]\nmirror = \"x\"".to_string(),
                "line 2, column 1: unknown field `mirror`",
            ),
            (
                "[wordpress]\ndownload_url = 5".to_string(),
                "line 2, column 16: wordpress.download_url: expected a string, got integer",
            ),
            (
                "[wordpress]\ndownload_url = [\"https://h/a\"]".to_string(),
                "line 2, column 16: wordpress.download_url: expected a string, got array",
            ),
            (
                "wordpress = \"https://h/a\"".to_string(),
                "line 1, column 13: wordpress must be a table, got string",
            ),
            (
                "[[wordpress]]\ndownload_url = \"https://h/a\"".to_string(),
                "line 1, column 1: wordpress must be a table, got array",
            ),
            (
                "[wordpress]\ndownload_url = \"http://h/a\"".to_string(),
                "line 2, column 16: wordpress.download_url must start with https:// (other schemes are refused)",
            ),
        ];
        for (text, expected) in cases {
            let msg = parse_message(&text);
            assert!(msg.starts_with(expected), "{text}: {msg}");
        }
    }

    #[test]
    fn invalid_download_urls_are_never_echoed() {
        let token = "Tk-unique-SECRET-77";
        for url in [
            format!("http://h/{token}"),
            format!("https://u:{token}@h/a"),
            format!("https://h/a?t={token}"),
            format!("https://h/{token} x"),
            format!("https://h:{token}/a"),
            format!("file:///{token}"),
        ] {
            let msg = parse_message(&format!("[wordpress]\ndownload_url = \"{url}\""));
            assert!(msg.contains("wordpress.download_url "), "{msg}");
            assert!(!msg.contains(token) && !msg.contains("Tk-"), "{msg}");
        }
        let msg = parse_message(&format!("[wordpress]\ndownload_url = {token}"));
        assert!(!msg.contains("Tk-"), "{msg}");
    }

    #[test]
    fn has_secrets_counts_any_download_url() {
        let url_only =
            parse_config(&format!("[wordpress]\ndownload_url = \"{MIRROR}\"")).expect("parses");
        assert!(url_only.has_secrets());
        let default_url = format!(
            "[wordpress]\ndownload_url = \"{}\"",
            crate::constants::LATEST_WORDPRESS_URL
        );
        assert!(parse_config(&default_url).expect("parses").has_secrets());
        assert!(!parse_config("[wordpress]\n").expect("parses").has_secrets());
    }

    #[test]
    fn loaded_config_defaults_each_setting_independently() {
        let missing = LoadedConfig::default();
        assert_eq!(missing.download_url(), DownloadUrl::default());
        assert!(missing.into_profile("default").is_ok());

        let profiles_only = LoadedConfig {
            file: Some(parse_config(EXAMPLE).expect("parses")),
        };
        assert_eq!(profiles_only.download_url(), DownloadUrl::default());
        assert!(profiles_only.into_profile("rocket").is_ok());

        let both = LoadedConfig {
            file: Some(
                parse_config(&format!(
                    "{EXAMPLE}\n[wordpress]\ndownload_url = \"{MIRROR}\"\n"
                ))
                .expect("parses"),
            ),
        };
        assert_eq!(both.download_url().as_str(), MIRROR);
        let rocket = both.into_profile("rocket").expect("rocket");
        assert_eq!(rocket.locale.as_deref(), Some("fr_FR"));

        let url_only = LoadedConfig {
            file: Some(parse_config(&format!("wordpress.download_url = \"{MIRROR}\"")).unwrap()),
        };
        assert_eq!(
            url_only.into_profile("qa").expect_err("not defined"),
            ConfigError::UnknownProfile {
                name: "qa".into(),
                available: vec!["default".into()],
            }
        );
    }

    // ===== Selection & precedence (pure) =====

    #[test]
    fn named_profile_is_selected() {
        let profile =
            select_profile(parse_config(EXAMPLE).expect("parses"), "rocket").expect("rocket");
        assert_eq!(profile.locale.as_deref(), Some("fr_FR"));
    }

    #[test]
    fn file_default_overrides_builtin_default() {
        let profile =
            select_profile(parse_config(EXAMPLE).expect("parses"), "default").expect("default");
        assert_eq!(profile.admin_user.as_deref(), Some("qa"));
        assert_eq!(
            profile.admin_password.as_ref().map(|p| p.expose()),
            Some(PASSWORD)
        );
    }

    #[test]
    fn default_absent_from_file_is_the_builtin() {
        let config = parse_config("[profiles.rocket]\ntitle = \"R\"").expect("parses");
        let profile = select_profile(config, "default").expect("built-in");
        assert!(
            profile.title.is_none() && profile.admin_user.is_none() && profile.options.is_empty()
        );
    }

    #[test]
    fn named_profile_falls_back_to_builtins_not_to_file_default() {
        // D4: `rocket` does not inherit `default`'s admin_user/password.
        let rocket =
            select_profile(parse_config(EXAMPLE).expect("parses"), "rocket").expect("rocket");
        let resolved = resolve(&rocket, "example.com").expect("resolves");
        assert_eq!(
            resolved.admin_user(),
            crate::constants::DEFAULT_SETUP_ADMIN_USER
        );
        assert!(resolved.password_generated());
        assert_eq!(resolved.title(), "Rocket QA example.com");
        assert_eq!(resolved.locale(), "fr_FR");
        assert_eq!(
            resolved.permalink_structure(),
            Some(crate::constants::DEFAULT_SETUP_PERMALINK_STRUCTURE)
        );
        assert_eq!(resolved.options()["posts_per_page"], "20");
    }

    #[test]
    fn unknown_profile_lists_available_names_including_default() {
        let err =
            select_profile(parse_config(EXAMPLE).expect("parses"), "staging").expect_err("unknown");
        assert_eq!(
            err,
            ConfigError::UnknownProfile {
                name: "staging".into(),
                available: vec!["default".into(), "rocket".into()],
            }
        );
        assert_eq!(
            err.to_string(),
            "profile 'staging' is not defined; available: 'default', 'rocket'"
        );
        let err = select_profile(ConfigFile::default(), "qa").expect_err("empty file");
        assert_eq!(
            err.to_string(),
            "profile 'qa' is not defined; available: 'default'"
        );
    }

    #[test]
    fn invalid_profile_names_are_listed_even_when_another_is_selected() {
        let text =
            "[profiles.ok]\n[profiles.Bad]\n[profiles.\"has space\"]\n[profiles.\"\\u001b\"]";
        let err = select_profile(parse_config(text).expect("parses"), "ok").expect_err("invalid");
        assert_eq!(
            err,
            ConfigError::InvalidProfileNames(vec![
                "\u{1b}".into(),
                "Bad".into(),
                "has space".into()
            ])
        );
        let shown = err.to_string();
        assert!(
            shown.starts_with("invalid profile names: '\\u{1b}', 'Bad', 'has space' ("),
            "{shown}"
        );
        assert!(!shown.contains('\u{1b}'));
    }

    #[test]
    fn missing_file_gives_builtins_only_for_default() {
        assert!(
            profile_without_file("default")
                .expect("built-in")
                .title
                .is_none()
        );
        let err = profile_without_file("qa").expect_err("needs file");
        assert_eq!(err, ConfigError::NoConfigFile { name: "qa".into() });
        assert!(err.to_string().contains("does not exist"), "{err}");
    }

    #[test]
    fn error_display_prefixes() {
        assert_eq!(
            ConfigError::Insecure("x".into()).to_string(),
            "refusing an insecure config: x"
        );
        assert_eq!(
            ConfigError::Unreadable("x".into()).to_string(),
            "cannot read the config: x"
        );
        assert_eq!(
            ConfigError::Parse("x".into()).to_string(),
            "invalid config: x"
        );
    }

    // ===== I/O (TempDir, current user as the trusted owner) =====

    /// A private (0700) temp dir, its owner uid, and the config path in it.
    fn sandbox() -> (TempDir, u32, PathBuf) {
        let dir = TempDir::new().expect("tempdir");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod dir");
        let uid = fs::metadata(dir.path()).expect("stat").uid();
        let path = dir.path().join("config.toml");
        (dir, uid, path)
    }

    /// Writes `text` to `path` with `mode`.
    fn write(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).expect("write");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// Loads `name` from `path` trusting `dir` and `uid`.
    fn load(dir: &TempDir, uid: u32, path: &Path, name: &str) -> Result<SetupProfile, ConfigError> {
        load_config_with(path, &[dir.path().to_path_buf()], uid)?.into_profile(name)
    }

    #[test]
    fn io_reads_a_trusted_regular_file() {
        let (dir, uid, path) = sandbox();
        write(&path, EXAMPLE, 0o600);
        let profile = load(&dir, uid, &path, "rocket").expect("loads");
        assert_eq!(profile.timezone.as_deref(), Some("Europe/Paris"));
    }

    #[test]
    fn io_missing_file_gives_builtins_for_default_only() {
        let (dir, uid, path) = sandbox();
        assert!(
            load(&dir, uid, &path, "default")
                .expect("built-in")
                .admin_user
                .is_none()
        );
        assert_eq!(
            load(&dir, uid, &path, "qa").expect_err("needs file"),
            ConfigError::NoConfigFile { name: "qa".into() }
        );
    }

    #[test]
    fn io_symlink_is_refused_by_o_nofollow() {
        let (dir, uid, path) = sandbox();
        let target = dir.path().join("real.toml");
        write(&target, EXAMPLE, 0o600);
        symlink(&target, &path).expect("symlink");
        let err = load(&dir, uid, &path, "default").expect_err("symlink");
        assert_eq!(
            err,
            ConfigError::Insecure(format!("{} is a symbolic link", path.display()))
        );
        // A dangling symlink is refused too, not treated as a missing file.
        fs::remove_file(&target).expect("rm target");
        assert!(matches!(
            load(&dir, uid, &path, "default"),
            Err(ConfigError::Insecure(_))
        ));
    }

    #[test]
    fn io_fifo_and_directory_are_refused_without_blocking() {
        let (dir, uid, path) = sandbox();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .expect("mkfifo");
        let err = load(&dir, uid, &path, "default").expect_err("fifo");
        assert!(err.to_string().ends_with("is not a regular file"), "{err}");
        fs::remove_file(&path).expect("rm fifo");
        fs::create_dir(&path).expect("mkdir");
        let err = load(&dir, uid, &path, "default").expect_err("dir");
        assert!(err.to_string().ends_with("is not a regular file"), "{err}");
    }

    #[test]
    fn io_permission_rules_apply_to_the_opened_file() {
        let (dir, uid, path) = sandbox();
        write(&path, "[profiles.qa]\ntitle = \"QA\"", 0o620);
        assert!(matches!(
            load(&dir, uid, &path, "qa"),
            Err(ConfigError::Insecure(_))
        ));
        write(&path, "[profiles.qa]\ntitle = \"QA\"", 0o644);
        assert!(
            load(&dir, uid, &path, "qa").is_ok(),
            "readable without secrets is fine"
        );
        // Password only (no options): the password alone must trigger the rule.
        let password_only = format!("[profiles.qa]\nadmin_password = \"{PASSWORD}\"\n");
        write(&path, &password_only, 0o644);
        let err = load(&dir, uid, &path, "qa").expect_err("password + 0644");
        assert!(err.to_string().contains("sets admin_password"), "{err}");
        assert!(!err.to_string().contains(PASSWORD));
    }

    #[test]
    fn io_options_only_file_must_not_be_group_or_world_readable() {
        /// Option value that must never appear in an error.
        const KEY: &str = "Lk-unique-LICENSE-42";
        let text = format!("[profiles.qa.options]\nlicense_key = \"{KEY}\"\n");
        let (dir, uid, path) = sandbox();
        for mode in [0o644, 0o640, 0o604] {
            write(&path, &text, mode);
            let err = load(&dir, uid, &path, "qa").expect_err("options + readable");
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Insecure(_)), "{msg}");
            assert!(msg.contains("custom options"), "{msg}");
            assert!(msg.contains(&format!("mode {mode:04o}")), "{msg}");
            assert!(!msg.contains(KEY), "{msg}");
        }
        write(&path, "[profiles.qa]\n[profiles.qa.options]\n", 0o644);
        assert!(
            load(&dir, uid, &path, "qa").is_ok(),
            "an empty options table holds no secret"
        );
        // 0400 last: the owner can no longer rewrite the file.
        for mode in [0o600, 0o400] {
            write(&path, &text, mode);
            let profile = load(&dir, uid, &path, "qa").expect("private file loads");
            assert_eq!(profile.options.len(), 1, "mode {mode:04o}");
        }
    }

    #[test]
    fn io_wrong_owner_is_refused() {
        let (dir, uid, path) = sandbox();
        write(&path, "", 0o600);
        let err = load(&dir, uid.wrapping_add(1), &path, "default").expect_err("owner");
        assert!(err.to_string().contains(&format!("not uid {uid}")), "{err}");
    }

    #[test]
    fn io_untrusted_parent_is_refused() {
        let (dir, uid, path) = sandbox();
        write(&path, "", 0o600);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).expect("chmod");
        let err = load(&dir, uid, &path, "default").expect_err("writable parent");
        assert_eq!(
            err,
            ConfigError::Insecure(format!(
                "{} must not be group/world-writable (mode 0777)",
                dir.path().display()
            ))
        );
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");

        let link = dir.path().join("link");
        symlink(dir.path(), &link).expect("symlink");
        let err = load_config_with(&path, &[link], uid).expect_err("symlinked parent");
        assert!(
            err.to_string()
                .contains("is not a directory (symlinks are refused)"),
            "{err}"
        );
    }

    #[test]
    fn io_parse_error_from_file_hides_the_password() {
        let (dir, uid, path) = sandbox();
        write(
            &path,
            &format!("[profiles.qa]\nadmin_password = \"{PASSWORD}\" x"),
            0o600,
        );
        let err = load(&dir, uid, &path, "qa").expect_err("bad toml");
        assert!(
            err.to_string()
                .starts_with("invalid config: line 2, column "),
            "{err}"
        );
        assert!(!err.to_string().contains(PASSWORD), "{err}");
    }

    #[test]
    fn io_download_url_needs_a_private_file_and_one_read_serves_both() {
        let (dir, uid, path) = sandbox();
        let text =
            format!("[profiles.qa]\ntitle = \"QA\"\n[wordpress]\ndownload_url = \"{MIRROR}\"\n");
        for mode in [0o644, 0o640, 0o604] {
            write(&path, &text, mode);
            let err = load_config_with(&path, &[dir.path().to_path_buf()], uid)
                .expect_err("url + readable");
            let msg = err.to_string();
            assert!(matches!(err, ConfigError::Insecure(_)), "{msg}");
            assert!(msg.contains("download_url"), "{msg}");
            assert!(!msg.contains("Tk-"), "{msg}");
        }
        write(&path, &text, 0o600);
        let config = load_config_with(&path, &[dir.path().to_path_buf()], uid).expect("loads");
        assert_eq!(config.download_url().as_str(), MIRROR);
        let profile = config.into_profile("qa").expect("qa");
        assert_eq!(profile.title.as_deref(), Some("QA"));
    }

    #[test]
    fn io_missing_file_gives_the_default_download_url() {
        let (dir, uid, path) = sandbox();
        let config = load_config_with(&path, &[dir.path().to_path_buf()], uid).expect("missing");
        assert_eq!(config.download_url(), DownloadUrl::default());
    }

    #[test]
    fn io_rejects_invalid_utf8_and_oversized_files() {
        let (dir, uid, path) = sandbox();
        fs::write(&path, [b'#', 0xff, b'\n']).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            load(&dir, uid, &path, "default").expect_err("utf8"),
            ConfigError::Parse("the file is not valid UTF-8".into())
        );
        let big = "#".repeat(usize::try_from(MAX_CONFIG_BYTES).expect("fits") + 1);
        write(&path, &big, 0o600);
        assert!(matches!(
            load(&dir, uid, &path, "default"),
            Err(ConfigError::Unreadable(_))
        ));
        write(&path, &big[1..], 0o600);
        assert!(
            load(&dir, uid, &path, "default").is_ok(),
            "exactly the limit is fine"
        );
    }

    #[test]
    fn io_production_policy_requires_root_ownership() {
        // As a regular user, a file we own is refused by the root-only policy
        // (the uid-0 path itself is exercised by the pure matrix above).
        let (_dir, uid, path) = sandbox();
        write(&path, "", 0o600);
        let result = load_config(&path);
        if uid == ROOT_UID {
            return; // running as root: nothing to assert about ownership here
        }
        assert!(
            matches!(result, Err(ConfigError::Insecure(_))),
            "{result:?}"
        );
    }
}
