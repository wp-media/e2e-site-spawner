//! WordPress setup profile: raw model, built-in defaults, `{site}` rendering,
//! password generation and validation. Pure: no I/O (the config file is read
//! by [`crate::utils::setup_config`]; this module only defines how a profile
//! deserializes).
//!
//! A [`SetupProfile`](crate::utils::setup_profile::SetupProfile) is what a user configures (every field optional). It is
//! turned into a [`ResolvedSetup`](crate::utils::setup_profile::ResolvedSetup) by [`resolve`](crate::utils::setup_profile::resolve), which fills unset fields
//! from the built-in defaults (`DEFAULT_SETUP_*` in [`crate::constants`]),
//! renders [`SITE_PLACEHOLDER`](crate::utils::setup_profile::SITE_PLACEHOLDER), generates a password per user when none is given and
//! validates everything, collecting **all** errors so the user can fix them in
//! one go. Validation exists to fail before anything is mutated; WordPress
//! re-validates on its side.
//!
//! Secrets never leak through this module: [`Secret`](crate::utils::setup_profile::Secret) redacts itself in
//! `Debug`/`Display`, and [`SetupError`](crate::utils::setup_profile::SetupError) messages name the field, never the
//! offending value.

use std::collections::BTreeMap;
use std::fmt;

use rand::Rng;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::constants::{
    DEFAULT_SETUP_ADMIN_EMAIL, DEFAULT_SETUP_ADMIN_USER, DEFAULT_SETUP_BLOG_PUBLIC,
    DEFAULT_SETUP_LOCALE, DEFAULT_SETUP_NON_ADMIN, DEFAULT_SETUP_NON_ADMIN_EMAIL,
    DEFAULT_SETUP_NON_ADMIN_ROLE, DEFAULT_SETUP_NON_ADMIN_USER, DEFAULT_SETUP_PERMALINK_STRUCTURE,
    DEFAULT_SETUP_TIMEZONE, DEFAULT_SETUP_TITLE,
};
use crate::utils::db::{create_db_name, validate_db_name};
use crate::utils::toml_safe::{
    OUT_OF_RANGE_INTEGER, TomlKind, read_kind, refuse_non_tables, type_error,
};

/// Placeholder replaced by the site name in `title`, `admin_email` and
/// `non_admin_email`.
pub const SITE_PLACEHOLDER: &str = "{site}";

/// Length of a generated user password (alphanumeric, ~143 bits of entropy).
const GENERATED_PASSWORD_LEN: usize = 24;

/// Maximum profile name length (`^[a-z0-9][a-z0-9_-]{0,31}$`).
const PROFILE_NAME_MAX_LEN: usize = 32;

/// Maximum login length (WordPress `user_login` is `varchar(60)`).
const ADMIN_USER_MAX_LEN: usize = 60;

/// Maximum rendered email length (WordPress `user_email` is `varchar(100)`).
const ADMIN_EMAIL_MAX_LEN: usize = 100;

/// Maximum rendered title length.
const TITLE_MAX_LEN: usize = 200;

/// Minimum user password length.
const PASSWORD_MIN_LEN: usize = 8;

/// Maximum user password length.
const PASSWORD_MAX_LEN: usize = 128;

/// Maximum timezone length (syntax check only; PHP is authoritative).
const TIMEZONE_MAX_LEN: usize = 64;

/// Maximum permalink structure length.
const PERMALINK_MAX_LEN: usize = 200;

/// Maximum custom option name length.
const OPTION_NAME_MAX_LEN: usize = 64;

/// Maximum custom option value size, in bytes (64 KiB).
const OPTION_VALUE_MAX_BYTES: usize = 64 * 1024;

/// Option names owned by typed profile fields or by the setup itself; custom
/// `options` must not set them. Compared case-insensitively because MySQL's
/// `option_name` collation is case-insensitive.
const RESERVED_OPTION_NAMES: [&str; 8] = [
    "siteurl",
    "home",
    "blog_public",
    "timezone_string",
    "permalink_structure",
    "WPLANG",
    "admin_email",
    "blogname",
];

/// A sensitive string (password) whose `Debug`/`Display` print `***`.
///
/// The value is only reachable through the explicit [`Secret::expose`], so it
/// cannot end up in logs or error messages by accident. It must never implement
/// `Serialize` either (a test in `cli::outcome` checks that).
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps `value` as a secret.
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Returns the plain value. Call only where the secret is really needed
    /// (STDIN of WP-CLI, the one-time credential summary, the `--json` document).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    /// Prints `***`, never the value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    /// Prints `***`, never the value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl<'de> Deserialize<'de> for Secret {
    /// Reads `admin_password` (see [`deserialize_secret`]).
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_secret(deserializer, "admin_password: expected a string")
    }
}

/// Accepts only a TOML string; a wrong type is reported as `expected` plus
/// its type name, never its value (see [`crate::utils::toml_safe`]).
fn deserialize_secret<'de, D: Deserializer<'de>>(
    deserializer: D,
    expected: &str,
) -> Result<Secret, D::Error> {
    match read_kind(deserializer)? {
        TomlKind::Str(s) => Ok(Secret(s)),
        other => Err(type_error(expected, &other)),
    }
}

/// Deserializes `non_admin_password` (see [`deserialize_secret`]).
fn deserialize_non_admin_password<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Secret>, D::Error> {
    deserialize_secret(deserializer, "non_admin_password: expected a string").map(Some)
}

/// Deserializes an optional string field without quoting a wrong-typed value.
fn deserialize_opt_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match read_kind(deserializer)? {
        TomlKind::Str(s) => Ok(Some(s)),
        other => Err(type_error("expected a string", &other)),
    }
}

/// Deserializes an optional bool field without quoting a wrong-typed value.
fn deserialize_opt_bool<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    match read_kind(deserializer)? {
        TomlKind::Bool(b) => Ok(Some(b)),
        other => Err(type_error("expected a boolean", &other)),
    }
}

/// A custom WordPress option value as written in a profile.
///
/// Mirrors the TOML scalar types a profile accepts (string, integer, bool);
/// the config loader maps TOML values into it and rejects floats, datetimes,
/// arrays and tables, so this type cannot represent them at all.
///
/// `Debug` shows only the variant (`Str(***)`): values may be license keys.
#[derive(Clone, PartialEq, Eq)]
pub enum OptionValue {
    /// A string, passed as-is.
    Str(String),
    /// An integer, passed in decimal.
    Int(i64),
    /// A boolean, passed as `1`/`0` (WordPress' convention).
    Bool(bool),
}

impl OptionValue {
    /// Converts a value from a profile's `options` table.
    ///
    /// # Errors
    /// A reason naming the TOML type (never the value) for floats,
    /// out-of-range integers, datetimes, arrays and tables, which WordPress
    /// options cannot take unambiguously from a profile.
    pub(crate) fn from_kind(value: TomlKind) -> Result<Self, String> {
        match value {
            TomlKind::Str(s) => Ok(Self::Str(s)),
            TomlKind::Int(i) => Ok(Self::Int(i)),
            TomlKind::Bool(b) => Ok(Self::Bool(b)),
            // Floats would be re-printed lossily (`1e3`, `0.1`): ask for a string.
            TomlKind::Other("float") => {
                Err("floats are not supported; quote the value as a string".to_string())
            }
            TomlKind::Other(OUT_OF_RANGE_INTEGER) => {
                Err("integers must fit in 64 bits; quote the value as a string".to_string())
            }
            TomlKind::Other(name) => Err(format!(
                "{name} values are not supported; use a string, integer or boolean"
            )),
        }
    }

    /// Returns the string WP-CLI receives for this value (bool → `1`/`0`).
    pub fn to_wp_value(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Int(i) => i.to_string(),
            Self::Bool(b) => if *b { "1" } else { "0" }.to_string(),
        }
    }
}

impl fmt::Debug for OptionValue {
    /// Prints the variant with the value redacted, e.g. `Str(***)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::Str(_) => "Str",
            Self::Int(_) => "Int",
            Self::Bool(_) => "Bool",
        };
        write!(f, "{variant}(***)")
    }
}

/// `Debug` adapter for an options map: prints the names, values as `***`.
struct RedactedValues<'a, V>(&'a BTreeMap<String, V>);

impl<V> fmt::Debug for RedactedValues<'_, V> {
    /// Formats as `{"name": ***, …}`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|name| (name, format_args!("***"))))
            .finish()
    }
}

/// Raw setup profile: every field optional; unset fields fall back to the
/// built-in defaults (field by field, no inheritance between profiles).
///
/// Deserializes from a `[profiles.<name>]` table; unknown keys are errors
/// so a typo never silently falls back to a default. Wrong-typed values are
/// reported by type only, never quoted (see [`crate::utils::toml_safe`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupProfile {
    /// Site title template (`{site}` allowed).
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub title: Option<String>,
    /// Admin login.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub admin_user: Option<String>,
    /// Admin email template (`{site}` allowed).
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub admin_email: Option<String>,
    /// Admin password; generated when unset.
    pub admin_password: Option<Secret>,
    /// Whether to create the second, non-administrator user. When `false`
    /// the other `non_admin_*` fields are ignored.
    #[serde(default, deserialize_with = "deserialize_opt_bool")]
    pub non_admin: Option<bool>,
    /// Login of the non-administrator user.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub non_admin_user: Option<String>,
    /// Email template of the non-administrator user (`{site}` allowed).
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub non_admin_email: Option<String>,
    /// Password of the non-administrator user; generated when unset.
    #[serde(default, deserialize_with = "deserialize_non_admin_password")]
    pub non_admin_password: Option<Secret>,
    /// Role of the non-administrator user (see [`NonAdminRole`]).
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub non_admin_role: Option<String>,
    /// WordPress locale, e.g. `de_DE_formal`.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub locale: Option<String>,
    /// PHP timezone identifier, e.g. `Europe/Paris`.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub timezone: Option<String>,
    /// Permalink structure; `""` keeps WordPress' plain default.
    #[serde(default, deserialize_with = "deserialize_opt_string")]
    pub permalink_structure: Option<String>,
    /// Search-engine visibility.
    #[serde(default, deserialize_with = "deserialize_opt_bool")]
    pub blog_public: Option<bool>,
    /// Extra options (`wp option update <name>`). An empty map means none;
    /// a map rather than `Option<map>` because both mean the same thing.
    #[serde(default, deserialize_with = "deserialize_options")]
    pub options: BTreeMap<String, OptionValue>,
}

impl SetupProfile {
    /// Whether the profile holds a secret: a password, or a custom option
    /// (values can be license keys; an empty table holds none).
    pub fn has_secrets(&self) -> bool {
        self.admin_password.is_some()
            || self.non_admin_password.is_some()
            || !self.options.is_empty()
    }
}

/// A [`SetupProfile`] together with the name it was selected by (shown in
/// messages and the setup summary).
#[derive(Debug, Clone)]
pub struct NamedProfile {
    /// Profile name (`--profile`, or [`crate::constants::DEFAULT_SETUP_PROFILE`]).
    pub name: String,
    /// The raw profile.
    pub profile: SetupProfile,
}

/// Deserializes the `options` table through [`OptionValue::from_kind`], so
/// an unsupported value yields a clear `options.<name>: …` error naming its
/// type, never its value; a non-table `options` is refused by type too.
/// Errors point at the options table, not the entry (see [`OptionsVisitor`]).
fn deserialize_options<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, OptionValue>, D::Error> {
    deserializer.deserialize_any(OptionsVisitor)
}

/// Visitor for the `options` table (see [`deserialize_options`]).
struct OptionsVisitor;

impl<'de> Visitor<'de> for OptionsVisitor {
    type Value = BTreeMap<String, OptionValue>;

    /// Used only by serde's own errors (none reachable for TOML input).
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a table of options")
    }

    /// Converts each entry; the first unsupported value is an error. toml
    /// attaches it to the options table's position (the
    /// `[profiles.<name>.options]` header or `options =` key), not to the
    /// entry's line; the message names the option.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut options = BTreeMap::new();
        while let Some((name, kind)) = map.next_entry::<String, TomlKind>()? {
            let value = OptionValue::from_kind(kind).map_err(|reason| {
                de::Error::custom(format!("{}: {reason}", SetupField::Option(name.clone())))
            })?;
            options.insert(name, value);
        }
        Ok(options)
    }

    refuse_non_tables!("options");
}

/// A profile field, used to tell the user which value is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupField {
    /// The profile name (`--profile` / `[profiles.<name>]`).
    ProfileName,
    /// The site name (database-name derivation).
    SiteName,
    /// `title`.
    Title,
    /// `admin_user`.
    AdminUser,
    /// `admin_email`.
    AdminEmail,
    /// `admin_password`.
    AdminPassword,
    /// `non_admin_user`.
    NonAdminUser,
    /// `non_admin_email`.
    NonAdminEmail,
    /// `non_admin_password`.
    NonAdminPassword,
    /// `non_admin_role`.
    NonAdminRole,
    /// `locale`.
    Locale,
    /// `timezone`.
    Timezone,
    /// `permalink_structure`.
    PermalinkStructure,
    /// A custom option, by name.
    Option(String),
}

impl fmt::Display for SetupField {
    /// Prints the field as named in the profile (`options.<name>` for
    /// options, with the name escaped via [`str::escape_default`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileName => f.write_str("profile name"),
            Self::SiteName => f.write_str("site name"),
            Self::Title => f.write_str("title"),
            Self::AdminUser => f.write_str("admin_user"),
            Self::AdminEmail => f.write_str("admin_email"),
            Self::AdminPassword => f.write_str("admin_password"),
            Self::NonAdminUser => f.write_str("non_admin_user"),
            Self::NonAdminEmail => f.write_str("non_admin_email"),
            Self::NonAdminPassword => f.write_str("non_admin_password"),
            Self::NonAdminRole => f.write_str("non_admin_role"),
            Self::Locale => f.write_str("locale"),
            Self::Timezone => f.write_str("timezone"),
            Self::PermalinkStructure => f.write_str("permalink_structure"),
            // Escaped: the name comes from user config and may hold
            // control/ANSI characters that must not reach the terminal.
            Self::Option(name) => write!(f, "options.{}", name.escape_default()),
        }
    }
}

/// One validation failure: which field and why. Never contains the value
/// itself (it may be a password or a license key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupError {
    /// The invalid field.
    field: SetupField,
    /// Human-readable reason, free of the offending value.
    reason: String,
}

impl SetupError {
    /// Creates an error for `field`.
    fn new(field: SetupField, reason: impl Into<String>) -> Self {
        Self {
            field,
            reason: reason.into(),
        }
    }

    /// Returns the invalid field.
    pub fn field(&self) -> &SetupField {
        &self.field
    }
}

impl fmt::Display for SetupError {
    /// Formats as `<field>: <reason>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for SetupError {}

/// Role of the non-administrator user: WordPress' built-in roles except
/// `administrator`, so a "non-admin" user can never be one. Roles added by
/// plugins are not accepted: none is installed when the user is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonAdminRole {
    /// Publishes and manages everyone's posts.
    Editor,
    /// Publishes and manages their own posts.
    Author,
    /// Writes their own posts but cannot publish them.
    Contributor,
    /// Only reads and manages their own profile.
    Subscriber,
}

impl NonAdminRole {
    /// Every accepted role.
    const ALL: [Self; 4] = [
        Self::Editor,
        Self::Author,
        Self::Contributor,
        Self::Subscriber,
    ];

    /// The role's WordPress name, also its spelling in a profile.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Editor => "editor",
            Self::Author => "author",
            Self::Contributor => "contributor",
            Self::Subscriber => "subscriber",
        }
    }

    /// Parses a profile's `non_admin_role` (exact, lowercase).
    ///
    /// # Errors
    /// The accepted names, never the value.
    fn parse(name: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|role| role.as_str() == name)
            .ok_or_else(|| "must be editor, author, contributor or subscriber".to_string())
    }
}

/// The validated non-administrator user (built only by [`resolve`]). `Debug`
/// redacts the password.
#[derive(Debug, Clone)]
pub struct NonAdminUser {
    /// Login.
    login: String,
    /// Rendered email.
    email: String,
    /// Role.
    role: NonAdminRole,
    /// Password (from the profile or generated).
    password: Secret,
    /// `true` when the password was generated (it must be shown once).
    password_generated: bool,
}

impl NonAdminUser {
    /// Login.
    pub fn login(&self) -> &str {
        &self.login
    }

    /// Rendered email.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Role.
    pub fn role(&self) -> NonAdminRole {
        self.role
    }

    /// Password.
    pub fn password(&self) -> &Secret {
        &self.password
    }

    /// Whether the password was generated (and so must be printed once).
    pub fn password_generated(&self) -> bool {
        self.password_generated
    }
}

/// A complete, validated setup, ready to be turned into WP-CLI steps.
///
/// Only [`resolve`] builds it, so every instance satisfies the validation
/// rules; fields are read through accessors. `Debug` redacts the passwords
/// and the option values.
#[derive(Clone)]
pub struct ResolvedSetup {
    /// Rendered site title.
    title: String,
    /// Admin login.
    admin_user: String,
    /// Rendered admin email.
    admin_email: String,
    /// Admin password (from the profile or generated).
    admin_password: Secret,
    /// `true` when the password was generated (it must be shown once).
    password_generated: bool,
    /// The second user; `None` when the profile disables it.
    non_admin: Option<NonAdminUser>,
    /// WordPress locale.
    locale: String,
    /// Timezone identifier.
    timezone: String,
    /// Permalink structure; `None` keeps WordPress' plain default.
    permalink_structure: Option<String>,
    /// Search-engine visibility.
    blog_public: bool,
    /// Custom options, name → WP-CLI value, sorted by name.
    options: BTreeMap<String, String>,
}

impl fmt::Debug for ResolvedSetup {
    /// Prints every field; the passwords and option values as `***`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSetup")
            .field("title", &self.title)
            .field("admin_user", &self.admin_user)
            .field("admin_email", &self.admin_email)
            .field("admin_password", &self.admin_password)
            .field("password_generated", &self.password_generated)
            .field("non_admin", &self.non_admin)
            .field("locale", &self.locale)
            .field("timezone", &self.timezone)
            .field("permalink_structure", &self.permalink_structure)
            .field("blog_public", &self.blog_public)
            .field("options", &RedactedValues(&self.options))
            .finish()
    }
}

impl ResolvedSetup {
    /// Rendered site title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Admin login.
    pub fn admin_user(&self) -> &str {
        &self.admin_user
    }

    /// Rendered admin email.
    pub fn admin_email(&self) -> &str {
        &self.admin_email
    }

    /// Admin password.
    pub fn admin_password(&self) -> &Secret {
        &self.admin_password
    }

    /// Whether the admin password was generated (and so must be printed once).
    pub fn password_generated(&self) -> bool {
        self.password_generated
    }

    /// The non-administrator user, or `None` when the profile disables it.
    pub fn non_admin(&self) -> Option<&NonAdminUser> {
        self.non_admin.as_ref()
    }

    /// WordPress locale.
    pub fn locale(&self) -> &str {
        &self.locale
    }

    /// Timezone identifier.
    pub fn timezone(&self) -> &str {
        &self.timezone
    }

    /// Permalink structure, or `None` to keep WordPress' plain default.
    pub fn permalink_structure(&self) -> Option<&str> {
        self.permalink_structure.as_deref()
    }

    /// Search-engine visibility.
    pub fn blog_public(&self) -> bool {
        self.blog_public
    }

    /// Custom options (name → value as passed to WP-CLI), sorted by name.
    pub fn options(&self) -> &BTreeMap<String, String> {
        &self.options
    }
}

/// Validates a profile name: `^[a-z0-9][a-z0-9_-]{0,31}$`.
///
/// # Errors
/// [`SetupError`] with [`SetupField::ProfileName`] when the name does not match.
pub fn validate_profile_name(name: &str) -> Result<(), SetupError> {
    let first_ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if first_ok && rest_ok && name.len() <= PROFILE_NAME_MAX_LEN {
        return Ok(());
    }
    Err(SetupError::new(
        SetupField::ProfileName,
        "must be 1-32 characters of a-z, 0-9, '_' or '-', starting with a letter or digit",
    ))
}

/// Resolves `profile` for `site` into a validated [`ResolvedSetup`].
///
/// Fills unset fields from the built-in defaults, renders [`SITE_PLACEHOLDER`]
/// in `title` and both emails (anywhere else it is an error), checks that
/// `site` yields a valid database name, and generates a password for each
/// user the profile has none for. `site` is expected to have passed
/// [`crate::utils::validators::validate_site_name`] already.
///
/// # Errors
/// Every validation failure found (not just the first): site, title, admin,
/// locale, timezone, permalinks, then the non-admin user, then the options.
pub fn resolve(profile: &SetupProfile, site: &str) -> Result<ResolvedSetup, Vec<SetupError>> {
    let filled = fill_defaults(profile, site);
    let mut errors = validate_filled(&filled, profile.admin_password.as_ref(), site);
    let non_admin = resolve_non_admin(profile, &filled, site, &mut errors);
    let options = resolve_options(&profile.options, &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(build(filled, profile, non_admin, options))
}

/// Text fields after defaults are applied and `{site}` is rendered.
struct Filled<'a> {
    /// Rendered title.
    title: String,
    /// Admin login.
    admin_user: &'a str,
    /// Rendered admin email.
    admin_email: String,
    /// Locale.
    locale: &'a str,
    /// Timezone.
    timezone: &'a str,
    /// Permalink structure (`""` = keep WordPress' default).
    permalink: &'a str,
}

/// Applies the built-in defaults to unset text fields and renders
/// [`SITE_PLACEHOLDER`] in `title` and `admin_email`.
fn fill_defaults<'a>(profile: &'a SetupProfile, site: &str) -> Filled<'a> {
    Filled {
        title: render(field_or(&profile.title, DEFAULT_SETUP_TITLE), site),
        admin_user: field_or(&profile.admin_user, DEFAULT_SETUP_ADMIN_USER),
        admin_email: render(
            field_or(&profile.admin_email, DEFAULT_SETUP_ADMIN_EMAIL),
            site,
        ),
        locale: field_or(&profile.locale, DEFAULT_SETUP_LOCALE),
        timezone: field_or(&profile.timezone, DEFAULT_SETUP_TIMEZONE),
        permalink: field_or(
            &profile.permalink_structure,
            DEFAULT_SETUP_PERMALINK_STRUCTURE,
        ),
    }
}

/// Validates the site name, the filled text fields and the profile password
/// (if any); returns every failure, in field order.
fn validate_filled(filled: &Filled<'_>, password: Option<&Secret>, site: &str) -> Vec<SetupError> {
    let mut errors = Vec::new();
    collect(&mut errors, SetupField::SiteName, check_site_db_name(site));
    collect(&mut errors, SetupField::Title, check_title(&filled.title));
    collect(
        &mut errors,
        SetupField::AdminUser,
        check_admin_user(filled.admin_user),
    );
    collect(
        &mut errors,
        SetupField::AdminEmail,
        check_stored_email(&filled.admin_email),
    );
    if let Some(password) = password {
        collect(
            &mut errors,
            SetupField::AdminPassword,
            check_password(password.expose()),
        );
    }
    collect(&mut errors, SetupField::Locale, check_locale(filled.locale));
    collect(
        &mut errors,
        SetupField::Timezone,
        check_timezone(filled.timezone),
    );
    collect(
        &mut errors,
        SetupField::PermalinkStructure,
        check_permalink(filled.permalink),
    );
    errors
}

/// Resolves the non-administrator user: defaults, rendering, validation and
/// the generated password.
///
/// # Returns
/// `None` when `non_admin = false` (its other fields are then ignored) or the
/// role is invalid. Failures are reported into `errors`; the returned user is
/// valid only if none was added.
fn resolve_non_admin(
    profile: &SetupProfile,
    admin: &Filled<'_>,
    site: &str,
    errors: &mut Vec<SetupError>,
) -> Option<NonAdminUser> {
    if !profile.non_admin.unwrap_or(DEFAULT_SETUP_NON_ADMIN) {
        return None;
    }
    let login = field_or(&profile.non_admin_user, DEFAULT_SETUP_NON_ADMIN_USER);
    let email = render(
        field_or(&profile.non_admin_email, DEFAULT_SETUP_NON_ADMIN_EMAIL),
        site,
    );
    let login_check = check_admin_user(login).and_then(|()| check_not_admin(login, admin));
    collect(errors, SetupField::NonAdminUser, login_check);
    let email_check = check_positional_email(&email).and_then(|()| check_not_admin(&email, admin));
    collect(errors, SetupField::NonAdminEmail, email_check);
    if let Some(password) = &profile.non_admin_password {
        let check = check_password(password.expose());
        collect(errors, SetupField::NonAdminPassword, check);
    }
    let role = NonAdminRole::parse(field_or(
        &profile.non_admin_role,
        DEFAULT_SETUP_NON_ADMIN_ROLE,
    ))
    .map_err(|reason| errors.push(SetupError::new(SetupField::NonAdminRole, reason)))
    .ok()?;
    let (password, password_generated) = password_or_generated(&profile.non_admin_password);
    Some(NonAdminUser {
        login: login.to_string(),
        email,
        role,
        password,
        password_generated,
    })
}

/// Checks that a login or email of the non-admin user is neither the admin's
/// login nor its email. WordPress compares both ignoring letter case, and
/// accepts either one in the login form, so a login equal to the other user's
/// email would be ambiguous.
fn check_not_admin(value: &str, admin: &Filled<'_>) -> Result<(), String> {
    let taken_by = if value.eq_ignore_ascii_case(admin.admin_user) {
        "admin_user"
    } else if value.eq_ignore_ascii_case(&admin.admin_email) {
        "admin_email"
    } else {
        return Ok(());
    };
    Err(format!(
        "must differ from {taken_by}, ignoring letter case (or set non_admin = false to create no second user)"
    ))
}

/// [`check_stored_email`] for an address passed as a positional argument:
/// WP-CLI reads one starting with `-` as a flag.
fn check_positional_email(email: &str) -> Result<(), String> {
    if email.starts_with('-') {
        return Err("must not start with '-'".to_string());
    }
    check_stored_email(email)
}

/// The profile's password, or a generated one; the flag tells which
/// (`true` = generated).
fn password_or_generated(password: &Option<Secret>) -> (Secret, bool) {
    match password {
        Some(password) => (password.clone(), false),
        None => (generate_password(), true),
    }
}

/// Assembles the [`ResolvedSetup`] from validated parts, generating the
/// admin password when the profile has none.
fn build(
    filled: Filled<'_>,
    profile: &SetupProfile,
    non_admin: Option<NonAdminUser>,
    options: BTreeMap<String, String>,
) -> ResolvedSetup {
    let (admin_password, password_generated) = password_or_generated(&profile.admin_password);
    ResolvedSetup {
        title: filled.title,
        admin_user: filled.admin_user.to_string(),
        admin_email: filled.admin_email,
        admin_password,
        password_generated,
        non_admin,
        locale: filled.locale.to_string(),
        timezone: filled.timezone.to_string(),
        permalink_structure: (!filled.permalink.is_empty()).then(|| filled.permalink.to_string()),
        blog_public: profile.blog_public.unwrap_or(DEFAULT_SETUP_BLOG_PUBLIC),
        options,
    }
}

/// Returns the profile value, or `default` when unset.
fn field_or<'a>(value: &'a Option<String>, default: &'a str) -> &'a str {
    value.as_deref().unwrap_or(default)
}

/// Replaces every [`SITE_PLACEHOLDER`] in `template` with `site`.
fn render(template: &str, site: &str) -> String {
    template.replace(SITE_PLACEHOLDER, site)
}

/// Pushes a [`SetupError`] for `field` when `result` is an error.
fn collect(errors: &mut Vec<SetupError>, field: SetupField, result: Result<(), String>) {
    if let Err(reason) = result {
        errors.push(SetupError::new(field, reason));
    }
}

/// Rejects a literal [`SITE_PLACEHOLDER`] in a field that is not rendered, so
/// it never silently reaches WordPress as `{site}`.
fn check_no_placeholder(value: &str) -> Result<(), String> {
    if value.contains(SITE_PLACEHOLDER) {
        return Err(format!(
            "{SITE_PLACEHOLDER} is only supported in title, admin_email and non_admin_email"
        ));
    }
    Ok(())
}

/// Checks that `site` derives a valid database name (site names over 61
/// characters exceed MySQL's 64-character limit once prefixed with `wp_`).
fn check_site_db_name(site: &str) -> Result<(), String> {
    validate_db_name(&create_db_name(site)).map_err(|e| e.to_string())
}

/// Title: 1-200 characters, no control characters.
fn check_title(title: &str) -> Result<(), String> {
    let len = title.chars().count();
    if len == 0 || len > TITLE_MAX_LEN {
        return Err(format!("must be 1-{TITLE_MAX_LEN} characters"));
    }
    if title.chars().any(char::is_control) {
        return Err("must not contain control characters".to_string());
    }
    Ok(())
}

/// User login: 1-60 characters of `[A-Za-z0-9 _.@-]` (WordPress' strict
/// `sanitize_user` set), not starting with `-`, and no leading, trailing or
/// repeated spaces (WordPress would trim/collapse them, changing the login),
/// and yielding a user slug ([`has_nicename`]).
fn check_admin_user(user: &str) -> Result<(), String> {
    check_no_placeholder(user)?;
    if user.is_empty() || user.len() > ADMIN_USER_MAX_LEN {
        return Err(format!("must be 1-{ADMIN_USER_MAX_LEN} characters"));
    }
    if !user.chars().all(is_admin_user_char) {
        return Err("may only contain A-Z, a-z, 0-9, space, '_', '.', '@' or '-'".to_string());
    }
    if user.starts_with('-') {
        return Err("must not start with '-'".to_string());
    }
    if user.starts_with(' ') || user.ends_with(' ') || user.contains("  ") {
        return Err("must not have leading, trailing or repeated spaces".to_string());
    }
    if !has_nicename(user) {
        return Err(format!(
            "must have a letter, a digit or '_' in its first {NICENAME_SOURCE_LEN} characters, and more than a single '0'"
        ));
    }
    Ok(())
}

/// Characters of the login `wp_insert_user()` builds the user slug from.
const NICENAME_SOURCE_LEN: usize = 50;

/// Whether WordPress can build a slug (`user_nicename`) from a login that
/// passed the other rules of [`check_admin_user`]; it refuses the user
/// otherwise.
///
/// `sanitize_title()` keeps only letters, digits and `_`, joined by inner
/// `-`, so two of them never yield an empty slug and a lone `0` counts as
/// empty in PHP. Checked against WordPress 7.2 with every login of up to 3
/// characters over `a Z 0 1 space _ . @ -` and long ones around the cut.
fn has_nicename(login: &str) -> bool {
    let kept: String = login
        .chars()
        .take(NICENAME_SOURCE_LEN)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    !matches!(kept.as_str(), "" | "0")
}

/// Whether `c` belongs to WordPress' strict login character set.
fn is_admin_user_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '@' | '-')
}

/// Rendered user email: at most 100 characters (WordPress' `user_email`
/// column) and passing the structural rules of WordPress' `is_email()`
/// (`wp-includes/formatting.php`), mirrored so a bad address fails before
/// anything is mutated:
/// - at least 6 bytes (`email_too_short`);
/// - an `@` after the first character; split at the first `@` (`email_no_at`);
/// - local part only `[a-zA-Z0-9!#$%&'*+/=?^_`{|}~.-]` (`local_invalid_chars`);
/// - domain: at least two `.`-separated labels, none empty (covers
///   `domain_period_sequence`, `domain_period_limits`, `domain_no_periods`);
/// - each label `[A-Za-z0-9-]+`, not starting or ending with `-`
///   (`sub_hyphen_limits`, `sub_invalid_chars`; a second `@` fails here).
///
/// All allowed characters are ASCII, so whitespace and control characters
/// are rejected too.
fn check_admin_email(email: &str) -> Result<(), String> {
    if email.chars().count() > ADMIN_EMAIL_MAX_LEN {
        return Err(format!(
            "must be at most {ADMIN_EMAIL_MAX_LEN} characters after rendering"
        ));
    }
    if is_wp_email(email) {
        return Ok(());
    }
    Err("must be a valid address like user@example.com".to_string())
}

/// [`check_admin_email`], without `&`: WordPress accepts it but stores
/// `&amp;`, so the reported address would not be the stored one. It is the
/// only character `is_email()` allows that WordPress 7.2 changes.
fn check_stored_email(email: &str) -> Result<(), String> {
    if email.contains('&') {
        return Err("must not contain '&' (WordPress would store it as '&amp;')".to_string());
    }
    check_admin_email(email)
}

/// Minimum email length accepted by WordPress' `is_email()`, in bytes.
const ADMIN_EMAIL_MIN_BYTES: usize = 6;

/// Pure mirror of the `is_email()` rules listed on [`check_admin_email`].
fn is_wp_email(email: &str) -> bool {
    if email.len() < ADMIN_EMAIL_MIN_BYTES {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.chars().all(is_email_local_char)
        && domain.split('.').count() >= 2
        && domain.split('.').all(is_email_domain_label)
}

/// Whether `c` is allowed in an email local part by `is_email()`.
fn is_email_local_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+/=?^_`{|}~.-".contains(c)
}

/// Whether `label` is a valid email domain label for `is_email()`.
fn is_email_domain_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Characters PHP's `trim()` strips by default.
const PHP_TRIM_CHARS: [char; 6] = [' ', '\t', '\n', '\r', '\0', '\x0B'];

/// Profile password: 8-128 characters, no `\n`/`\r` (it is sent as one STDIN
/// line, so a newline would truncate it), no NUL (PHP cuts the password there,
/// so the configured one would be refused at login), and no leading/trailing
/// [`PHP_TRIM_CHARS`]: `wp_install()` `trim()`s the password before hashing,
/// so the stored login would silently differ from the configured one.
fn check_password(password: &str) -> Result<(), String> {
    check_no_placeholder(password)?;
    let len = password.chars().count();
    if !(PASSWORD_MIN_LEN..=PASSWORD_MAX_LEN).contains(&len) {
        return Err(format!(
            "must be {PASSWORD_MIN_LEN}-{PASSWORD_MAX_LEN} characters"
        ));
    }
    if password.contains(['\n', '\r']) {
        return Err("must not contain line breaks".to_string());
    }
    if password.contains('\0') {
        return Err("must not contain NUL characters".to_string());
    }
    if password.trim_matches(PHP_TRIM_CHARS.as_slice()) != password {
        return Err("must not start or end with whitespace".to_string());
    }
    Ok(())
}

/// Locale: `^[a-z]{2,3}(_[A-Z]{2})?(_[a-z0-9]+)?$` (`en_US`, `pt_BR`,
/// `de_DE_formal`, `ast`). Also guarantees it cannot start with `-`.
fn check_locale(locale: &str) -> Result<(), String> {
    check_no_placeholder(locale)?;
    if is_valid_locale(locale) {
        return Ok(());
    }
    Err("must look like 'en_US', 'pt_BR' or 'de_DE_formal'".to_string())
}

/// Pure matcher for the locale grammar documented on [`check_locale`].
fn is_valid_locale(locale: &str) -> bool {
    let mut parts = locale.split('_').peekable();
    let language_ok = parts
        .next()
        .is_some_and(|p| (2..=3).contains(&p.len()) && p.chars().all(|c| c.is_ascii_lowercase()));
    if !language_ok {
        return false;
    }
    // Optional region (two uppercase letters), then optional variant.
    parts.next_if(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_uppercase()));
    parts.next_if(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    });
    parts.next().is_none()
}

/// Timezone: 1-64 characters of `[A-Za-z0-9/_+-]`. Syntax only; the
/// authoritative check runs against PHP's identifier list in preflight.
fn check_timezone(timezone: &str) -> Result<(), String> {
    check_no_placeholder(timezone)?;
    if timezone.is_empty() || timezone.len() > TIMEZONE_MAX_LEN {
        return Err(format!("must be 1-{TIMEZONE_MAX_LEN} characters"));
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '+' | '-');
    if !timezone.chars().all(valid_char) {
        return Err("may only contain A-Z, a-z, 0-9, '/', '_', '+' or '-'".to_string());
    }
    Ok(())
}

/// Permalink structure: `""` (keep the plain default) or ≤200 characters
/// starting with `/` (so it can never be parsed as a CLI flag), without
/// whitespace or control characters (it is passed as one argv item).
fn check_permalink(permalink: &str) -> Result<(), String> {
    check_no_placeholder(permalink)?;
    if permalink.is_empty() {
        return Ok(());
    }
    if !permalink.starts_with('/') {
        return Err("must be empty or start with '/'".to_string());
    }
    if permalink.chars().count() > PERMALINK_MAX_LEN {
        return Err(format!("must be at most {PERMALINK_MAX_LEN} characters"));
    }
    if permalink
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("must not contain whitespace or control characters".to_string());
    }
    Ok(())
}

/// Validates custom options and converts their values to WP-CLI strings.
/// Invalid entries are reported into `errors` and left out of the result.
fn resolve_options(
    options: &BTreeMap<String, OptionValue>,
    errors: &mut Vec<SetupError>,
) -> BTreeMap<String, String> {
    let mut resolved = BTreeMap::new();
    for (name, value) in options {
        let wp_value = value.to_wp_value();
        let check = check_option_name(name).and_then(|()| check_option_value(&wp_value));
        match check {
            Ok(()) => {
                resolved.insert(name.clone(), wp_value);
            }
            Err(reason) => errors.push(SetupError::new(SetupField::Option(name.clone()), reason)),
        }
    }
    resolved
}

/// Option name: `^[a-z0-9_]{1,64}$` and not reserved (case-insensitive).
fn check_option_name(name: &str) -> Result<(), String> {
    check_no_placeholder(name)?;
    let valid_char = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    if name.is_empty() || name.len() > OPTION_NAME_MAX_LEN || !name.chars().all(valid_char) {
        return Err(format!(
            "name must be 1-{OPTION_NAME_MAX_LEN} characters of a-z, 0-9 or '_'"
        ));
    }
    if RESERVED_OPTION_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        return Err("is reserved; set it through its dedicated profile field".to_string());
    }
    Ok(())
}

/// Option value: at most 64 KiB, and no literal [`SITE_PLACEHOLDER`]. Control
/// characters are fine: WordPress stores them unchanged, NUL included.
fn check_option_value(value: &str) -> Result<(), String> {
    check_no_placeholder(value)?;
    if value.len() > OPTION_VALUE_MAX_BYTES {
        return Err(format!(
            "value must be at most {OPTION_VALUE_MAX_BYTES} bytes"
        ));
    }
    Ok(())
}

/// Generates a 24-character alphanumeric password with the thread-local
/// CSPRNG (`rand::rng()`, ChaCha12 seeded from the OS).
fn generate_password() -> Secret {
    let password = rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(GENERATED_PASSWORD_LEN)
        .map(char::from)
        .collect();
    Secret::new(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "example.com";

    /// Resolves `profile` for [`SITE`], expecting success.
    fn ok(profile: &SetupProfile) -> ResolvedSetup {
        match resolve(profile, SITE) {
            Ok(resolved) => resolved,
            Err(errors) => panic!("unexpected errors: {errors:?}"),
        }
    }

    /// Resolves `profile` for `site`, expecting failure; returns the fields.
    fn failed_fields_for(profile: &SetupProfile, site: &str) -> Vec<SetupField> {
        match resolve(profile, site) {
            Ok(_) => panic!("expected validation errors"),
            Err(errors) => errors.into_iter().map(|e| e.field).collect(),
        }
    }

    /// Like [`failed_fields_for`] with [`SITE`].
    fn failed_fields(profile: &SetupProfile) -> Vec<SetupField> {
        failed_fields_for(profile, SITE)
    }

    /// Profile with a single custom option.
    fn with_option(name: &str, value: OptionValue) -> SetupProfile {
        let mut profile = SetupProfile::default();
        profile.options.insert(name.to_string(), value);
        profile
    }

    /// Profile with only the given password.
    fn with_password(password: &str) -> SetupProfile {
        SetupProfile {
            admin_password: Some(Secret::new(password.to_string())),
            ..SetupProfile::default()
        }
    }

    // ===== Defaults and rendering =====

    #[test]
    fn defaults_resolve_to_d9_values() {
        let r = ok(&SetupProfile::default());
        assert_eq!(r.title(), SITE);
        assert_eq!(r.admin_user(), "test");
        assert_eq!(r.admin_email(), "admin@example.com");
        assert_eq!(r.locale(), "en_US");
        assert_eq!(r.timezone(), "UTC");
        assert_eq!(r.permalink_structure(), Some("/%postname%/"));
        assert!(!r.blog_public());
        assert!(r.options().is_empty());
        assert!(r.password_generated());
    }

    #[test]
    fn profile_values_override_defaults() {
        let profile = SetupProfile {
            title: Some("QA {site} site".into()),
            admin_user: Some("qa.user@x".into()),
            admin_email: Some("qa+{site}@corp.test".into()),
            admin_password: Some(Secret::new("hunter2hunter2".into())),
            locale: Some("de_DE_formal".into()),
            timezone: Some("Europe/Paris".into()),
            permalink_structure: Some(String::new()),
            blog_public: Some(true),
            options: BTreeMap::new(),
            ..SetupProfile::default()
        };
        let r = ok(&profile);
        assert_eq!(r.title(), "QA example.com site");
        assert_eq!(r.admin_user(), "qa.user@x");
        assert_eq!(r.admin_email(), "qa+example.com@corp.test");
        assert_eq!(r.admin_password().expose(), "hunter2hunter2");
        assert!(!r.password_generated());
        assert_eq!(r.locale(), "de_DE_formal");
        assert_eq!(r.timezone(), "Europe/Paris");
        assert_eq!(r.permalink_structure(), None, "empty keeps WP default");
        assert!(r.blog_public());
    }

    #[test]
    fn render_replaces_every_placeholder() {
        assert_eq!(render("{site}-{site}", "a.io"), "a.io-a.io");
        assert_eq!(render("no placeholder", "a.io"), "no placeholder");
    }

    #[test]
    fn placeholder_outside_title_and_email_is_rejected() {
        let s = || Some("x{site}".to_string());
        let profile = SetupProfile {
            admin_user: s(),
            locale: s(),
            timezone: s(),
            permalink_structure: Some("/{site}/".into()),
            admin_password: Some(Secret::new("pass{site}word".into())),
            ..SetupProfile::default()
        };
        let errors = resolve(&profile, SITE).unwrap_err();
        assert_eq!(errors.len(), 5);
        assert!(errors.iter().all(|e| e.reason.contains("only supported")));
        let fields = failed_fields(&with_option("my_opt", OptionValue::Str("{site}".into())));
        assert_eq!(fields, vec![SetupField::Option("my_opt".into())]);
    }

    // ===== Multi-error collection =====

    #[test]
    fn all_errors_are_collected_in_field_order() {
        let mut profile = SetupProfile {
            title: Some(String::new()),
            admin_user: Some("-bad".into()),
            admin_email: Some("nope".into()),
            admin_password: Some(Secret::new("short".into())),
            locale: Some("EN".into()),
            timezone: Some("bad tz".into()),
            permalink_structure: Some("nolead".into()),
            ..SetupProfile::default()
        };
        profile
            .options
            .insert("siteurl".into(), OptionValue::Str("x".into()));
        let fields = failed_fields_for(&profile, &format!("{}.com", "a".repeat(58)));
        assert_eq!(
            fields,
            vec![
                SetupField::SiteName,
                SetupField::Title,
                SetupField::AdminUser,
                SetupField::AdminEmail,
                SetupField::AdminPassword,
                SetupField::Locale,
                SetupField::Timezone,
                SetupField::PermalinkStructure,
                SetupField::Option("siteurl".into()),
            ]
        );
    }

    // ===== Site name / db name =====

    #[test]
    fn site_name_61_chars_ok_62_rejected() {
        let site61 = format!("{}.com", "a".repeat(57));
        let site62 = format!("{}.com", "a".repeat(58));
        assert_eq!(site61.len(), 61);
        assert!(resolve(&SetupProfile::default(), &site61).is_ok());
        assert_eq!(
            failed_fields_for(&SetupProfile::default(), &site62),
            vec![SetupField::SiteName]
        );
    }

    // ===== Title =====

    #[test]
    fn title_length_boundaries() {
        let title = |t: String| SetupProfile {
            title: Some(t),
            ..SetupProfile::default()
        };
        assert_eq!(
            failed_fields(&title(String::new())),
            vec![SetupField::Title]
        );
        ok(&title("a".into()));
        ok(&title("é".repeat(200))); // counted in characters, not bytes
        assert_eq!(
            failed_fields(&title("a".repeat(201))),
            vec![SetupField::Title]
        );
    }

    #[test]
    fn title_length_is_checked_after_rendering() {
        let profile = SetupProfile {
            title: Some(format!("{}{{site}}", "a".repeat(190))),
            ..SetupProfile::default()
        };
        assert_eq!(failed_fields(&profile), vec![SetupField::Title]); // 190 + 11
    }

    #[test]
    fn title_rejects_control_characters() {
        for t in ["a\nb", "a\tb", "a\u{7f}b"] {
            let profile = SetupProfile {
                title: Some(t.into()),
                ..SetupProfile::default()
            };
            assert_eq!(failed_fields(&profile), vec![SetupField::Title], "{t:?}");
        }
    }

    // ===== Admin user =====

    #[test]
    fn admin_user_rules() {
        let valid = ["a", "Admin User", "qa_1.x@y-z", &"u".repeat(60)];
        for u in valid {
            assert!(check_admin_user(u).is_ok(), "{u:?}");
        }
        let long = "u".repeat(61);
        let invalid = [
            "",
            &long,
            "-admin",
            " admin",
            "admin ",
            "a  b",
            "ad#min",
            "adm\u{e9}n",
            "a\tb",
        ];
        for u in invalid {
            assert!(check_admin_user(u).is_err(), "{u:?}");
        }
        let profile = SetupProfile {
            admin_user: Some(String::new()),
            ..SetupProfile::default()
        };
        assert_eq!(failed_fields(&profile), vec![SetupField::AdminUser]);
    }

    #[test]
    fn login_without_a_wordpress_slug_is_rejected() {
        // Verdicts of WordPress 7.2's `wp_insert_user()`.
        let accepted = [
            "_",
            "1",
            "00",
            "0_",
            "0a",
            "0.0",
            "0 0",
            ".a",
            "@_@",
            "a@b.co",
            &format!("{}a", ".".repeat(49)),
            &format!("{}00", ".".repeat(48)),
        ];
        for u in accepted {
            assert_eq!(check_admin_user(u), Ok(()), "{u:?}");
        }
        let refused = [
            "0",
            ".",
            "@",
            ".-",
            ". @",
            "0.",
            "@0",
            ".0-",
            "0 .",
            &"@".repeat(60),
            &format!("{}a", ".".repeat(50)),
            &format!("{}00", ".".repeat(49)),
        ];
        for u in refused {
            let reason = check_admin_user(u).expect_err(u);
            assert!(reason.contains("first 50 characters"), "{u:?}: {reason}");
        }
        // Both users.
        let profile = SetupProfile {
            admin_user: Some("0".into()),
            non_admin_user: Some(".".into()),
            ..SetupProfile::default()
        };
        assert_eq!(
            failed_fields(&profile),
            [SetupField::AdminUser, SetupField::NonAdminUser]
        );
    }

    // ===== Admin email =====

    #[test]
    fn ampersand_in_an_email_is_rejected_for_both_users() {
        let profile = SetupProfile {
            admin_email: Some("a&b@{site}".into()),
            non_admin_email: Some("c&d@{site}".into()),
            ..SetupProfile::default()
        };
        let errors = resolve(&profile, SITE).expect_err("&");
        assert_eq!(errors[0].field, SetupField::AdminEmail);
        assert_eq!(errors[1].field, SetupField::NonAdminEmail);
        assert_eq!(errors.len(), 2);
        for e in &errors {
            assert!(e.reason.contains("&amp;"), "{e}");
        }
        assert_eq!(check_stored_email("o'neil!#$%*/=?^_`{|}~-@x.org"), Ok(()));
        assert!(check_stored_email("nope").is_err());
    }

    #[test]
    fn admin_email_rules() {
        let valid = [
            "a@b.co",
            "first.last+tag@sub.example.com",
            "o'neil!#$%&*/=?^_`{|}~-@x-y.example.org",
            "A@EXAMPLE.COM",
        ];
        for e in valid {
            assert!(check_admin_email(e).is_ok(), "{e:?}");
        }
        // Each case is >= 6 bytes unless it tests the length rule itself.
        let invalid = [
            "",
            "a@b.c",          // email_too_short (5 bytes)
            "abcdef",         // email_no_at
            "@abc.de",        // email_no_at (`@` first)
            "a(b@cd.ef",      // local_invalid_chars
            "a b@cd.ef",      // local_invalid_chars (space)
            "a\u{a0}b@c.de",  // local_invalid_chars (Unicode whitespace)
            "ab@c\u{a0}d.ef", // sub_invalid_chars (Unicode whitespace)
            "a\u{0}@cd.ef",   // local_invalid_chars (control)
            "ab@cd.ef\n",     // sub_invalid_chars (trailing newline)
            "ab@c..de",       // domain_period_sequence
            "a@.bcd",         // domain_period_limits (leading `.`)
            "a@bcd.",         // domain_period_limits (trailing `.`)
            "ab@cdef",        // domain_no_periods
            "ab@-c.de",       // sub_hyphen_limits (leading `-`)
            "ab@c-.de",       // sub_hyphen_limits (trailing `-`)
            "ab@c_d.ef",      // sub_invalid_chars
            "a@b@c.de",       // sub_invalid_chars (second `@` in the domain)
        ];
        for e in invalid {
            assert!(check_admin_email(e).is_err(), "{e:?}");
        }
    }

    #[test]
    fn admin_email_length_boundary() {
        let at_max = format!("{}@b.co", "a".repeat(95));
        assert_eq!(at_max.len(), 100);
        assert!(check_admin_email(&at_max).is_ok());
        assert!(check_admin_email(&format!("a{at_max}")).is_err());
    }

    #[test]
    fn rendered_admin_email_over_100_is_rejected() {
        // Template is short; the rendered value (with a 61-char site) is not.
        let profile = SetupProfile {
            admin_email: Some(format!("{}@{{site}}", "a".repeat(39))),
            ..SetupProfile::default()
        };
        let site = format!("{}.com", "a".repeat(57));
        assert!(resolve(&profile, SITE).is_ok());
        assert_eq!(
            failed_fields_for(&profile, &site),
            vec![SetupField::AdminEmail]
        ); // 39 + 1 + 61 = 101
    }

    #[test]
    fn invalid_admin_email_is_reported_through_resolve() {
        let profile = SetupProfile {
            admin_email: Some("a@{site}.".into()),
            ..SetupProfile::default()
        };
        assert_eq!(failed_fields(&profile), vec![SetupField::AdminEmail]);
    }

    // ===== Password =====

    #[test]
    fn password_length_boundaries() {
        assert_eq!(
            failed_fields(&with_password("")),
            vec![SetupField::AdminPassword]
        );
        assert_eq!(
            failed_fields(&with_password("1234567")),
            vec![SetupField::AdminPassword]
        );
        ok(&with_password("12345678"));
        ok(&with_password(&"p".repeat(128)));
        assert_eq!(
            failed_fields(&with_password(&"p".repeat(129))),
            vec![SetupField::AdminPassword]
        );
    }

    #[test]
    fn password_rejects_line_breaks() {
        for p in ["passw\nord", "passw\rord"] {
            assert_eq!(
                failed_fields(&with_password(p)),
                vec![SetupField::AdminPassword]
            );
        }
    }

    #[test]
    fn nul_in_a_password_is_rejected_for_both_users() {
        let pw = || Some(Secret::new("abcd\0efgh".into()));
        let profile = SetupProfile {
            admin_password: pw(),
            non_admin_password: pw(),
            ..SetupProfile::default()
        };
        let errors = resolve(&profile, SITE).expect_err("NUL");
        assert_eq!(errors[0].field, SetupField::AdminPassword);
        assert_eq!(errors[1].field, SetupField::NonAdminPassword);
        assert_eq!(errors.len(), 2);
        for e in &errors {
            assert!(e.reason.contains("NUL"), "{e}");
        }
        // Other control characters work in WordPress.
        ok(&with_password("abcd\x01\x04\x1b\x7fefgh"));
    }

    #[test]
    fn password_rejects_leading_or_trailing_php_trim_chars() {
        for c in PHP_TRIM_CHARS {
            for p in [format!("{c}password"), format!("password{c}")] {
                assert_eq!(
                    failed_fields(&with_password(&p)),
                    vec![SetupField::AdminPassword],
                    "{p:?}"
                );
            }
        }
    }

    #[test]
    fn password_allows_inner_whitespace_and_other_edge_chars() {
        // Inner spaces/tabs survive trim(); NBSP and other Unicode spaces are
        // not in PHP's default trim set.
        ok(&with_password("pass word"));
        ok(&with_password("pass\tword"));
        ok(&with_password("\u{a0}password\u{a0}"));
        ok(&with_password("p'\"\\$word"));
    }

    #[test]
    fn password_errors_never_contain_the_value() {
        let secret = "s3cr3t-VALUE\n";
        let errors = resolve(&with_password(secret), SITE).unwrap_err();
        let rendered = format!("{errors:?} {}", errors[0]);
        assert!(!rendered.contains("s3cr3t"), "{rendered}");
    }

    #[test]
    fn generated_password_is_24_alphanumeric_and_random() {
        let a = ok(&SetupProfile::default());
        let b = ok(&SetupProfile::default());
        for r in [&a, &b] {
            let p = r.admin_password().expose();
            assert_eq!(p.len(), GENERATED_PASSWORD_LEN);
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()), "{p}");
            assert!(r.password_generated());
        }
        assert_ne!(a.admin_password().expose(), b.admin_password().expose());
    }

    // ===== Non-admin user =====

    /// Resolves `profile` and returns its non-admin user.
    fn non_admin(profile: &SetupProfile) -> NonAdminUser {
        ok(profile).non_admin().expect("a second user").clone()
    }

    #[test]
    fn non_admin_defaults_to_a_contributor_with_its_own_generated_password() {
        let setup = ok(&SetupProfile::default());
        let user = setup.non_admin().expect("created by default");
        assert_eq!(user.login(), "non-admin");
        assert_eq!(user.email(), "non-admin@example.com");
        assert_eq!(user.role(), NonAdminRole::Contributor);
        assert!(user.password_generated());
        assert_eq!(user.password().expose().len(), GENERATED_PASSWORD_LEN);
        assert_ne!(user.password().expose(), setup.admin_password().expose());
    }

    #[test]
    fn non_admin_profile_values_override_defaults() {
        let user = non_admin(&SetupProfile {
            non_admin_user: Some("Jane Doe".into()),
            non_admin_email: Some("jane+{site}@corp.test".into()),
            non_admin_password: Some(Secret::new("hunter2hunter2".into())),
            non_admin_role: Some("editor".into()),
            ..SetupProfile::default()
        });
        assert_eq!(user.login(), "Jane Doe");
        assert_eq!(user.email(), "jane+example.com@corp.test");
        assert_eq!(user.role(), NonAdminRole::Editor);
        assert_eq!(user.password().expose(), "hunter2hunter2");
        assert!(!user.password_generated());
    }

    #[test]
    fn password_source_is_tracked_per_user() {
        let admin_only = ok(&with_password("from-profile"));
        assert!(!admin_only.password_generated());
        assert!(admin_only.non_admin().expect("user").password_generated());
        let second_only = ok(&SetupProfile {
            non_admin_password: Some(Secret::new("from-profile".into())),
            ..SetupProfile::default()
        });
        assert!(second_only.password_generated());
        assert!(!second_only.non_admin().expect("user").password_generated());
    }

    #[test]
    fn disabled_non_admin_ignores_its_other_fields() {
        let profile = SetupProfile {
            // Would collide with the default second user.
            admin_user: Some("non-admin".into()),
            non_admin: Some(false),
            non_admin_email: Some("nope".into()),
            non_admin_role: Some("administrator".into()),
            ..SetupProfile::default()
        };
        assert!(ok(&profile).non_admin().is_none());
        let enabled = SetupProfile {
            non_admin: Some(true),
            ..SetupProfile::default()
        };
        assert!(ok(&enabled).non_admin().is_some());
    }

    #[test]
    fn non_admin_must_differ_from_the_admin() {
        let s = |v: &str| Some(v.to_string());
        let base = SetupProfile::default;
        let (user, email) = (SetupField::NonAdminUser, SetupField::NonAdminEmail);
        let cases = [
            // Set for the admin, colliding with the second user's defaults.
            (
                SetupProfile {
                    admin_user: s("non-admin"),
                    ..base()
                },
                user.clone(),
                "admin_user",
            ),
            (
                SetupProfile {
                    admin_email: s("non-admin@{site}"),
                    ..base()
                },
                email.clone(),
                "admin_email",
            ),
            // The other way round, differing only in letter case.
            (
                SetupProfile {
                    non_admin_user: s("TEST"),
                    ..base()
                },
                user.clone(),
                "admin_user",
            ),
            (
                SetupProfile {
                    non_admin_email: s("Admin@Example.COM"),
                    ..base()
                },
                email.clone(),
                "admin_email",
            ),
            // One user's login is the other's email (WordPress logs in by both).
            (
                SetupProfile {
                    non_admin_user: s("admin@example.com"),
                    ..base()
                },
                user,
                "admin_email",
            ),
            (
                SetupProfile {
                    admin_user: s("non-admin@example.com"),
                    ..base()
                },
                email,
                "admin_user",
            ),
        ];
        for (profile, field, taken_by) in cases {
            let errors = resolve(&profile, SITE).expect_err("collision");
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert_eq!(errors[0].field, field);
            let want = format!("must differ from {taken_by},");
            assert!(errors[0].reason.starts_with(&want), "{errors:?}");
            assert!(errors[0].reason.contains("non_admin = false"), "{errors:?}");
        }
    }

    #[test]
    fn non_admin_errors_are_all_collected_after_the_admin_ones() {
        let profile = SetupProfile {
            admin_user: Some("-bad".into()),
            non_admin_user: Some("ad#min".into()),
            non_admin_email: Some("nope".into()),
            non_admin_password: Some(Secret::new("short".into())),
            non_admin_role: Some("boss".into()),
            ..SetupProfile::default()
        };
        assert_eq!(
            failed_fields(&profile),
            [
                SetupField::AdminUser,
                SetupField::NonAdminUser,
                SetupField::NonAdminEmail,
                SetupField::NonAdminPassword,
                SetupField::NonAdminRole,
            ]
        );
    }

    #[test]
    fn non_admin_email_follows_the_admin_rules_and_is_never_a_flag() {
        assert!(check_positional_email("a-b@c.de").is_ok());
        for bad in ["-a@b.co", "--path=/x@b.co", "nope", ""] {
            assert!(check_positional_email(bad).is_err(), "{bad:?}");
        }
        // The longest site name still yields a valid default address.
        let site = format!("{}.com", "a".repeat(57));
        assert!(resolve(&SetupProfile::default(), &site).is_ok());
    }

    #[test]
    fn non_admin_role_accepts_only_built_in_non_admin_roles() {
        for role in NonAdminRole::ALL {
            assert_eq!(NonAdminRole::parse(role.as_str()), Ok(role));
        }
        for bad in ["administrator", "Editor", "", " editor", "shop_manager"] {
            let reason = NonAdminRole::parse(bad).expect_err(bad);
            assert_eq!(reason, "must be editor, author, contributor or subscriber");
        }
    }

    #[test]
    fn non_admin_password_is_never_shown() {
        const PW: &str = "Zq9-second-secret";
        let profile = SetupProfile {
            non_admin_password: Some(Secret::new(PW.into())),
            ..SetupProfile::default()
        };
        assert!(!format!("{profile:?} {:?}", ok(&profile)).contains(PW));
        let bad = SetupProfile {
            non_admin_password: Some(Secret::new(format!("{PW}\n"))),
            ..SetupProfile::default()
        };
        let errors = resolve(&bad, SITE).expect_err("line break");
        assert_eq!(errors[0].field, SetupField::NonAdminPassword);
        assert!(!format!("{errors:?} {}", errors[0]).contains("Zq9"));
    }

    #[test]
    fn non_admin_fields_deserialize_and_reject_other_types_unquoted() {
        let p = parse_profile(
            r#"
            non_admin = true
            non_admin_user = "jane"
            non_admin_email = "jane@{site}"
            non_admin_password = "s3cret-pass"
            non_admin_role = "author"
            "#,
        )
        .expect("valid profile");
        assert_eq!(p.non_admin, Some(true));
        let user = non_admin(&p);
        assert_eq!((user.login(), user.email()), ("jane", "jane@example.com"));
        assert_eq!(user.role(), NonAdminRole::Author);
        assert_eq!(user.password().expose(), "s3cret-pass");

        for (toml, want) in [
            ("non_admin = \"Zq9\"", "expected a boolean, got string"),
            ("non_admin_user = [\"Zq9\"]", "expected a string, got array"),
            (
                "non_admin_email = { x = \"Zq9\" }",
                "expected a string, got table",
            ),
            ("non_admin_role = 987", "expected a string, got integer"),
            (
                "non_admin_password = 987654",
                "non_admin_password: expected a string, got integer",
            ),
        ] {
            let err = parse_profile(toml).expect_err(toml);
            assert_eq!(err.message(), want, "{toml}");
        }
    }

    // ===== Secret =====

    #[test]
    fn secret_is_hidden_in_debug_and_display() {
        let secret = Secret::new("topsecret".into());
        assert_eq!(format!("{secret}"), "***");
        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(secret.expose(), "topsecret");
        let r = ok(&with_password("topsecret"));
        assert!(!format!("{r:?}").contains("topsecret"));
        assert!(!format!("{:?}", with_password("topsecret")).contains("topsecret"));
    }

    // ===== Locale =====

    #[test]
    fn locale_rules() {
        for l in [
            "en_US",
            "pt_BR",
            "de_DE_formal",
            "ast",
            "de_formal",
            "es_ES_2",
            "en_us", // grammar-valid: `us` parses as a variant (WP.org then rejects it)
        ] {
            assert!(check_locale(l).is_ok(), "{l:?}");
        }
        let invalid = [
            "",
            "e",
            "engl",
            "EN_US",
            "en_USA",
            "en-US",
            "en_US_",
            "en__US",
            "en_US_formal_x",
            "en_US_Formal",
            "-en",
            "en_U",
        ];
        for l in invalid {
            assert!(check_locale(l).is_err(), "{l:?}");
        }
    }

    // ===== Timezone =====

    #[test]
    fn timezone_rules() {
        for t in [
            "UTC",
            "Europe/Paris",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+5",
            "Etc/GMT-14",
        ] {
            assert!(check_timezone(t).is_ok(), "{t:?}");
        }
        assert!(check_timezone("a").is_ok());
        assert!(check_timezone(&"a".repeat(64)).is_ok());
        for t in [
            "",
            &"a".repeat(65),
            "Europe Paris",
            "Europe/Paris;",
            "Zürich",
        ] {
            assert!(check_timezone(t).is_err(), "{t:?}");
        }
    }

    // ===== Permalink =====

    #[test]
    fn permalink_rules() {
        for p in ["", "/", "/%postname%/", "/%year%/%monthnum%/%postname%/"] {
            assert!(check_permalink(p).is_ok(), "{p:?}");
        }
        assert!(check_permalink(&format!("/{}", "a".repeat(199))).is_ok());
        let too_long = format!("/{}", "a".repeat(200));
        for p in [
            "%postname%",
            "--help",
            "/a b/",
            "/a\tb",
            "/a\u{0}",
            too_long.as_str(),
        ] {
            assert!(check_permalink(p).is_err(), "{p:?}");
        }
    }

    // ===== Options =====

    #[test]
    fn option_values_are_converted() {
        let mut profile = SetupProfile::default();
        profile
            .options
            .insert("b_true".into(), OptionValue::Bool(true));
        profile
            .options
            .insert("a_false".into(), OptionValue::Bool(false));
        profile
            .options
            .insert("c_int".into(), OptionValue::Int(-20));
        profile
            .options
            .insert("d_str".into(), OptionValue::Str("Y-m-d".into()));
        let r = ok(&profile);
        let got: Vec<(&str, &str)> = r
            .options()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("a_false", "0"),
                ("b_true", "1"),
                ("c_int", "-20"),
                ("d_str", "Y-m-d")
            ]
        );
    }

    #[test]
    fn option_name_rules() {
        for n in ["a", "date_format", "posts_per_page", "x9", &"n".repeat(64)] {
            assert!(check_option_name(n).is_ok(), "{n:?}");
        }
        for n in [
            "",
            &"n".repeat(65),
            "Date_format",
            "date-format",
            "a b",
            "--x",
            "a.b",
        ] {
            assert!(check_option_name(n).is_err(), "{n:?}");
        }
    }

    #[test]
    fn reserved_option_names_are_rejected() {
        for n in RESERVED_OPTION_NAMES {
            let fields = failed_fields(&with_option(n, OptionValue::Int(1)));
            assert_eq!(fields, vec![SetupField::Option(n.into())], "{n}");
        }
        // MySQL compares option names case-insensitively.
        let err = check_option_name("wplang").unwrap_err();
        assert!(err.contains("reserved"), "{err}");
    }

    #[test]
    fn option_value_size_boundary() {
        let at_max = OptionValue::Str("v".repeat(64 * 1024));
        let over = OptionValue::Str("v".repeat(64 * 1024 + 1));
        ok(&with_option("big", at_max));
        assert_eq!(
            failed_fields(&with_option("big", over)),
            vec![SetupField::Option("big".into())]
        );
        ok(&with_option("empty", OptionValue::Str(String::new())));
    }

    #[test]
    fn every_invalid_option_is_reported() {
        let mut profile = with_option("home", OptionValue::Int(1));
        profile
            .options
            .insert("Bad-Name".into(), OptionValue::Bool(true));
        profile.options.insert("fine".into(), OptionValue::Int(2));
        assert_eq!(
            failed_fields(&profile),
            vec![
                SetupField::Option("Bad-Name".into()),
                SetupField::Option("home".into()),
            ]
        );
    }

    #[test]
    fn option_values_are_redacted_in_debug() {
        let profile = with_option("license_key", OptionValue::Str("LK-12345".into()));
        let resolved = ok(&profile);
        for dbg in [format!("{profile:?}"), format!("{resolved:?}")] {
            assert!(dbg.contains("license_key"), "{dbg}");
            assert!(!dbg.contains("LK-12345"), "{dbg}");
        }
        assert_eq!(format!("{:?}", OptionValue::Str("x".into())), "Str(***)");
        assert_eq!(format!("{:?}", OptionValue::Int(7)), "Int(***)");
        assert_eq!(format!("{:?}", OptionValue::Bool(true)), "Bool(***)");
    }

    #[test]
    fn option_name_is_escaped_in_error_display() {
        let name = "x\u{1b}[31mred\n";
        let errors = resolve(&with_option(name, OptionValue::Int(1)), SITE).unwrap_err();
        let shown = errors[0].to_string();
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\n'),
            "{shown:?}"
        );
        assert!(
            shown.starts_with("options.x\\u{1b}[31mred\\n: "),
            "{shown:?}"
        );
    }

    #[test]
    fn option_value_to_wp_value() {
        assert_eq!(OptionValue::Bool(true).to_wp_value(), "1");
        assert_eq!(OptionValue::Bool(false).to_wp_value(), "0");
        assert_eq!(
            OptionValue::Int(i64::MIN).to_wp_value(),
            i64::MIN.to_string()
        );
        assert_eq!(OptionValue::Str("--flag".into()).to_wp_value(), "--flag");
    }

    // ===== Profile name =====

    #[test]
    fn profile_name_rules() {
        for n in [
            "default",
            "a",
            "0",
            "qa-rocket_2",
            &format!("a{}", "b".repeat(31)),
        ] {
            assert!(validate_profile_name(n).is_ok(), "{n:?}");
        }
        let too_long = format!("a{}", "b".repeat(32));
        for n in [
            "",
            "-qa",
            "_qa",
            "Qa",
            "q a",
            "q.a",
            "qä",
            too_long.as_str(),
        ] {
            let err = validate_profile_name(n).unwrap_err();
            assert_eq!(err.field(), &SetupField::ProfileName, "{n:?}");
        }
    }

    // ===== Display =====

    #[test]
    fn errors_display_field_and_reason() {
        let err = SetupError::new(SetupField::Option("foo".into()), "bad");
        assert_eq!(err.to_string(), "options.foo: bad");
        assert_eq!(SetupField::AdminEmail.to_string(), "admin_email");
    }

    #[test]
    fn default_templates_use_the_placeholder() {
        assert!(DEFAULT_SETUP_TITLE.contains(SITE_PLACEHOLDER));
        assert!(DEFAULT_SETUP_ADMIN_EMAIL.contains(SITE_PLACEHOLDER));
    }

    // ===== Deserialization (config-file profiles) =====

    /// Parses `toml` as a single profile table.
    fn parse_profile(toml: &str) -> Result<SetupProfile, toml::de::Error> {
        toml::from_str(toml)
    }

    #[test]
    fn full_profile_deserializes_every_field() {
        let p = parse_profile(
            r#"
            title = "Rocket QA {site}"
            admin_user = "qa"
            admin_email = "qa@{site}"
            admin_password = "s3cret-pass"
            locale = "fr_FR"
            timezone = "Europe/Paris"
            permalink_structure = ""
            blog_public = true
            [options]
            date_format = "Y-m-d"
            posts_per_page = 20
            show_avatars = false
            "#,
        )
        .expect("valid profile");
        assert_eq!(p.title.as_deref(), Some("Rocket QA {site}"));
        assert_eq!(p.admin_user.as_deref(), Some("qa"));
        assert_eq!(p.admin_email.as_deref(), Some("qa@{site}"));
        assert_eq!(
            p.admin_password.as_ref().map(Secret::expose),
            Some("s3cret-pass")
        );
        assert_eq!(p.locale.as_deref(), Some("fr_FR"));
        assert_eq!(p.timezone.as_deref(), Some("Europe/Paris"));
        assert_eq!(p.permalink_structure.as_deref(), Some(""));
        assert_eq!(p.blog_public, Some(true));
        let expected = BTreeMap::from([
            ("date_format".to_string(), OptionValue::Str("Y-m-d".into())),
            ("posts_per_page".to_string(), OptionValue::Int(20)),
            ("show_avatars".to_string(), OptionValue::Bool(false)),
        ]);
        assert_eq!(p.options, expected);
    }

    #[test]
    fn empty_profile_deserializes_to_all_unset() {
        let p = parse_profile("").expect("empty profile");
        assert!(p.title.is_none() && p.admin_password.is_none() && p.blog_public.is_none());
        assert!(p.options.is_empty());
    }

    #[test]
    fn unknown_profile_field_is_rejected() {
        let err = parse_profile("admin_usr = \"qa\"").expect_err("typo");
        assert!(
            err.message().contains("unknown field `admin_usr`"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn wrong_field_types_are_rejected() {
        for toml in [
            "title = 5",
            "blog_public = \"yes\"",
            "locale = [\"fr_FR\"]",
            "options = \"x\"",
        ] {
            assert!(parse_profile(toml).is_err(), "{toml}");
        }
    }

    #[test]
    fn non_string_password_is_rejected_without_quoting_it() {
        for (toml, kind) in [
            ("admin_password = 98765432123", "integer"),
            ("admin_password = 98765432.123", "float"),
            ("admin_password = true", "boolean"),
            ("admin_password = [\"98765432123\"]", "array"),
            ("admin_password = 1987-06-05T04:03:02Z", "datetime"),
            ("admin_password = { x = \"98765432123\" }", "table"),
        ] {
            let msg = parse_profile(toml).expect_err(toml).message().to_string();
            assert_eq!(
                msg,
                format!("admin_password: expected a string, got {kind}")
            );
            for leak in ["98765432", "1987", "true"] {
                assert!(!msg.contains(leak), "{toml}: {msg}");
            }
        }
    }

    #[test]
    fn wrong_typed_values_are_reported_by_type_never_quoted() {
        const PW: &str = "Pw-like-Zq9-secret";
        let string_fields = [
            "title",
            "admin_user",
            "admin_email",
            "locale",
            "timezone",
            "permalink_structure",
        ];
        let mut cases: Vec<(String, String)> = Vec::new();
        for field in string_fields {
            cases.push((
                format!("{field} = [\"{PW}\"]"),
                "expected a string, got array".into(),
            ));
            cases.push((
                format!("{field} = {{ x = \"{PW}\" }}"),
                "expected a string, got table".into(),
            ));
        }
        cases.extend([
            (
                format!("blog_public = \"{PW}\""),
                "expected a boolean, got string".to_string(),
            ),
            (
                format!("blog_public = [\"{PW}\"]"),
                "expected a boolean, got array".to_string(),
            ),
            (
                format!("admin_password = [\"{PW}\"]"),
                "admin_password: expected a string, got array".to_string(),
            ),
            (
                format!("options = \"{PW}\""),
                "options must be a table, got string".to_string(),
            ),
            (
                format!("options = [\"{PW}\"]"),
                "options must be a table, got array".to_string(),
            ),
            (
                format!("[options]\nk = [\"{PW}\"]"),
                "options.k: array values are not supported; use a string, integer or boolean"
                    .to_string(),
            ),
            (
                format!("[options]\nk = {{ v = \"{PW}\" }}"),
                "options.k: table values are not supported; use a string, integer or boolean"
                    .to_string(),
            ),
        ]);
        for (toml, expected) in cases {
            let err = parse_profile(&toml).expect_err(&toml);
            assert_eq!(err.message(), expected, "{toml}");
            // `message()` only: toml's `Display` adds the source snippet,
            // which `setup_config` never prints.
            assert!(!err.message().contains(PW), "{toml}: {}", err.message());
        }
    }

    #[test]
    fn unsupported_option_values_are_rejected_with_a_clear_reason() {
        for (toml, reason) in [
            (
                "ratio = 1.5",
                "floats are not supported; quote the value as a string",
            ),
            (
                "when = 1979-05-27T07:32:00Z",
                "datetime values are not supported; use a string, integer or boolean",
            ),
            (
                "day = 1979-05-27",
                "datetime values are not supported; use a string, integer or boolean",
            ),
            (
                "list = [1, 2]",
                "array values are not supported; use a string, integer or boolean",
            ),
            (
                "nested = { a = 1 }",
                "table values are not supported; use a string, integer or boolean",
            ),
        ] {
            let err = parse_profile(&format!("[options]\n{toml}")).expect_err(toml);
            let name = toml.split(' ').next().expect("name");
            assert_eq!(err.message(), format!("options.{name}: {reason}"), "{toml}");
        }
    }

    #[test]
    fn option_value_from_kind_maps_scalars_and_names_other_types() {
        assert_eq!(
            OptionValue::from_kind(TomlKind::Str("a".into())),
            Ok(OptionValue::Str("a".into()))
        );
        assert_eq!(
            OptionValue::from_kind(TomlKind::Int(-7)),
            Ok(OptionValue::Int(-7))
        );
        assert_eq!(
            OptionValue::from_kind(TomlKind::Bool(true)),
            Ok(OptionValue::Bool(true))
        );
        assert_eq!(
            OptionValue::from_kind(TomlKind::Other(OUT_OF_RANGE_INTEGER)),
            Err("integers must fit in 64 bits; quote the value as a string".to_string())
        );
        for other in ["float", "array", "table", "datetime"] {
            assert!(
                OptionValue::from_kind(TomlKind::Other(other)).is_err(),
                "{other}"
            );
        }
    }

    #[test]
    fn option_error_escapes_control_characters_in_the_name() {
        let err = parse_profile("[options]\n\"a\\u001b[31m\" = 1.0").expect_err("float");
        assert!(!err.message().contains('\u{1b}'), "{:?}", err.message());
        assert!(
            err.message().starts_with("options.a\\u{1b}[31m: "),
            "{:?}",
            err.message()
        );
    }
}
