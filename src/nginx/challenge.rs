//! Where a site config looks for ACME HTTP-01 tokens (pure): recognises the
//! text e2sp writes, and replaces one version by the other.
//!
//! - **Old** (e2sp 0.1.x and early builds of 0.2.0): the port 80 block looks in
//!   the site directory only; the HTTPS block has no location for challenges.
//! - **New** (the current templates): both blocks look in
//!   [`crate::constants::ACME_CHALLENGE_ROOT`] first, then in the site directory.
//!
//! Only the exact text counts, once, with no other mention of `.well-known` in
//! the same block. Whatever else is found (edited, commented out, repeated, other
//! line ends) is [`crate::nginx::challenge::LocationText::Unknown`] and never
//! touched. Text that matches may still sit in the wrong place, so `nginx -t`
//! must follow every change.

use crate::constants::{ACME_CHALLENGE_ROOT, NGINX_HTTPS_CONFIG_MARKER};

/// Indentation of the directives in the port 80 block.
const HTTP_INDENT: &str = "   ";

/// Indentation of the directives in the HTTPS block.
const HTTPS_INDENT: &str = "    ";

/// The line of the HTTPS block before which the new text goes. The same in every
/// version of the template.
const HTTPS_ANCHOR: &str = "    # Your original locations\n";

/// In every location that serves challenges: also in one for the directory above
/// them, which the new, more specific location would take them from.
const CHALLENGE_WORD: &str = ".well-known";

/// Name of the location that serves challenges from the site directory.
const FALLBACK_NAME: &str = "@e2sp_site_challenge";

/// Which version of e2sp's text a block holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationText {
    /// Tokens are looked up in the site directory only.
    Old,
    /// Tokens are looked up in [`ACME_CHALLENGE_ROOT`], then in the site directory.
    New,
    /// Neither text, exactly and once: not e2sp's to change.
    Unknown,
}

/// The [`LocationText`] of every block in a site config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeLocations {
    /// Port 80 block: everything before the HTTPS marker.
    pub http: LocationText,
    /// HTTPS block: from its marker on. `None`: no marker, i.e. no block of
    /// e2sp's. That does **not** mean no HTTPS, as an admin may have written a
    /// block: ask [`crate::nginx::https_block::has_tls`].
    pub https: Option<LocationText>,
}

impl ChallengeLocations {
    /// Reads the state of `config`. Does not check that e2sp manages it.
    ///
    /// # Arguments
    ///
    /// * `config` - The site's nginx config.
    /// * `site_root` - The site directory as the config names it, no trailing `/`.
    pub fn of(config: &str, site_root: &str) -> Self {
        let (http, https) = split_blocks(config);
        Self {
            http: BlockTexts::http(site_root).state_in(http),
            https: https.map(|block| BlockTexts::https(site_root).state_in(block)),
        }
    }

    /// Whether both blocks of e2sp are there and look for tokens in
    /// [`ACME_CHALLENGE_ROOT`].
    pub fn are_current(self) -> bool {
        self.http == LocationText::New && self.https == Some(LocationText::New)
    }

    /// The state to migrate to: every old text becomes the new one. An HTTPS
    /// block that is unknown or not e2sp's stays as it is, and tokens in
    /// [`ACME_CHALLENGE_ROOT`] are not served there: a renewal that reaches it
    /// (through a redirect or a proxy) then fails. The caller must check that.
    ///
    /// # Returns
    ///
    /// `None` if the port 80 block is unknown: change nothing.
    pub fn migrated(self) -> Option<Self> {
        let to_new = |state| match state {
            LocationText::Unknown => LocationText::Unknown,
            LocationText::Old | LocationText::New => LocationText::New,
        };
        (self.http != LocationText::Unknown).then(|| Self {
            http: LocationText::New,
            https: self.https.map(to_new),
        })
    }
}

/// `config` with its challenge locations brought to the state `wanted`; nothing
/// else changes. To take a change back exactly, pass the
/// [`ChallengeLocations::of`] of the config before it.
///
/// # Arguments
///
/// * `config` - The site's nginx config.
/// * `site_root` - See [`ChallengeLocations::of`].
/// * `wanted` - The state to reach; an unknown block must be unknown in both.
///
/// # Returns
///
/// `None` if that is impossible: a block would have to become or stop being
/// [`LocationText::Unknown`], or to appear or disappear.
pub fn with_locations(config: &str, site_root: &str, wanted: ChallengeLocations) -> Option<String> {
    let (http, https) = split_blocks(config);
    let http = BlockTexts::http(site_root).set(http, wanted.http)?;
    match (https, wanted.https) {
        (None, None) => Some(http),
        (Some(block), Some(state)) => Some(http + &BlockTexts::https(site_root).set(block, state)?),
        _ => None,
    }
}

/// The lines a person must have in every `server` block of the site if e2sp
/// cannot change the config itself.
///
/// # Arguments
///
/// * `site_root` - See [`ChallengeLocations::of`].
pub fn lines_to_add(site_root: &str) -> String {
    new_text(HTTPS_INDENT, site_root)
}

/// The config up to its HTTPS marker, and from there on if it has one.
fn split_blocks(config: &str) -> (&str, Option<&str>) {
    match config.find(NGINX_HTTPS_CONFIG_MARKER) {
        Some(start) => (&config[..start], Some(&config[start..])),
        None => (config, None),
    }
}

/// The two versions of e2sp's text in one block.
struct BlockTexts {
    /// Text of [`LocationText::Old`].
    old: String,
    /// Text of [`LocationText::New`].
    new: String,
}

impl BlockTexts {
    /// The texts of the port 80 block.
    fn http(site_root: &str) -> Self {
        Self {
            old: old_text(HTTP_INDENT, site_root),
            new: new_text(HTTP_INDENT, site_root),
        }
    }

    /// The texts of the HTTPS block. The old one is only the anchor.
    fn https(site_root: &str) -> Self {
        Self {
            old: HTTPS_ANCHOR.to_string(),
            new: format!("{}\n{HTTPS_ANCHOR}", new_text(HTTPS_INDENT, site_root)),
        }
    }

    /// Which of the two texts `block` holds.
    fn state_in(&self, block: &str) -> LocationText {
        // The new HTTPS text contains the old one, so it is tried first.
        if split_at_only(block, &self.new).is_some() {
            LocationText::New
        } else if split_at_only(block, &self.old).is_some() {
            LocationText::Old
        } else {
            LocationText::Unknown
        }
    }

    /// `block` with its text replaced by that of `wanted`.
    ///
    /// # Returns
    ///
    /// `None` if exactly one of the current and the wanted state is unknown.
    fn set(&self, block: &str, wanted: LocationText) -> Option<String> {
        let current = self.state_in(block);
        if current == wanted {
            return Some(block.to_string());
        }
        let (before, after) = split_at_only(block, self.text(current)?)?;
        Some(format!("{before}{}{after}", self.text(wanted)?))
    }

    /// The text of `state`; none for the unknown one.
    fn text(&self, state: LocationText) -> Option<&str> {
        match state {
            LocationText::Old => Some(&self.old),
            LocationText::New => Some(&self.new),
            LocationText::Unknown => None,
        }
    }
}

/// What is before and after `text` in `block`.
///
/// # Returns
///
/// `None` unless `text` is there exactly once, from the start of a line, and the
/// rest of `block` neither mentions `.well-known`, not even in a comment, nor has
/// another [`HTTPS_ANCHOR`].
fn split_at_only<'a>(block: &'a str, text: &str) -> Option<(&'a str, &'a str)> {
    let (before, after) = block.split_once(text)?;
    let starts_line = before.is_empty() || before.ends_with('\n');
    let is_other = |rest: &str| {
        [CHALLENGE_WORD, FALLBACK_NAME, HTTPS_ANCHOR]
            .iter()
            .any(|word| rest.contains(word))
    };
    (starts_line && !is_other(before) && !is_other(after)).then_some((before, after))
}

/// The location of the old port 80 template.
fn old_text(indent: &str, site_root: &str) -> String {
    format!(
        "{indent}# Serve ACME challenges
{indent}location ^~ /.well-known/acme-challenge/ {{
{indent}    default_type \"text/plain\";
{indent}    root {site_root};
{indent}}}
"
    )
}

/// The two locations of the current templates (the tests compare them).
fn new_text(indent: &str, site_root: &str) -> String {
    format!(
        "{indent}# Serve ACME challenges
{indent}location ^~ /.well-known/acme-challenge/ {{
{indent}    default_type \"text/plain\";
{indent}    root {ACME_CHALLENGE_ROOT};
{indent}    try_files $uri {FALLBACK_NAME};
{indent}}}
{indent}# For a certificate registered with the site directory, and tools of the site itself
{indent}location {FALLBACK_NAME} {{
{indent}    default_type \"text/plain\";
{indent}    root {site_root};
{indent}}}
"
    )
}

#[cfg(test)]
mod tests {
    use super::LocationText::{New, Old, Unknown};
    use super::*;
    use crate::nginx::config::{NginxConfig, NginxProtocol};
    use crate::nginx::php_fpm::set_php_version;
    use crate::utils::php::PhpVersion;

    const ROOT: &str = "/var/www/html/example.com";

    /// The templates before the new text, as they were (in e2sp 0.1.x the PHP
    /// socket was the text `/var/run/php/php8.1-fpm.sock`).
    const LEGACY_HTTP: &str = include_str!("../../tests/support/legacy/http.conf.template");
    const LEGACY_HTTPS: &str = include_str!("../../tests/support/legacy/https.conf.template");

    fn locations(http: LocationText, https: Option<LocationText>) -> ChallengeLocations {
        ChallengeLocations { http, https }
    }

    /// The two halves of a config, as `spawn` and `update --ssl` join them.
    fn joined(http: &str, https: Option<&str>) -> String {
        https.map_or(http.to_string(), |https| format!("{http}\n{https}"))
    }

    /// A legacy template filled in, with the PHP socket of `php`.
    fn legacy(template: &str, php: &str) -> String {
        template
            .replace("!{{site_name}}!", "example.com")
            .replace("!{{site_path}}!", ROOT)
            .replace("!{{ssl_path}}!", "/etc/nginx/ssl/example.com")
            .replace(
                "!{{php_fpm_socket}}!",
                &format!("/var/run/php/php{php}-fpm.sock"),
            )
    }

    fn legacy_http() -> String {
        legacy(LEGACY_HTTP, "8.5")
    }

    fn legacy_https() -> String {
        legacy(LEGACY_HTTPS, "8.5")
    }

    fn legacy_both() -> String {
        joined(&legacy_http(), Some(&legacy_https()))
    }

    /// What this version of e2sp writes for the same site.
    fn current(protocol: NginxProtocol) -> String {
        NginxConfig::new(
            "example.com".into(),
            "/var/www/html".into(),
            "/etc/nginx/conf.d".into(),
            true,
        )
        .generate_config(protocol)
    }

    fn migrate(config: &str) -> String {
        let wanted = ChallengeLocations::of(config, ROOT).migrated().unwrap();
        with_locations(config, ROOT, wanted).unwrap()
    }

    #[test]
    fn migrating_a_legacy_config_gives_what_the_current_templates_give() {
        let http = current(NginxProtocol::Http);
        let https = current(NginxProtocol::Https);
        assert_eq!(migrate(&legacy_http()), http);
        assert_eq!(migrate(&legacy_both()), joined(&http, Some(&https)));
    }

    #[test]
    fn every_mix_of_blocks_is_recognised_and_goes_there_and_back() {
        let http = [
            (Old, legacy_http()),
            (New, current(NginxProtocol::Http)),
            (Unknown, "server { listen 80; }\n".to_string()),
        ];
        let https = [
            (None, None),
            (Some(Old), Some(legacy_https())),
            (Some(New), Some(current(NginxProtocol::Https))),
            (Some(Unknown), Some(NGINX_HTTPS_CONFIG_MARKER.to_string())),
        ];
        for (http_state, http) in &http {
            for (https_state, https) in &https {
                let config = joined(http, https.as_deref());
                let state = locations(*http_state, *https_state);
                let is_current = (http_state, https_state) == (&New, &Some(New));
                assert_eq!(state.are_current(), is_current, "{state:?}");
                assert_eq!(ChallengeLocations::of(&config, ROOT), state);
                assert_eq!(with_locations(&config, ROOT, state).as_ref(), Some(&config));
                let Some(wanted) = state.migrated() else {
                    assert_eq!(state.http, Unknown);
                    continue;
                };
                let migrated = with_locations(&config, ROOT, wanted).unwrap();
                assert_eq!(ChallengeLocations::of(&migrated, ROOT), wanted, "{state:?}");
                let back = with_locations(&migrated, ROOT, state);
                assert_eq!(back.as_ref(), Some(&config), "{state:?}");
            }
        }
    }

    #[test]
    fn migrated_keeps_an_unknown_https_block_but_refuses_an_unknown_http_block() {
        let migrated = |http, https| locations(http, https).migrated();
        assert_eq!(migrated(Old, None), Some(locations(New, None)));
        assert_eq!(migrated(Old, Some(Old)), Some(locations(New, Some(New))));
        assert_eq!(migrated(New, Some(Old)), Some(locations(New, Some(New))));
        assert_eq!(
            migrated(Old, Some(Unknown)),
            Some(locations(New, Some(Unknown)))
        );
        assert_eq!(migrated(Unknown, Some(Old)), None);
        assert_eq!(migrated(Unknown, None), None);
    }

    #[test]
    fn php_versions_and_other_edits_survive_both_ways() {
        let edited = format!(
            "# my note\n{}\n# end, no final newline",
            joined(
                &legacy(LEGACY_HTTP, "8.1")
                    .replace("listen 80;\n", "listen 80;\n   return 301 https://$host;\n"),
                Some(&legacy(LEGACY_HTTPS, "8.1").replace("500M", "1G"))
            )
        );
        let before = ChallengeLocations::of(&edited, ROOT);
        assert_eq!(before, locations(Old, Some(Old)));
        let migrated = migrate(&edited);
        // The PHP switch of the same run stays when the locations are taken back.
        let php = PhpVersion::parse("8.3").unwrap();
        let switched = set_php_version(&migrated, php).unwrap();
        assert_eq!(
            with_locations(&switched, ROOT, before),
            Some(set_php_version(&edited, php).unwrap())
        );
    }

    /// Asserts that `config` is `expected` and that no change of its unknown
    /// block is possible.
    fn assert_state(config: &str, expected: ChallengeLocations, case: &str) {
        assert_eq!(ChallengeLocations::of(config, ROOT), expected, "{case}");
        for state in [Old, New] {
            let wanted = match expected.http {
                Unknown => locations(state, expected.https),
                _ => locations(expected.http, Some(state)),
            };
            assert_eq!(with_locations(config, ROOT, wanted), None, "{case}");
        }
    }

    #[test]
    fn text_that_is_not_exactly_the_old_or_new_one_is_unknown() {
        for http in [legacy_http(), current(NginxProtocol::Http)] {
            let start = http.find("   # Serve ACME").unwrap();
            let end = http.find("   # WordPress front").unwrap();
            let lines = &http[start..end];
            let with = |new: &str| http.replacen(lines, new, 1);
            let commented: String = lines.lines().map(|l| format!("#{l}\n")).collect();
            let cases = [
                ("other root", http.replace(ROOT, "/srv/www")),
                (
                    "root of a longer name",
                    http.replace(ROOT, &format!("{ROOT}.old")),
                ),
                (
                    "other indentation",
                    http.replace("   location ^~", "  location ^~"),
                ),
                (
                    "extra directive",
                    with(&lines.replacen("{\n", "{\n       allow all;\n", 1)),
                ),
                (
                    "comment gone",
                    http.replace("   # Serve ACME challenges\n", ""),
                ),
                ("only the comment disabled", with(&format!("#{lines}"))),
                ("commented out", with(&commented)),
                ("a disabled copy", with(&format!("{lines}{commented}"))),
                ("twice", with(&format!("{lines}{lines}"))),
                (
                    "one more location",
                    with(&format!(
                        "{lines}   location = /.well-known/acme-challenge/x {{ return 200; }}\n"
                    )),
                ),
                (
                    "location for the directory above",
                    with(&format!(
                        "{lines}   location ^~ /.well-known/ {{ root /srv; }}\n"
                    )),
                ),
                (
                    "fallback name in use",
                    with(&format!("{lines}   location @e2sp_site_challenge {{ }}\n")),
                ),
                ("removed", with("")),
                ("CRLF", http.replace('\n', "\r\n")),
                ("empty", String::new()),
            ];
            for (case, config) in cases {
                assert_state(&config, locations(Unknown, None), case);
                let both = joined(&config, Some(&legacy_https()));
                assert_state(&both, locations(Unknown, Some(Old)), case);
            }
        }
    }

    #[test]
    fn an_https_block_that_is_not_exactly_the_old_or_new_one_is_unknown() {
        for https in [legacy_https(), current(NginxProtocol::Https)] {
            let commented: String = https.lines().map(|l| format!("# {l}\n")).collect();
            let cases = [
                ("anchor edited", https.replace("# Your original", "# My")),
                ("anchor twice", https.replace(HTTPS_ANCHOR, &HTTPS_ANCHOR.repeat(2))),
                ("commented out", commented),
                ("CRLF", https.replace('\n', "\r\n")),
                (
                    "own location",
                    https.replace("    ssl_protocols", "    location /.well-known/acme-challenge/ { root /srv; }\n    ssl_protocols"),
                ),
                (
                    "location for the directory above",
                    https.replace(
                        "    ssl_protocols",
                        "    location ^~ /.well-known/ { root /srv; }\n    ssl_protocols",
                    ),
                ),
                (
                    "regex location",
                    https.replace(
                        "    ssl_protocols",
                        "    location ~ ^/\\.well-known/ { root /srv; }\n    ssl_protocols",
                    ),
                ),
                (
                    "location in a server after the block",
                    format!("{https}\nserver {{ location /.well-known/acme-challenge/ {{ }} }}\n"),
                ),
            ];
            for (case, https) in cases {
                let config = joined(&legacy_http(), Some(&https));
                assert_state(&config, locations(Old, Some(Unknown)), case);
                let migrated = migrate(&config);
                assert_eq!(
                    migrated,
                    joined(&current(NginxProtocol::Http), Some(&https)),
                    "{case}"
                );
            }
        }
    }

    /// The usual rule against dotfiles spares `.well-known`: it can not take
    /// anything from the new location, nor lose anything to it.
    #[test]
    fn a_rule_that_denies_other_dotfiles_does_not_matter() {
        let deny = "    location ~ /\\.(?!well-known) { deny all; }\n";
        let https =
            legacy_https().replace("    ssl_protocols", &format!("{deny}    ssl_protocols"));
        let config = joined(&legacy_http(), Some(&https));
        assert!(config.contains(deny));
        assert_eq!(
            ChallengeLocations::of(&config, ROOT),
            locations(Old, Some(Old))
        );
    }

    #[test]
    fn an_https_block_that_is_not_e2sps_is_not_seen() {
        let own = "server { listen 443 ssl; root /var/www/html/example.com; }\n";
        let config = format!("{}\n{own}", legacy_http());
        assert_eq!(ChallengeLocations::of(&config, ROOT), locations(Old, None));
        assert!(crate::nginx::https_block::has_tls(&config));
    }

    #[test]
    fn a_block_can_neither_appear_nor_disappear() {
        let http = legacy_http();
        assert_eq!(with_locations(&http, ROOT, locations(New, Some(New))), None);
        assert_eq!(
            with_locations(&legacy_both(), ROOT, locations(New, None)),
            None
        );
    }

    #[test]
    fn a_block_to_become_unknown_is_refused() {
        let both = legacy_both();
        for wanted in [locations(Unknown, Some(Old)), locations(Old, Some(Unknown))] {
            assert_eq!(with_locations(&both, ROOT, wanted), None, "{wanted:?}");
        }
    }

    #[test]
    fn the_lines_for_a_person_are_those_of_the_https_template() {
        let lines = lines_to_add(ROOT);
        assert!(current(NginxProtocol::Https).contains(&lines));
        assert!(lines.contains("root /var/lib/e2sp/acme;"));
        assert!(lines.contains(&format!("root {ROOT};")));
    }
}
