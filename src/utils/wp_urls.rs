//! Switches an installed WordPress from `http://` to `https://` URLs
//! (`siteurl` and `home`) once Nginx serves HTTPS: reads both values
//! ([`read_site_urls`](crate::utils::wp_urls::read_site_urls)), decides per
//! value ([`plan_urls`](crate::utils::wp_urls::plan_urls), pure), builds the
//! WP-CLI writes ([`switch_steps`](crate::utils::wp_urls::switch_steps),
//! pure) and compares what WordPress reports afterwards
//! ([`verdict`](crate::utils::wp_urls::verdict), pure).
//!
//! The values read are the *effective* ones (`get_option`, i.e. after the
//! `WP_HOME`/`WP_SITEURL` constants and plugin filters), because WP-CLI's exit
//! code proves nothing here: with `WP_HOME` defined, `wp option update home`
//! writes the row, prints `Success` and WordPress still serves the constant.
//!
//! Values come from the site's database, so they are untrusted: they travel
//! hex-encoded, a new value is built only from a strictly parsed URL on the
//! site's own host, it is written through stdin (never argv), and
//! [`display_url`](crate::utils::wp_urls::display_url) escapes them for
//! messages.

use std::fmt;

use crate::constants::WP_CLI_LOCAL_TIMEOUT;
use crate::utils::bounded_process::is_truncated;
use crate::utils::wp_cli::{RunStep, WpCliError, WpCliStep};
use crate::utils::wp_setup::{SetupStep, public_option_update};

/// Label of the step that reads both URLs.
const READ_URLS_LABEL: &str = "read the WordPress site URLs";

/// First field of the report line printed by [`READ_URLS_CODE`].
const REPORT_MARKER: &str = "E2SP-URLS";

/// PHP run by `wp eval` (constant: never contains user data). Prints
/// `E2SP-URLS:<multisite>` plus, for `siteurl` then `home`, `:<constant
/// defined>:<hex effective value>:<hex database row>`, on its own line, so
/// notices printed by the site's own code cannot corrupt it.
const READ_URLS_CODE: &str = "global $wpdb; \
     $hex = function ($v) { return bin2hex(is_string($v) ? $v : ''); }; \
     $row = function ($n) use ($wpdb, $hex) { return $hex($wpdb->get_var($wpdb->prepare( \
     \"SELECT option_value FROM $wpdb->options WHERE option_name = %s\", $n))); }; \
     echo PHP_EOL, implode(':', ['E2SP-URLS', (int) is_multisite(), \
     (int) defined('WP_SITEURL'), $hex(get_option('siteurl')), $row('siteurl'), \
     (int) defined('WP_HOME'), $hex(get_option('home')), $row('home')]), PHP_EOL;";

/// Port implied by `http://`, dropped from a switched URL.
const HTTP_PORT: &str = "80";

/// Punctuation allowed in the path of a URL that may be switched (RFC 3986
/// path characters); anything else makes the URL [`KeepReason::Unrecognised`].
const PATH_PUNCTUATION: &str = "-._~!$&'()*+,;=:@%/";

/// Longest URL shown in full by [`display_url`].
const MAX_DISPLAY_CHARS: usize = 200;

/// A WordPress option holding one of the site's URLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlOption {
    /// `siteurl`: where the WordPress core files are.
    SiteUrl,
    /// `home`: the address visitors use.
    Home,
}

impl UrlOption {
    /// Option name in `wp_options`.
    pub fn name(self) -> &'static str {
        match self {
            Self::SiteUrl => "siteurl",
            Self::Home => "home",
        }
    }

    /// `wp-config.php` constant that overrides the option.
    pub fn constant(self) -> &'static str {
        match self {
            Self::SiteUrl => "WP_SITEURL",
            Self::Home => "WP_HOME",
        }
    }
}

/// One URL as WordPress reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedUrl {
    /// The option it belongs to.
    pub option: UrlOption,
    /// Effective value (untrusted; empty if unset or not a string).
    pub value: String,
    /// The stored option (untrusted): differs from `value` when a constant or
    /// plugin overrides it.
    pub row: String,
    /// [`UrlOption::constant`] is defined, so the row is ignored.
    pub fixed_by_constant: bool,
}

/// Both site URLs of an installed WordPress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteUrls {
    /// The install is a multisite network (URLs also live in network tables).
    pub multisite: bool,
    /// `siteurl`.
    pub siteurl: ReportedUrl,
    /// `home`.
    pub home: ReportedUrl,
}

impl SiteUrls {
    /// The stored `siteurl` and `home` (untrusted).
    pub fn rows(&self) -> [String; 2] {
        [self.siteurl.row.clone(), self.home.row.clone()]
    }

    /// The reported value of `option`.
    pub fn get(&self, option: UrlOption) -> &ReportedUrl {
        match option {
            UrlOption::SiteUrl => &self.siteurl,
            UrlOption::Home => &self.home,
        }
    }
}

/// Why an `http://` (or unusable) URL is not switched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepReason {
    /// Its host is not the site's, the only one the certificate covers.
    OtherHost,
    /// It names a port other than 80, where e2sp serves no HTTPS.
    CustomPort,
    /// Not a plain `http://host[:port][/path]` URL.
    Unrecognised,
    /// Set by [`UrlOption::constant`]; `target` is the value it should have.
    Constant {
        /// The `https://` equivalent.
        target: String,
    },
}

impl fmt::Display for KeepReason {
    /// Short cause, completing "left unchanged: …".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OtherHost => "it points to another host",
            Self::CustomPort => "it uses a custom port, where Nginx serves no HTTPS",
            Self::Unrecognised => "it is not a plain http:// URL",
            Self::Constant { .. } => "a constant sets it",
        })
    }
}

/// What to do with one URL value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum UrlDecision {
    /// Already `https://` (any host): nothing to do.
    AlreadyHttps,
    /// Replace it with this `https://` URL.
    Switch(String),
    /// Leave it and tell the user.
    Keep(KeepReason),
}

/// One option to rewrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlChange {
    /// The option.
    pub option: UrlOption,
    /// Its current value: safe to print, it passed the strict URL parser.
    pub from: String,
    /// The `https://` value to store.
    pub to: String,
}

/// One URL left as it is although it is not `https://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptUrl {
    /// The option.
    pub option: UrlOption,
    /// Its value (untrusted: print through [`display_url`]).
    pub value: String,
    /// Why it is kept.
    pub reason: KeepReason,
    /// [`UrlOption::constant`] sets it, whatever the reason.
    pub fixed_by_constant: bool,
}

/// What switching a site to `https://` involves; both lists empty means every
/// URL is `https://` already.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlPlan {
    /// Options to rewrite, `siteurl` first.
    pub changes: Vec<UrlChange>,
    /// Options left alone, to report.
    pub kept: Vec<KeptUrl>,
    /// Both database rows as they were, to tell later whether a failed write
    /// changed any ([`SiteUrls::rows`]).
    pub rows: [String; 2],
}

/// Reads both site URLs with a single WordPress load.
///
/// # Arguments
///
/// * `runner` - WP-CLI runner of an *installed* site (WP-CLI refuses `eval`
///   otherwise).
///
/// # Errors
///
/// Any [`WpCliError`]; [`WpCliError::Unexpected`] when the report line is
/// missing or malformed.
pub fn read_site_urls(runner: &impl RunStep) -> Result<SiteUrls, WpCliError> {
    let step = WpCliStep {
        label: READ_URLS_LABEL.to_string(),
        args: vec!["eval".to_string(), READ_URLS_CODE.to_string()],
        stdin: None,
        timeout: WP_CLI_LOCAL_TIMEOUT,
    };
    let stdout = runner.run(&step)?;
    parse_report(&stdout).ok_or_else(|| WpCliError::Unexpected {
        label: READ_URLS_LABEL.to_string(),
        // The site's own output is untrusted and unbounded: not repeated.
        output: format!("no valid {REPORT_MARKER} line"),
    })
}

/// Parses the last [`REPORT_MARKER`] line of `stdout` (pure).
///
/// # Returns
///
/// `None` if there is no such line, any field is malformed, or `stdout` was
/// truncated (the real report comes last).
fn parse_report(stdout: &str) -> Option<SiteUrls> {
    if is_truncated(stdout) {
        return None;
    }
    let fields: Vec<&str> = stdout
        .lines()
        .map(|line| line.trim_end().split(':').collect::<Vec<_>>())
        .rfind(|fields| fields[0] == REPORT_MARKER)?;
    let [
        _,
        multisite,
        s_const,
        s_value,
        s_row,
        h_const,
        h_value,
        h_row,
    ] = fields[..]
    else {
        return None;
    };
    let reported = |option, constant, value, row| {
        Some(ReportedUrl {
            option,
            value: decode_hex(value)?,
            row: decode_hex(row)?,
            fixed_by_constant: parse_flag(constant)?,
        })
    };
    Some(SiteUrls {
        multisite: parse_flag(multisite)?,
        siteurl: reported(UrlOption::SiteUrl, s_const, s_value, s_row)?,
        home: reported(UrlOption::Home, h_const, h_value, h_row)?,
    })
}

/// Parses a PHP `(int) bool` field (pure): `0` or `1`, else `None`.
fn parse_flag(field: &str) -> Option<bool> {
    match field {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Decodes PHP `bin2hex` output to text (pure), invalid UTF-8 replaced.
///
/// # Returns
///
/// `None` for an odd length or a non-hex character.
fn decode_hex(hex: &str) -> Option<String> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // ASCII only (checked above), so slicing by bytes is safe.
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    bytes.map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Strips `prefix` from `value`, ignoring ASCII case (pure; URL schemes are
/// case-insensitive).
fn strip_scheme<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &value[prefix.len()..])
}

/// Decides what to do with one URL value (pure).
///
/// Only `http://<site>[:80][/path]` is switched: the path is kept byte for
/// byte (WordPress in a subdirectory) and the now wrong `:80` is dropped.
///
/// # Arguments
///
/// * `value` - Untrusted value reported by WordPress.
/// * `site` - Validated site name (the certificate's only host).
fn decide_url(value: &str, site: &str) -> UrlDecision {
    if strip_scheme(value, "https://").is_some() {
        return UrlDecision::AlreadyHttps;
    }
    let Some(rest) = strip_scheme(value, "http://") else {
        return UrlDecision::Keep(KeepReason::Unrecognised);
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    if authority.is_empty() || authority.contains('@') || !is_plain_path(path) {
        return UrlDecision::Keep(KeepReason::Unrecognised);
    }
    let (host, port) = authority.split_once(':').unwrap_or((authority, HTTP_PORT));
    if !host.eq_ignore_ascii_case(site) {
        return UrlDecision::Keep(KeepReason::OtherHost);
    }
    if port != HTTP_PORT {
        return UrlDecision::Keep(KeepReason::CustomPort);
    }
    UrlDecision::Switch(format!("https://{site}{path}"))
}

/// Whether `path` is empty or consists only of plain URL path characters
/// (pure): no query, fragment, spaces, control or non-ASCII characters.
fn is_plain_path(path: &str) -> bool {
    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || PATH_PUNCTUATION.contains(c))
}

/// Plans the switch of both URLs, each judged on its own (pure).
///
/// A value set by a constant is never rewritten in the database: WordPress
/// would ignore it (see the module docs).
///
/// # Arguments
///
/// * `urls` - From [`read_site_urls`] (not a multisite).
/// * `site` - Validated site name.
pub fn plan_urls(urls: &SiteUrls, site: &str) -> UrlPlan {
    let mut plan = UrlPlan {
        rows: urls.rows(),
        ..UrlPlan::default()
    };
    for url in [&urls.siteurl, &urls.home] {
        let reason = match decide_url(&url.value, site) {
            UrlDecision::AlreadyHttps => continue,
            UrlDecision::Switch(target) if url.fixed_by_constant => KeepReason::Constant { target },
            UrlDecision::Switch(to) => {
                plan.changes.push(UrlChange {
                    option: url.option,
                    from: url.value.clone(),
                    to,
                });
                continue;
            }
            UrlDecision::Keep(reason) => reason,
        };
        plan.kept.push(KeptUrl {
            option: url.option,
            value: url.value.clone(),
            reason,
            fixed_by_constant: url.fixed_by_constant,
        });
    }
    plan
}

/// The WP-CLI writes for `changes`, in order (pure): `option update <name>`
/// with the URL on stdin, so it can never be parsed as a flag.
pub fn switch_steps(changes: &[UrlChange]) -> Vec<SetupStep> {
    changes
        .iter()
        .map(|change| public_option_update(change.option.name(), &change.to))
        .collect()
}

/// What became of one change, judged by what WordPress reports afterwards:
/// WP-CLI's own verdict proves neither success (a constant or plugin may
/// override the row) nor failure (it also fails when the row already holds
/// the value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// WordPress uses the new URL.
    Switched,
    /// The row holds the new URL but WordPress uses another value: writing it
    /// again cannot help.
    Overridden,
    /// The row does not hold the new URL.
    NotStored,
}

/// Judges `change` (pure). A trailing slash is ignored (`get_option` strips
/// it).
///
/// # Arguments
///
/// * `change` - What was to be written.
/// * `after` - [`read_site_urls`] after the attempt.
pub fn verdict(change: &UrlChange, after: &SiteUrls) -> Verdict {
    let now = after.get(change.option);
    let is_target = |value: &str| value.trim_end_matches('/') == change.to.trim_end_matches('/');
    if is_target(&now.value) {
        Verdict::Switched
    } else if is_target(&now.row) {
        Verdict::Overridden
    } else {
        Verdict::NotStored
    }
}

/// An untrusted URL value made safe for the terminal (pure): control and
/// non-ASCII characters escaped, cut after [`MAX_DISPLAY_CHARS`].
pub fn display_url(value: &str) -> String {
    let mut shown: String = value
        .chars()
        .take(MAX_DISPLAY_CHARS)
        .flat_map(char::escape_default)
        .collect();
    if value.chars().nth(MAX_DISPLAY_CHARS).is_some() {
        shown.push_str("...");
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const SITE: &str = "example.com";

    use crate::utils::bounded_process::truncated;

    /// Lowercase hex, like PHP's `bin2hex`.
    fn hex(value: &str) -> String {
        value.bytes().map(|b| format!("{b:02x}")).collect()
    }

    /// Single-site URLs without constants.
    fn urls(siteurl: &str, home: &str) -> SiteUrls {
        let reported = |option, value: &str| ReportedUrl {
            option,
            value: value.to_string(),
            row: value.to_string(),
            fixed_by_constant: false,
        };
        SiteUrls {
            multisite: false,
            siteurl: reported(UrlOption::SiteUrl, siteurl),
            home: reported(UrlOption::Home, home),
        }
    }

    /// Runner answering every step with `stdout` and recording the steps.
    struct Fixed {
        /// Answer.
        stdout: String,
        /// Steps run.
        calls: RefCell<Vec<WpCliStep>>,
    }

    impl RunStep for Fixed {
        /// Records `step` and returns the fixed stdout.
        fn run(&self, step: &WpCliStep) -> Result<String, WpCliError> {
            self.calls.borrow_mut().push(step.clone());
            Ok(self.stdout.clone())
        }
    }

    // --- report ---------------------------------------------------------------

    #[test]
    fn read_site_urls_runs_constant_eval_and_parses() {
        let runner = Fixed {
            stdout: format!(
                "Notice: x\nE2SP-URLS:0:0:{0}:{0}:1:{1}:{2}\n",
                hex("http://example.com/wp"),
                hex("https://example.com"),
                hex("http://example.com")
            ),
            calls: RefCell::default(),
        };
        let mut want = urls("http://example.com/wp", "https://example.com");
        want.home.fixed_by_constant = true;
        want.home.row = "http://example.com".to_string();
        assert_eq!(read_site_urls(&runner), Ok(want));
        let calls = runner.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args, ["eval", READ_URLS_CODE]);
        assert_eq!(calls[0].stdin, None);
    }

    #[test]
    fn read_site_urls_never_repeats_the_sites_output() {
        let runner = Fixed {
            stdout: "\u{1b}[2Jgarbage".to_string(),
            calls: RefCell::default(),
        };
        let error = read_site_urls(&runner).expect_err("no report").to_string();
        assert!(!error.contains("garbage"), "{error}");
        assert!(error.contains(REPORT_MARKER), "{error}");
    }

    #[test]
    fn report_code_prints_the_parsed_marker() {
        assert!(READ_URLS_CODE.contains(&format!("'{REPORT_MARKER}'")));
    }

    #[test]
    fn parse_report_takes_the_last_line_and_reads_multisite() {
        let line =
            |multi: u8, url: &str| format!("E2SP-URLS:{multi}:0:{0}:{0}:0:{0}:{0}\r\n", hex(url));
        let text = format!("{}{}bye\n", line(0, "http://a"), line(1, "http://b"));
        let parsed = parse_report(&text).expect("report");
        assert!(parsed.multisite);
        assert_eq!(parsed.home.value, "http://b");
    }

    #[test]
    fn parse_report_rejects_malformed_lines() {
        assert!(parse_report("E2SP-URLS:0:0:61:61:0:61:61").is_some());
        for bad in [
            "",
            "E2SP-URLS",
            "E2SP-URLS:0:0:61:61:0:61",      // field missing
            "E2SP-URLS:0:0:61:61:0:61:61:0", // extra field
            "E2SP-URLS:2:0:61:61:0:61:61",   // bad flag
            "E2SP-URLS:0::61:61:0:61:61",    // empty flag
            "E2SP-URLS:0:0:6:61:0:61:61",    // odd length
            "E2SP-URLS:0:0:61:zz:0:61:61",   // not hex
            "E2SP-URLS:0:0:+1:61:0:61:61",   // sign accepted by from_str_radix
            "E2SP-URLS:0:0:é:61:0:61:61",    // multi-byte, even length
            "xE2SP-URLS:0:0:61:61:0:61:61",  // not at line start
            "E2SP-URLS2:0:0:61:61:0:61:61",  // other marker
        ] {
            assert_eq!(parse_report(bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_report_rejects_truncated_output() {
        let line = "E2SP-URLS:0:0:61:61:0:61:61\n";
        assert!(parse_report(line).is_some());
        assert_eq!(parse_report(&truncated(line)), None);
    }

    #[test]
    fn decode_hex_handles_empty_and_invalid_utf8() {
        assert_eq!(decode_hex(""), Some(String::new()));
        assert_eq!(decode_hex("ff41").as_deref(), Some("\u{fffd}A"));
    }

    // --- decision ---------------------------------------------------------------

    #[test]
    fn http_urls_of_the_site_are_switched_keeping_the_path() {
        for (value, want) in [
            ("http://example.com", "https://example.com"),
            ("http://example.com/", "https://example.com/"),
            ("http://example.com/wp", "https://example.com/wp"),
            (
                "http://example.com/a%20b/c_d~1",
                "https://example.com/a%20b/c_d~1",
            ),
            ("http://example.com:80", "https://example.com"),
            ("http://example.com:80/wp", "https://example.com/wp"),
            ("HTTP://Example.COM/Wp", "https://example.com/Wp"),
        ] {
            assert_eq!(
                decide_url(value, SITE),
                UrlDecision::Switch(want.to_string()),
                "{value}"
            );
        }
    }

    #[test]
    fn https_urls_are_left_alone_whatever_the_host() {
        for value in ["https://example.com", "HTTPS://other.test:8443/x"] {
            assert_eq!(
                decide_url(value, SITE),
                UrlDecision::AlreadyHttps,
                "{value}"
            );
        }
    }

    #[test]
    fn other_urls_are_kept_with_their_reason() {
        use KeepReason::*;
        for (value, reason) in [
            ("http://www.example.com", OtherHost),
            ("http://example.com.evil.test", OtherHost),
            ("http://example.com.", OtherHost),
            ("http://[::1]/", OtherHost),
            ("http://example.com:8080/wp", CustomPort),
            ("http://example.com:443", CustomPort),
            ("http://example.com:", CustomPort),
            ("http://example.com:80:80", CustomPort),
            ("", Unrecognised),
            ("http://", Unrecognised),
            ("http:///x", Unrecognised),
            ("//example.com", Unrecognised),
            ("example.com", Unrecognised),
            ("ftp://example.com", Unrecognised),
            ("--format=json", Unrecognised),
            (" http://example.com", Unrecognised),
            ("http://user@example.com", Unrecognised),
            ("http://other.test@example.com", Unrecognised),
            ("http://example.com?x=1", Unrecognised),
            ("http://example.com/#x", Unrecognised),
            ("http://example.com/a b", Unrecognised),
            ("http://example.com/\u{1b}[2J", Unrecognised),
            ("http://example.com/\nx", Unrecognised),
            ("http://example.com/caf\u{e9}", Unrecognised),
            ("htt\u{e9}://example.com", Unrecognised),
        ] {
            assert_eq!(
                decide_url(value, SITE),
                UrlDecision::Keep(reason),
                "{value:?}"
            );
        }
    }

    // --- plan ---------------------------------------------------------------------

    #[test]
    fn plan_switches_both_siteurl_first() {
        let plan = plan_urls(&urls("http://example.com/wp", "http://example.com"), SITE);
        let change = |option, from: &str, to: &str| UrlChange {
            option,
            from: from.to_string(),
            to: to.to_string(),
        };
        assert_eq!(
            plan.changes,
            [
                change(
                    UrlOption::SiteUrl,
                    "http://example.com/wp",
                    "https://example.com/wp"
                ),
                change(UrlOption::Home, "http://example.com", "https://example.com"),
            ]
        );
        assert!(plan.kept.is_empty());
    }

    #[test]
    fn plan_finishes_a_partial_switch_and_is_empty_when_done() {
        let partial = plan_urls(&urls("https://example.com", "http://example.com"), SITE);
        assert_eq!(partial.changes.len(), 1);
        assert_eq!(partial.changes[0].option, UrlOption::Home);
        let done = plan_urls(&urls("https://example.com", "https://example.com"), SITE);
        let rows = ["https://example.com"; 2].map(str::to_string);
        let nothing = UrlPlan::default();
        assert_eq!(done, UrlPlan { rows, ..nothing });
    }

    #[test]
    fn plan_never_writes_a_value_set_by_a_constant() {
        let mut fixed = urls("http://example.com", "http://example.com/x");
        fixed.home.fixed_by_constant = true;
        let plan = plan_urls(&fixed, SITE);
        assert_eq!(plan.changes.len(), 1);
        assert_eq!(plan.changes[0].option, UrlOption::SiteUrl);
        assert_eq!(
            plan.kept,
            [KeptUrl {
                option: UrlOption::Home,
                value: "http://example.com/x".to_string(),
                reason: KeepReason::Constant {
                    target: "https://example.com/x".to_string()
                },
                fixed_by_constant: true,
            }]
        );
        // An https constant needs nothing; another host is reported as such.
        fixed.home.value = "https://example.com".to_string();
        assert!(plan_urls(&fixed, SITE).kept.is_empty());
        fixed.home.value = "http://other.test".to_string();
        let kept = &plan_urls(&fixed, SITE).kept[0];
        assert_eq!(kept.reason, KeepReason::OtherHost);
        assert!(kept.fixed_by_constant);
        // `'http://' . $_SERVER['HTTP_HOST']` under WP-CLI.
        fixed.home.value = "http:".to_string();
        let kept = &plan_urls(&fixed, SITE).kept[0];
        assert_eq!(kept.reason, KeepReason::Unrecognised);
        assert!(kept.fixed_by_constant);
    }

    #[test]
    fn switch_steps_put_the_url_on_stdin_only() {
        let plan = plan_urls(&urls("http://example.com", "http://example.com"), SITE);
        let steps = switch_steps(&plan.changes);
        let shape: Vec<_> = steps
            .iter()
            .map(|s| (s.cli.args.join(" "), s.cli.stdin.as_deref()))
            .collect();
        assert_eq!(
            shape,
            [
                (
                    "option update siteurl".to_string(),
                    Some("https://example.com")
                ),
                (
                    "option update home".to_string(),
                    Some("https://example.com")
                ),
            ]
        );
        assert!(steps.iter().all(|s| !s.stdin_secret));
    }

    #[test]
    fn verdict_trusts_the_effective_value_then_the_row() {
        let changes = plan_urls(&urls("http://example.com", "http://example.com/x"), SITE).changes;
        let home = &changes[1];
        let mut after = urls("http://example.com", "https://example.com/x/");
        assert_eq!(verdict(home, &after), Verdict::Switched);
        after.home.value = "http://example.com/x".to_string();
        assert_eq!(verdict(home, &after), Verdict::Overridden);
        after.home.row = "http://example.com/x".to_string();
        assert_eq!(verdict(home, &after), Verdict::NotStored);
        // Effective by a filter although the row was not written.
        after.home.value = "https://example.com/x".to_string();
        assert_eq!(verdict(home, &after), Verdict::Switched);
        assert_eq!(verdict(&changes[0], &after), Verdict::NotStored);
    }

    // --- text ---------------------------------------------------------------------

    #[test]
    fn option_and_constant_names() {
        assert_eq!(UrlOption::SiteUrl.name(), "siteurl");
        assert_eq!(UrlOption::Home.name(), "home");
        assert_eq!(UrlOption::SiteUrl.constant(), "WP_SITEURL");
        assert_eq!(UrlOption::Home.constant(), "WP_HOME");
    }

    #[test]
    fn keep_reasons_are_distinct_and_never_empty() {
        let mut texts = [
            KeepReason::OtherHost,
            KeepReason::CustomPort,
            KeepReason::Unrecognised,
            KeepReason::Constant {
                target: String::new(),
            },
        ]
        .map(|r| r.to_string())
        .to_vec();
        texts.sort();
        texts.dedup();
        assert_eq!(texts.len(), 4);
        assert!(texts.iter().all(|t| !t.is_empty()));
    }

    #[test]
    fn display_url_escapes_and_truncates() {
        assert_eq!(display_url("http://a/b"), "http://a/b");
        assert_eq!(
            display_url("a\u{1b}[2J\n\u{202e}"),
            "a\\u{1b}[2J\\n\\u{202e}"
        );
        assert_eq!(display_url(&"x".repeat(200)), "x".repeat(200));
        assert_eq!(display_url(&"x".repeat(201)), "x".repeat(200) + "...");
    }
}
