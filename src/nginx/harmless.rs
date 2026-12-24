//! Which directives next to e2sp's locations for ACME challenges certainly do not
//! change what these answer (pure). For [`crate::nginx::challenge_proof`].
//!
//! A location inherits what its `server` block, or the file around that, says and it
//! does not say itself: a `deny`, a password, a limit. Before a move, another location
//! may have answered the CA and lifted that for itself (`allow all;` in `location /`).
//! So this is a list of what is known to do no harm, from the documentation of nginx's
//! modules. **Whatever is not in it counts as harmful**, also a directive that is
//! only not known here.
//!
//! In the list because it cannot matter, not because it does nothing:
//! - `root`, `index`, `try_files`: e2sp's locations have their own `root` and
//!   `try_files`; the latter is not inherited anyway.
//! - `default_type`, `types`, `charset`, `gzip`: a token has no file extension, is
//!   ASCII, and the CA ignores its type.
//! - `error_page`: nothing goes wrong where the token is served. What an `if` returns is
//!   another matter, see [`crate::nginx::challenge_proof`].
//! - `proxy_…`, `fastcgi_…`: without a `…_pass`, which only a location can have, they do
//!   nothing.
//!
//! Left out on purpose: `deny`, `satisfy`, `auth_…`, `limit_…`, `ssl_verify_client`,
//! `ssl_reject_handshake` (they refuse requests); `sub_filter` and what else changes the
//! content; `disable_symlinks`, `open_file_cache` (they change how files are found).

use crate::nginx::includes::Directive;

/// Harmless with any arguments, in a `server` block and at the top of its file.
const HARMLESS: &[&str] = &[
    // Which requests the block gets. That is the same for every location.
    "listen",
    "server_name",
    "http2",
    // Files.
    "root",
    "index",
    "try_files",
    "autoindex",
    "sendfile",
    "tcp_nopush",
    "tcp_nodelay",
    // Logs.
    "access_log",
    "error_log",
    "log_not_found",
    "log_subrequest",
    "rewrite_log",
    "uninitialized_variable_warn",
    // What the answer looks like.
    "charset",
    "default_type",
    "error_page",
    "etag",
    "expires",
    "gzip",
    "gzip_buffers",
    "gzip_comp_level",
    "gzip_disable",
    "gzip_http_version",
    "gzip_min_length",
    "gzip_proxied",
    "gzip_static",
    "gzip_types",
    "gzip_vary",
    "server_tokens",
    "types",
    "types_hash_bucket_size",
    "types_hash_max_size",
    // Redirects that nginx makes itself, for directories.
    "absolute_redirect",
    "port_in_redirect",
    "server_name_in_redirect",
    // Requests and connections: the CA sends a short GET without a body.
    "client_body_buffer_size",
    "client_body_timeout",
    "client_header_buffer_size",
    "client_header_timeout",
    "client_max_body_size",
    "keepalive_requests",
    "keepalive_time",
    "keepalive_timeout",
    "large_client_header_buffers",
    "send_timeout",
    "underscores_in_headers",
    // The client's address, which only what is not in this list looks at.
    "real_ip_header",
    "real_ip_recursive",
    "set_real_ip_from",
    // Others.
    "allow",
    "break",
    "resolver",
    "resolver_timeout",
    // TLS: over before there is a location. Without `ssl_verify_client`, no
    // certificate of the client is asked for.
    "ssl_buffer_size",
    "ssl_certificate",
    "ssl_certificate_key",
    "ssl_ciphers",
    "ssl_client_certificate",
    "ssl_conf_command",
    "ssl_dhparam",
    "ssl_early_data",
    "ssl_ecdh_curve",
    "ssl_prefer_server_ciphers",
    "ssl_protocols",
    "ssl_session_cache",
    "ssl_session_tickets",
    "ssl_session_timeout",
    "ssl_stapling",
    "ssl_stapling_verify",
    "ssl_trusted_certificate",
];

/// The same for all that begins like this.
const HARMLESS_PREFIXES: [&str; 2] = ["proxy_", "fastcgi_"];

/// Harmless at the top of a file, the only place where nginx knows them: they define
/// what others use by name, or the size of a table.
const HARMLESS_DEFINITIONS: &[&str] = &[
    "geo",
    "limit_conn_zone",
    "limit_req_zone",
    "log_format",
    "map",
    "map_hash_bucket_size",
    "map_hash_max_size",
    "server_names_hash_bucket_size",
    "server_names_hash_max_size",
    "split_clients",
    "upstream",
];

/// Who gets an answer: these, and all that begins with `auth_`, work together.
const ACCESS: [&str; 3] = ["allow", "deny", "satisfy"];

/// Headers that say where the answer ends or how it is packed: a second one of these
/// makes the token unreadable. In lower case.
const FRAMING_HEADERS: [&str; 6] = [
    "connection",
    "content-encoding",
    "content-length",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Variables with the same value wherever the token is: they come from the request, the
/// connection or the block alone, not from the file system. Not so `$document_root`,
/// `$realpath_root` and `$request_filename`, nor one that somebody has defined.
const PREDICTABLE: &[&str] = &[
    "args",
    "content_length",
    "content_type",
    "document_uri",
    "host",
    "https",
    "is_args",
    "query_string",
    "remote_addr",
    "request_method",
    "request_uri",
    "scheme",
    "server_addr",
    "server_name",
    "server_port",
    "server_protocol",
    "ssl_protocol",
    "uri",
];

/// The same for all that begins like this: an argument, a cookie, a header.
const PREDICTABLE_PREFIXES: [&str; 3] = ["arg_", "cookie_", "http_"];

/// Whether a directive at the top of a site config, not a `server` block, is harmless.
pub(super) fn is_harmless_around_servers(directive: &Directive) -> bool {
    let name = directive.words.first();
    is_harmless(directive) || name.is_some_and(|name| HARMLESS_DEFINITIONS.contains(&name.as_str()))
}

/// Whether a directive in a `server` block is harmless. `location`, `if`, `rewrite` and
/// `return` never are: they need a closer look.
pub(super) fn is_harmless(directive: &Directive) -> bool {
    let words: Vec<&str> = directive.words.iter().map(String::as_str).collect();
    match words[..] {
        ["add_header", header, ref rest @ ..] => is_harmless_header(header, rest),
        // The value of a variable can be anything.
        ["charset", ref charset @ ..] => !charset.iter().any(|word| word.contains('$')),
        ["set", variable, value] => is_harmless_set(variable, value),
        [name, ..] => {
            HARMLESS.contains(&name) || HARMLESS_PREFIXES.iter().any(|p| name.starts_with(p))
        }
        [] => false,
    }
}

/// Whether an own header leaves the rest of the answer as it is. A line break in the value
/// can end all headers, so that the CA takes the others for the token.
///
/// # Arguments
///
/// * `name` - Its name.
/// * `rest` - The value, maybe `always`.
fn is_harmless_header(name: &str, rest: &[&str]) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let has_line_break = |word: &&str| word.contains(['\n', '\r']);
    !name.is_empty()
        && name.chars().all(is_plain)
        && !FRAMING_HEADERS.contains(&name.to_ascii_lowercase().as_str())
        && !rest.iter().any(has_line_break)
}

/// Whether the `rule` for a whole block may be another one inside of `location`, a block of
/// it: that has a directive of the same name, or both are about who gets access.
pub(super) fn is_lifted_in(location: &Directive, rule: &Directive) -> bool {
    let name = |directive: &Directive| directive.words.first().cloned();
    let is_access = |directive: &Directive| {
        name(directive).is_some_and(|name| ACCESS.contains(&&*name) || name.starts_with("auth_"))
    };
    let lifts = |inner: &Directive| {
        let is_same = name(inner) == name(rule) || (is_access(inner) && is_access(rule));
        is_same || is_lifted_in(inner, rule)
    };
    location.block.iter().flatten().any(lifts)
}

/// Whether `set $variable value` neither changes what a predictable variable says nor the
/// speed of the answer, and has the same result wherever the token is.
fn is_harmless_set(variable: &str, value: &str) -> bool {
    let is_special = |name| name == "limit_rate" || is_predictable(name);
    !variables(variable).any(is_special) && variables(value).all(is_predictable)
}

/// Whether the condition of an `if` has the same result wherever the token is. Never if
/// it is a test for a file (`-f`, `!-e`, …), or not understood.
///
/// # Arguments
///
/// * `condition` - The words after `if`, with the parentheses.
pub(super) fn is_predictable_condition(condition: &[String]) -> bool {
    let text = condition.join(" ");
    text.trim_start_matches(['(', ' ']).starts_with('$') && variables(&text).all(is_predictable)
}

/// Whether the variable `name` is known to be one of [`PREDICTABLE`].
fn is_predictable(name: &str) -> bool {
    PREDICTABLE.contains(&name) || PREDICTABLE_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// The names of the variables in `text`. The `$` at the end of a regular expression is
/// none; `$1` is one.
fn variables(text: &str) -> impl Iterator<Item = &str> {
    let is_other = |c: char| !(c.is_ascii_alphanumeric() || c == '_');
    text.split('$')
        .skip(1)
        .map(move |rest| {
            let rest = rest.strip_prefix('{').unwrap_or(rest);
            &rest[..rest.find(is_other).unwrap_or(rest.len())]
        })
        .filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nginx::includes::parse;
    use std::collections::BTreeSet;

    /// What the real nginx is tried with (`harmless_lines_let_the_ca_through_as_root` in
    /// `tests/migrate_acme.rs`).
    const IN_SERVER: &str = include_str!("../../tests/support/harmless/server.conf");
    const AROUND: &str = include_str!("../../tests/support/harmless/around.conf");

    /// The names of the directives in a file.
    fn names(directives: &[Directive]) -> BTreeSet<&str> {
        directives.iter().map(|d| d.words[0].as_str()).collect()
    }

    /// Whether the only directive in `text` is harmless in a `server` block.
    fn is_harmless_line(text: &str) -> bool {
        let parsed = parse(text);
        assert_eq!(parsed.len(), 1, "{text}");
        is_harmless(&parsed[0])
    }

    /// Nothing is in the lists that the real nginx is not tried with.
    #[test]
    fn everything_in_the_lists_is_tried_with_nginx() {
        let filled_in = IN_SERVER.replace("!{{", "").replace("}}!", "");
        let (in_server, around) = (parse(&filled_in), parse(AROUND));
        for directive in &in_server {
            assert!(is_harmless(directive), "{directive:?}");
            assert!(is_harmless_around_servers(directive), "{directive:?}");
        }
        for directive in &around {
            assert!(is_harmless_around_servers(directive), "{directive:?}");
            assert!(!is_harmless(directive), "{directive:?}");
        }
        for (listed, tried) in [
            (HARMLESS, names(&in_server)),
            (HARMLESS_DEFINITIONS, names(&around)),
        ] {
            let missing: Vec<_> = listed
                .iter()
                .filter(|name| !tried.contains(*name))
                .collect();
            assert_eq!(missing, Vec::<&&str>::new());
        }
    }

    #[test]
    fn what_refuses_or_changes_an_answer_is_not_harmless() {
        for line in [
            "deny all;",
            "deny 10.0.0.1;",
            "satisfy any;",
            "auth_basic QA;",
            "auth_basic_user_file /x;",
            "auth_request /x;",
            "auth_delay 10s;",
            "limit_req zone=x;",
            "limit_conn x 1;",
            "limit_rate 1;",
            "ssl_verify_client on;",
            "ssl_reject_handshake on;",
            "sub_filter a b;",
            "ssi on;",
            "add_before_body /x;",
            "add_trailer X y;",
            "mirror /x;",
            "disable_symlinks on;",
            "open_file_cache max=9;",
            "merge_slashes off;",
            "internal;",
            "alias /x;",
            "recursive_error_pages on;",
            // Of other modules, or of a later nginx.
            "modsecurity on;",
            "brotli on;",
            "somethingnew;",
            "Root /x;",
            // They need a closer look.
            "location / { }",
            "if ($uri) { }",
            "return 404;",
            "rewrite ^ /x;",
            "server { }",
            "{ }",
        ] {
            assert!(!is_harmless_line(line), "{line}");
        }
        assert!(!is_harmless_around_servers(&parse("http { }")[0]));
        assert!(!is_harmless_around_servers(&parse("{ }")[0]));
    }

    #[test]
    fn a_location_lifts_a_rule_with_one_of_the_same_kind() {
        for (rule, inner, is_lifted) in [
            ("deny all;", "allow all;", true),
            ("deny all;", "satisfy any;", true),
            ("auth_basic x;", "auth_basic off;", true),
            ("auth_basic x;", "allow all;", true),
            ("limit_req zone=x;", "limit_req zone=y;", true),
            (
                "limit_req zone=x;",
                "location /x { limit_req zone=y; }",
                true,
            ),
            ("limit_req zone=x;", "limit_conn x 1;", false),
            ("deny all;", "root /x;", false),
            ("deny all;", "", false),
        ] {
            let location = &parse(&format!("location / {{ {inner} }}"))[0];
            assert_eq!(
                is_lifted_in(location, &parse(rule)[0]),
                is_lifted,
                "{rule} {inner}"
            );
        }
    }

    #[test]
    fn a_header_may_not_say_where_the_answer_ends() {
        for header in [
            "Content-Length",
            "transfer-encoding",
            "CONTENT-ENCODING",
            "Connection",
            "Trailer",
            "upgrade",
            "''",
            "X-A:",
            "'X A'",
            "$x",
        ] {
            assert!(!is_harmless_line(&format!("add_header {header} 3;")));
        }
        for header in ["X-Frame-Options", "Content-Security-Policy", "Link", "x_1"] {
            assert!(is_harmless_line(&format!("add_header {header} 3 always;")));
        }
        assert!(!is_harmless_line("add_header;"));
    }

    /// Seen with the real nginx: with the closing quote in the first column the CA gets a
    /// broken answer.
    #[test]
    fn a_header_may_not_have_a_line_break() {
        for value in [
            "\"default-src 'self';\n  img-src *;\n\" always",
            "\"a\n  b\"",
            "'a\rb'",
            // nginx reads these as line breaks.
            "\"a\\nb\"",
            "a\\rb",
        ] {
            let line = format!("add_header Content-Security-Policy {value};");
            assert!(!is_harmless_line(&line), "{line}");
        }
        let one = "add_header Content-Security-Policy \"default-src 'self'; img-src *;\" always;";
        assert!(is_harmless_line(one));
    }

    #[test]
    fn a_charset_may_not_be_a_variable() {
        for (line, expected) in [
            ("charset utf-8;", true),
            ("charset off;", true),
            ("charset $http_x;", false),
            ("charset \"$charset\";", false),
        ] {
            assert_eq!(is_harmless_line(line), expected, "{line}");
        }
    }

    #[test]
    fn a_variable_may_only_get_what_is_the_same_wherever_the_token_is() {
        for line in [
            "set $skip 0;",
            "set $x '';",
            "set $x \"$host-${request_uri}a$http_x_y\";",
        ] {
            assert!(is_harmless_line(line), "{line}");
        }
        for line in [
            "set $x $request_filename;",
            "set $x a$document_root;",
            "set $x ${realpath_root};",
            "set $x $mine;",
            "set $x $1;",
            // These mean something to nginx or to an `if`.
            "set $limit_rate 1;",
            "set $args x;",
            "set $http_x x;",
            "set $x;",
        ] {
            assert!(!is_harmless_line(line), "{line}");
        }
    }

    #[test]
    fn a_condition_about_the_file_system_is_not_predictable() {
        let is_predictable = |condition: &str| {
            let parsed = parse(&format!("if {condition} {{ }}"));
            is_predictable_condition(&parsed[0].words[1..])
        };
        for condition in [
            "($scheme = http)",
            "( $request_method !~ ^(GET|HEAD)$ )",
            "($http_user_agent ~* \"bad bot|worse$\")",
            "($args)",
            "($host = $server_name)",
        ] {
            assert!(is_predictable(condition), "{condition}");
        }
        for condition in [
            "(-f $request_filename)",
            "(!-e $request_filename)",
            "( !-d /var/www/x )",
            "(-f $uri)",
            "(\"-x\" $uri)",
            "($request_filename ~ x)",
            "($uri = $document_root)",
            "($realpath_root)",
            "($fastcgi_script_name)",
            "($mine)",
            "()",
            "",
        ] {
            assert!(!is_predictable(condition), "{condition}");
        }
    }
}
