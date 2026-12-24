//! Whether the text of a `server` block has to do with a site (pure).
//!
//! It decides whose files an address serves, as an answer can be faked. So it must
//! not miss a block that looks into the site directory, nor count what is common in
//! blocks that do not: `return 301 https://$host$request_uri`, a cache key with
//! `$host`.

use crate::nginx::conf_scan::config_references_path;

/// What a `server` block has to do with a site, by its text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteTie {
    /// Nothing. Not seen: a symlink above the site, and a program behind
    /// `proxy_pass` or PHP that reads its files.
    #[default]
    None,
    /// It may look for files in the site directory: a path in it has the site's name,
    /// or a variable that may stand for it (`root /srv/$host`).
    MayServe,
    /// A `server_name` is the site, exactly.
    Names,
}

/// Variables that never hold the site's name, or a directory that the text does not
/// name, when the CA asks for a token.
const HARMLESS: [&str; 16] = [
    "args",
    "document_root",
    "document_uri",
    "fastcgi_path_info",
    "fastcgi_script_name",
    "https",
    "is_args",
    "query_string",
    "realpath_root",
    "remote_addr",
    "request_filename",
    "request_method",
    "request_uri",
    "scheme",
    "server_port",
    "uri",
];

/// What the directive `name` says: [`SiteTie::MayServe`] if it may make its block
/// look for files in the directory of `site`, else [`SiteTie::None`].
///
/// # Arguments
///
/// * `name` - The directive.
/// * `arguments` - Its arguments, without quotes.
/// * `site` - Validated site name.
pub(super) fn may_lead_to(name: &str, arguments: &[&str], site: &str) -> SiteTie {
    let any = |paths: &[&str], leads: &dyn Fn(&str) -> bool| paths.iter().any(|path| leads(path));
    let in_file = |path: &str| names_site(path, site) || has_unknown_variable(path);
    // Another URL is another request, and what follows the `?` is no path.
    let in_uri = |uri: &str| {
        let path = uri.split('?').next().unwrap_or_default();
        !is_absolute_url(uri) && (names_site(path, site) || has_unknown_variable(path))
    };
    // `$1` is from the regular expression next to it, so from the URI.
    let in_new_uri = |uri: &str| in_uri(&without_captures(uri));
    let is_path = |uri: &str| uri.starts_with('/') && !uri.starts_with("//");
    let leads = match (name, arguments) {
        ("root" | "alias", paths) => any(paths, &in_file),
        ("try_files" | "error_page", uris) => any(uris, &in_uri),
        ("rewrite", [_, uri, ..]) => in_new_uri(uri),
        // Else it is a text, or a variable, which is nearly always a URL.
        ("return", [code, uri]) if code.starts_with('3') && is_path(uri) => in_new_uri(uri),
        // The variable counts where a path has it.
        ("set", [_, value]) => !is_absolute_url(value) && names_site(value, site),
        _ => false,
    };
    if leads {
        SiteTie::MayServe
    } else {
        SiteTie::None
    }
}

/// Whether `path` is the site's name, or has it at the start of a level.
fn names_site(path: &str, site: &str) -> bool {
    path == site || config_references_path(path, &format!("/{site}"))
}

/// Whether Nginx answers `uri` with a redirect to another URL, in a `rewrite` too.
fn is_absolute_url(uri: &str) -> bool {
    ["http://", "https://", "$scheme", "${scheme}"]
        .iter()
        .any(|start| uri.starts_with(start))
}

/// Whether `text` has a variable that is not [`HARMLESS`] (nor one of the query, as
/// the CA sends none).
fn has_unknown_variable(text: &str) -> bool {
    text.split('$').skip(1).any(|rest| {
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let name = rest[..end.unwrap_or(rest.len())].to_ascii_lowercase();
        !(name.is_empty() || name.starts_with("arg_") || HARMLESS.contains(&name.as_str()))
    })
}

/// `text` without `$1` to `$9`.
fn without_captures(text: &str) -> String {
    ('1'..='9').fold(text.to_string(), |text, digit| {
        text.replace(&format!("${digit}"), "")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether this directive may lead to `a.test`.
    fn leads(directive: &str) -> bool {
        let words: Vec<_> = directive.split(' ').collect();
        may_lead_to(words[0], &words[1..], "a.test") == SiteTie::MayServe
    }

    #[test]
    fn a_path_with_the_site_or_an_unknown_variable_leads_there() {
        for directive in [
            "root /var/www/html/a.test",
            "root a.test",
            "root html/a.test/public",
            "alias /srv/${sub}/",
            "root /srv/$1",
            "root $DOCROOT",
            "root /srv/$server_name",
            "try_files $uri /a.test$uri =404",
            "try_files /$dir$uri =404",
            "rewrite ^(.*)$ /$http_host$1 last",
            "rewrite ^ /a.test$uri",
            "return 302 /a.test$request_uri",
            "return 301 /$host$request_uri",
            "error_page 404 =200 /$host$uri",
            "set $dir /var/www/html/a.test",
            "set $dir a.test",
        ] {
            assert!(leads(directive), "{directive}");
        }
    }

    #[test]
    fn redirects_texts_and_the_uri_lead_nowhere() {
        for directive in [
            "root /var/www/html",
            "root /var/www/html/a.test.old",
            "root /var/www/html/xa.test",
            "alias /srv$uri",
            "root $document_root",
            "try_files $uri ${uri}/ /index.php?$args&h=$host",
            "try_files $uri/index.html$is_args$arg_page @app",
            "rewrite ^ https://$host/ permanent",
            "rewrite ^ $scheme://a.test/a.test$request_uri",
            "rewrite ^/a.test/(.*)$ /$1 last",
            "return 301 https://$host$request_uri",
            "return 301 //$host$request_uri",
            "return 301 $target",
            "return 200 /$host",
            "return 404",
            "return https://$host/",
            "error_page 497 https://$host$request_uri",
            // Counts where a path has the variable.
            "set $cache_key $scheme$host$request_uri",
            "set $home https://a.test/a.test",
            "index a.test",
            "access_log /var/log/$host.log",
            "set",
        ] {
            assert!(!leads(directive), "{directive}");
        }
    }
}
