//! Whether the text of a `server` block has to do with a site (pure).
//!
//! It decides whose files an address serves, as an answer can be faked. So it must
//! not miss a block that looks into the site directory, nor count what is common in
//! blocks that do not: `return 301 https://$host$request_uri`, a cache key with
//! `$host`, the files of a cache plugin (`try_files /cache/$http_host/$uri`) in the
//! directory of another site.

use std::path::Path;

use crate::nginx::conf_scan::config_references_path;

/// What a `server` block has to do with a site, by its text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum SiteTie {
    /// Nothing. Not seen: a symlink above the site, `..` in the value of a variable,
    /// and a program behind `proxy_pass` or PHP that reads its files.
    #[default]
    None,
    /// It may look for files in the site directory: a path in it has the site's name,
    /// or a variable that may stand for it (`root /var/www/html/$host`).
    MayServe,
    /// A `server_name` is the site, exactly.
    Names,
}

/// Where a `root` or an `alias` leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DirTie {
    /// Neither above the site directory nor into it.
    Elsewhere,
    /// Maybe above it: only a URI can lead on from there.
    MayHold,
    /// Maybe into it.
    MayServe,
}

/// Where a URI leads that Nginx looks up next, below a `root` or `alias`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum UriTie {
    /// Not into the site directory.
    #[default]
    Nowhere,
    /// Maybe into it, if the directory [may hold](DirTie::MayHold) that.
    BelowDir,
    /// Maybe into it, whatever the directory is.
    MayServe,
}

/// A site, as the paths of a config can lead to it.
#[derive(Debug, Default)]
pub(super) struct SitePath {
    /// Its name.
    pub(super) name: String,
    /// Its directory, with one `/` at the end.
    dir: String,
}

/// Variables that never hold the site's name, or a directory that the text does not
/// name, when the CA asks for a token.
const HARMLESS: [&str; 17] = [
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
    "status",
    "uri",
];

impl SitePath {
    /// # Arguments
    ///
    /// * `name` - Validated site name.
    /// * `site_root` - The site directory, absolute.
    pub(super) fn new(name: &str, site_root: &Path) -> Self {
        Self {
            name: name.to_string(),
            dir: with_slash(&site_root.to_string_lossy()),
        }
    }

    /// Where the `root` or `alias` `dir` leads. What follows a variable is unknown,
    /// so the text before the first one decides.
    pub(super) fn dir_tie(&self, dir: &str) -> DirTie {
        if names_site(dir, &self.name) {
            DirTie::MayServe
        } else if !self.is_on_the_way(dir) {
            DirTie::Elsewhere
        } else if has_unknown_variable(dir) {
            DirTie::MayServe
        } else {
            DirTie::MayHold
        }
    }

    /// Whether `dir` is above the site directory, equal to it or in it, or may be:
    /// also if it is relative or not normalized. Nginx puts the value of a variable
    /// right behind the text before it, so `/var/www/html/a$x` may be.
    fn is_on_the_way(&self, dir: &str) -> bool {
        let dir = with_slash(dir);
        let fixed = dir.split('$').next().unwrap_or_default();
        let is_plain = dir.starts_with('/') && !["..", "//", "/./"].iter().any(|s| dir.contains(s));
        !is_plain || self.dir.starts_with(fixed) || fixed.starts_with(&self.dir)
    }

    /// Where the URIs of the directive `name` lead, if it has any.
    ///
    /// # Arguments
    ///
    /// * `name` - The directive, neither `root` nor `alias`.
    /// * `arguments` - Its arguments, without quotes.
    pub(super) fn uri_tie(&self, name: &str, arguments: &[&str]) -> UriTie {
        let is_path = |uri: &str| uri.starts_with('/') && !uri.starts_with("//");
        match (name, arguments) {
            ("try_files" | "error_page", uris) => {
                let ties = uris.iter().map(|uri| self.tie_of_uri(uri));
                ties.max().unwrap_or_default()
            }
            // `$1` is from the regular expression next to it, so from the URI.
            ("rewrite", [_, uri, ..]) => self.tie_of_uri(&without_captures(uri)),
            // Else it is a text, or a variable, which is nearly always a URL.
            ("return", [code, uri]) if code.starts_with('3') && is_path(uri) => {
                self.tie_of_uri(&without_captures(uri))
            }
            // The variable counts where a path has it.
            ("set", [_, value]) if !is_absolute_url(value) && names_site(value, &self.name) => {
                UriTie::MayServe
            }
            _ => UriTie::Nowhere,
        }
    }

    /// Where `uri` leads. Another URL is another request, and what follows the `?` is
    /// no path.
    fn tie_of_uri(&self, uri: &str) -> UriTie {
        let path = uri.split('?').next().unwrap_or_default();
        if is_absolute_url(uri) {
            UriTie::Nowhere
        } else if names_site(path, &self.name) {
            UriTie::MayServe
        } else if !has_unknown_variable(path) {
            UriTie::Nowhere
        } else if path.contains("..") {
            UriTie::MayServe
        } else {
            UriTie::BelowDir
        }
    }
}

/// `dir` with exactly one `/` at the end.
fn with_slash(dir: &str) -> String {
    format!("{}/", dir.trim_end_matches('/'))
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

    /// `a.test`, where e2sp puts it.
    fn site() -> SitePath {
        SitePath::new("a.test", Path::new("/var/www/html/a.test"))
    }

    /// Whether this directive may lead to `a.test`, from `/var/www/html`.
    fn leads(directive: &str) -> bool {
        let words: Vec<_> = directive.split(' ').collect();
        match words[0] {
            "root" | "alias" => site().dir_tie(words[1]) == DirTie::MayServe,
            name => site().uri_tie(name, &words[1..]) > UriTie::Nowhere,
        }
    }

    #[test]
    fn a_path_with_the_site_or_an_unknown_variable_leads_there() {
        for directive in [
            "root /var/www/html/a.test",
            "root a.test",
            "root html/a.test/public",
            "alias /var/www/html/${sub}/",
            "root /var/www/html/$1",
            "root $DOCROOT",
            "root /var/www/$server_name",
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
            // Not on the way to the site.
            "root /srv/$server_name",
            "alias /srv/${sub}/",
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
            "error_page 404 /errors/$status.html",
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

    #[test]
    fn a_directory_counts_by_its_text_before_the_first_variable() {
        for (dirs, expected) in [
            (
                &[
                    "/var/www/html/$host",
                    "/var/www/html/a$x",
                    "/var/www/html/a.test$x",
                    "/var/www/html/a.test/$x",
                    "/var/www/ht$x",
                    "/$x",
                    "$x/html",
                    "/srv/a.test/$x",
                    "/var/www/html/a.test",
                    // Nobody has worked out where these lead.
                    "html/$x",
                    "/srv/../var/www/html/$x",
                    "/srv//$x",
                    "/srv/./$x",
                ][..],
                DirTie::MayServe,
            ),
            (
                &[
                    "/",
                    "/var/www",
                    "/var/www/html/",
                    "/var/www/html$uri",
                    "html",
                    "/srv/../var/www/html",
                    "/var/www//html",
                    "/var/www/html/.",
                ],
                DirTie::MayHold,
            ),
            (
                &[
                    "/var/www/html/b.test",
                    "/var/www/html/b.test$x",
                    "/var/www/html/a.test.old/$x",
                    "/var/www/html/a",
                    "/var/www/ht",
                    "/usr/share/phpmyadmin/$1",
                    "/home/$1/public_html$2",
                    "/srv$uri/$x",
                ],
                DirTie::Elsewhere,
            ),
        ] {
            for dir in dirs {
                assert_eq!(site().dir_tie(dir), expected, "{dir}");
            }
        }
        // The directory decides, not where e2sp puts sites.
        let elsewhere = SitePath::new("a.test", Path::new("/srv/sites/a.test/"));
        assert_eq!(elsewhere.dir_tie("/srv/$x"), DirTie::MayServe);
        assert_eq!(elsewhere.dir_tie("/srv/sites"), DirTie::MayHold);
        assert_eq!(elsewhere.dir_tie("/var/www/html/$x"), DirTie::Elsewhere);
    }

    #[test]
    fn a_uri_with_an_unknown_variable_counts_below_its_directory() {
        for (directive, expected) in [
            ("try_files $1$webp $uri =404", UriTie::BelowDir),
            ("rewrite .* $rocket_url last", UriTie::BelowDir),
            ("rewrite ^(/[^/]+)?(/wp-.*) $2 last", UriTie::Nowhere),
            ("error_page 404 /$lang/404.html", UriTie::BelowDir),
            ("return 302 /$lang$request_uri", UriTie::BelowDir),
            // The closest one of them.
            ("try_files /$x /a.test$uri /$y", UriTie::MayServe),
            // Leaves the directory.
            ("try_files /../$host$uri =404", UriTie::MayServe),
            ("try_files /../b.test$uri =404", UriTie::Nowhere),
        ] {
            let words: Vec<_> = directive.split(' ').collect();
            let tie = site().uri_tie(words[0], &words[1..]);
            assert_eq!(tie, expected, "{directive}");
        }
    }
}
