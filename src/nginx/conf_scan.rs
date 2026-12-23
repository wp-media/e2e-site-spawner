//! Cross-site checks over every config in the Nginx `conf.d` directory.
//!
//! A site's own files ([`crate::nginx::managed`]) are not enough to decide
//! what `delete` / `spawn` may touch: another site can map to the same
//! database (`create_db_name` folds `.` and `-` to `_`, so `a-b.x` and `a.b.x`
//! share `wp_a_b_x`), and a site created before names were lowercased can
//! differ only in letter case, and another config (anything nginx loads,
//! see [`crate::nginx::conf_scan::dump_files_referencing`], or a
//! deactivated one) can use a site's directories.
//! [`crate::nginx::conf_scan::config_site_names`],
//! [`crate::nginx::conf_scan::configs_referencing`] and
//! [`crate::nginx::conf_scan::is_static_managed_site`] read the disk, and
//! [`crate::nginx::conf_scan::config_uses_dir`] (so also `dump_files_referencing`)
//! looks up symlinks; the other functions are pure.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use crate::constants::{NGINX_CONF_D_PATH, SITES_PATH};
use crate::nginx::https_block::words;
use crate::nginx::managed::{DeleteDecision, SiteConfigs, delete_decision};
use crate::nginx::path_entry::{entry_of, passes};
use crate::utils::db::create_db_name;

/// Config file suffixes, longest first so `.conf.deactivated` wins.
const CONFIG_SUFFIXES: [&str; 2] = [".conf.deactivated", ".conf"];

/// The site name a config file name stands for (`x.conf` and
/// `x.conf.deactivated` → `x`), or `None` for other files.
///
/// # Arguments
///
/// * `file_name` - A file name (no directory).
pub fn site_name_of_config(file_name: &str) -> Option<&str> {
    CONFIG_SUFFIXES
        .iter()
        .find_map(|suffix| file_name.strip_suffix(suffix))
        .filter(|name| !name.is_empty())
}

/// Sorted, deduplicated site names of every config in `conf_dir`, active or
/// deactivated, managed or not, symlinks included (directories skipped).
///
/// # Arguments
///
/// * `conf_dir` - The Nginx `conf.d` directory.
///
/// # Errors
///
/// The directory or an entry could not be read (callers fail closed).
pub fn config_site_names(conf_dir: &str) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(conf_dir).map_err(|e| format!("cannot read '{conf_dir}': {e}"))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read '{conf_dir}': {e}"))?;
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let file_name = entry.file_name();
        if let Some(name) = file_name.to_str().and_then(site_name_of_config) {
            names.push(name.to_string());
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Other configured sites whose name equals `site_name` ignoring ASCII case
/// (legacy sites created before names were lowercased).
///
/// # Arguments
///
/// * `site_name` - The (lowercase) site.
/// * `configured` - From [`config_site_names`].
pub fn case_variants(site_name: &str, configured: &[String]) -> Vec<String> {
    configured
        .iter()
        .filter(|name| name.as_str() != site_name && name.eq_ignore_ascii_case(site_name))
        .cloned()
        .collect()
}

/// Other configured sites whose database name equals `site_name`'s.
///
/// # Arguments
///
/// * `site_name` - The site.
/// * `configured` - From [`config_site_names`].
pub fn sites_sharing_db(site_name: &str, configured: &[String]) -> Vec<String> {
    let db_name = create_db_name(site_name);
    configured
        .iter()
        .filter(|name| name.as_str() != site_name && create_db_name(name) == db_name)
        .cloned()
        .collect()
}

/// What `delete` may do with a site's database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbDrop {
    /// No other configured site maps to it: drop it.
    Drop,
    /// These other configured sites map to the same name: never drop it.
    KeepShared(Vec<String>),
    /// `conf.d` could not be read (error): keep it (fail closed).
    KeepUnknown(String),
}

/// Decides whether `delete` may drop `site_name`'s database.
///
/// Only sharers that may use a database count: a static site never does,
/// so it does not keep the database of the WordPress site being deleted.
///
/// # Arguments
///
/// * `site_name` - The site being deleted.
/// * `configured` - [`config_site_names`]'s result.
/// * `may_use_db` - Whether a sharing site may use the database
///   ([`site_may_use_db`]; must fail closed, i.e. `true` when unsure).
pub fn db_drop_decision(
    site_name: &str,
    configured: &Result<Vec<String>, String>,
    may_use_db: impl Fn(&str) -> bool,
) -> DbDrop {
    match configured {
        Err(e) => DbDrop::KeepUnknown(e.clone()),
        Ok(names) => {
            let mut sharers = sites_sharing_db(site_name, names);
            sharers.retain(|name| may_use_db(name));
            match sharers {
                sharers if sharers.is_empty() => DbDrop::Drop,
                sharers => DbDrop::KeepShared(sharers),
            }
        }
    }
}

/// [`is_static_managed_site`]'s negation for the live host (`conf.d` and
/// the sites directory): whether site `name` may use a database.
///
/// # Arguments
///
/// * `name` - A configured site name.
pub fn site_may_use_db(name: &str) -> bool {
    !is_static_managed_site(NGINX_CONF_D_PATH, SITES_PATH, name)
}

/// Whether `name` is proven to be a static e2sp site, which uses no
/// database: its configs are e2sp-managed (none unmanaged), its root
/// `<sites_path>/<name>` is a directory and has no `wp-config.php` (e2sp
/// writes one for every WordPress site). Anything else, including any read
/// error, is `false` (fail closed: the database is kept). `DB_NAME` is not
/// parsed: a misread `wp-config.php` must never get a used database dropped.
///
/// # Arguments
///
/// * `conf_dir` - The Nginx `conf.d` directory.
/// * `sites_path` - The directory holding site roots.
/// * `name` - A configured site name.
pub fn is_static_managed_site(conf_dir: &str, sites_path: &str, name: &str) -> bool {
    let configs = SiteConfigs::inspect(&format!("{conf_dir}/{name}.conf"));
    if !matches!(delete_decision(&configs), DeleteDecision::Proceed(_)) {
        return false;
    }
    let root = Path::new(sites_path).join(name);
    let root_is_dir = fs::metadata(&root).is_ok_and(|meta| meta.is_dir());
    let no_wp_config = fs::symlink_metadata(root.join("wp-config.php"))
        .is_err_and(|e| e.kind() == ErrorKind::NotFound);
    root_is_dir && no_wp_config
}

/// Whether `config` references `path` itself or anything inside it (pure).
///
/// A match must end the path: the next character must not continue a file
/// name (`[A-Za-z0-9._-]`), so `<path>/x`, `<path>;` and `"<path>"` count,
/// a sibling such as `<path>.old` or `<path>-2` does not. Comments count
/// too (fail safe: a kept directory is harmless, a removed one is not).
///
/// # Arguments
///
/// * `config` - Nginx config text.
/// * `path` - Absolute path without a trailing slash.
pub fn config_references_path(config: &str, path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    config
        .match_indices(path)
        .any(|(start, _)| ends_path(&config[start + path.len()..]))
}

/// Whether `config` uses `path` (pure): its exact text anywhere
/// ([`config_references_path`], comments included), or any path-like token
/// that names it once normalized ([`normalize_config_path`]): relative to
/// `conf_prefix` (`ssl/x`, `./ssl/x`), with repeated `/` or `.` segments
/// (`/etc/nginx//ssl/x`, `/etc/nginx/./ssl/x`), or with `..` resolved
/// lexically. Paths built from variables (`$var`) cannot be detected, nor those
/// through symlinks: see [`config_uses_dir`].
///
/// # Arguments
///
/// * `config` - Nginx config text.
/// * `path` - Absolute, normalized path without a trailing slash.
/// * `conf_prefix` - Nginx's conf prefix ([`crate::constants::NGINX_CONF_PREFIX`]).
pub fn config_uses_path(config: &str, path: &str, conf_prefix: &str) -> bool {
    config_references_path(config, path)
        || config_tokens(config)
            .filter_map(|token| normalize_config_path(token, conf_prefix))
            .any(|normalized| {
                normalized
                    .strip_prefix(path)
                    .is_some_and(|rest| !path.is_empty() && ends_path(rest))
            })
}

/// Whether `config` uses the directory `dir`, so that it must not be removed: by
/// name ([`config_uses_path`]), or through symlinks, whether they are in the
/// config's path or above `dir`. If `dir` is a symlink itself, its target is
/// something else. What cannot be looked up counts as written.
///
/// # Arguments
///
/// See [`config_uses_path`].
pub fn config_uses_dir(config: &str, dir: &str, conf_prefix: &str) -> bool {
    if config_uses_path(config, dir, conf_prefix) {
        return true;
    }
    let entry = entry_of(Path::new(dir));
    let goes_there = |token: &str| passes(&Path::new(conf_prefix).join(token), &entry);
    // `words` knows quotes and escapes, the other one also reads comments.
    config_tokens(config).any(goes_there) || words(config).any(|word| goes_there(&word))
}

/// Whether the config file `file` uses the directory `dir`: its text does
/// ([`config_uses_dir`]), or it is itself a symlink into `dir`, so that nginx
/// finds a dangling one once `dir` is removed.
///
/// A file whose own name is in `dir` goes away with it. That alone does no harm:
/// whoever `include`s it by name has the path in its text, a pattern then matches
/// nothing.
///
/// # Arguments
///
/// * `file` - Path of the config file; relative to `conf_prefix`, if it is.
/// * `config`, `dir`, `conf_prefix` - See [`config_uses_path`].
fn config_file_uses_dir(file: &Path, config: &str, dir: &str, conf_prefix: &str) -> bool {
    let entry = entry_of(Path::new(dir));
    let file = entry_of(&Path::new(conf_prefix).join(file));
    let links_there = !file.starts_with(&entry) && passes(&file, &entry);
    links_there || config_uses_dir(config, dir, conf_prefix)
}

/// The path-like tokens of `config` (pure): pieces between whitespace,
/// `;`, `{`, `}` and quotes that contain a `/`, a leading comment `#`
/// stripped.
///
/// # Arguments
///
/// * `config` - Nginx config text.
fn config_tokens(config: &str) -> impl Iterator<Item = &str> {
    config
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '{' | '}' | '"' | '\''))
        .map(|token| token.trim_start_matches('#'))
        .filter(|token| token.contains('/'))
}

/// Lexically normalizes a config path token (pure): a relative token
/// (including `./x`) is joined to `conf_prefix`, empty and `.` segments are
/// dropped and `..` removes the previous segment (never above `/`).
/// Symlinks are not resolved.
///
/// # Arguments
///
/// * `token` - A path-like token.
/// * `conf_prefix` - Nginx's conf prefix, absolute.
///
/// # Returns
///
/// The absolute normalized path, or `None` for an empty token.
pub fn normalize_config_path(token: &str, conf_prefix: &str) -> Option<String> {
    if token.is_empty() {
        return None;
    }
    let joined = if token.starts_with('/') {
        token.to_string()
    } else {
        format!("{conf_prefix}/{token}")
    };
    let mut segments: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    Some(format!("/{}", segments.join("/")))
}

/// Whether `rest` (the text after a path match) ends the path: it is empty
/// or its first character cannot continue a file name.
fn ends_path(rest: &str) -> bool {
    rest.chars()
        .next()
        .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
}

/// Prefix of the header line `nginx -T` prints before each file it dumps.
const DUMP_HEADER_PREFIX: &str = "# configuration file ";

/// Splits `nginx -T` output into `(file, content)` sections (pure).
///
/// `nginx -T` writes, for every file it loaded (includes and
/// `sites-enabled/*` expanded, each once): `# configuration file <path>:`,
/// a newline, the file's bytes, a newline. Text before the first header is
/// ignored; the newline nginx adds after each file is stripped.
///
/// # Arguments
///
/// * `dump` - `nginx -T`'s standard output.
pub fn dump_sections(dump: &str) -> Vec<(&str, &str)> {
    let mut headers = Vec::new();
    let mut offset = 0;
    for line in dump.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        if let Some(file) = text
            .strip_prefix(DUMP_HEADER_PREFIX)
            .and_then(|rest| rest.strip_suffix(':'))
        {
            headers.push((file, offset, offset + line.len()));
        }
        offset += line.len();
    }
    headers
        .iter()
        .enumerate()
        .map(|(i, &(file, _, body_start))| {
            let body_end = headers.get(i + 1).map_or(dump.len(), |next| next.1);
            let body = &dump[body_start..body_end];
            (file, body.strip_suffix('\n').unwrap_or(body))
        })
        .collect()
}

/// Files in an `nginx -T` dump that use `path` ([`config_file_uses_dir`]),
/// sorted and deduplicated.
///
/// The site's own active config is skipped only when its section is
/// byte-identical to `own` (path and content read from disk), so a header
/// line spoofed inside another file cannot hide that file's text: a
/// mismatch counts as a user (fail closed).
///
/// # Arguments
///
/// * `dump` - `nginx -T`'s standard output.
/// * `own` - The site's own active config `(path, content)`, if it has one.
/// * `path` - The directory about to be removed.
/// * `conf_prefix` - Nginx's conf prefix.
pub fn dump_files_referencing(
    dump: &str,
    own: Option<(&str, &str)>,
    path: &str,
    conf_prefix: &str,
) -> Vec<String> {
    let mut found: Vec<String> = dump_sections(dump)
        .into_iter()
        .filter(|&(file, body)| own != Some((file, body)))
        .filter(|&(file, body)| config_file_uses_dir(Path::new(file), body, path, conf_prefix))
        .map(|(file, _)| file.to_string())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Config files in `conf_dir` (active or deactivated, symlinks followed)
/// of sites other than `own_site` that use `path` ([`config_file_uses_dir`]),
/// sorted. Covers the deactivated configs `nginx -T` does not load.
///
/// A dangling symlink references nothing and is skipped; invalid UTF-8 is
/// read lossily, so a symlink whose name is not UTF-8 is not followed.
///
/// # Arguments
///
/// * `conf_dir` - The Nginx `conf.d` directory.
/// * `own_site` - The site whose own configs are ignored.
/// * `path` - The directory about to be removed.
/// * `conf_prefix` - Nginx's conf prefix (relative paths).
///
/// # Errors
///
/// The directory, an entry or a config could not be read (callers fail
/// closed: they keep `path`).
pub fn configs_referencing(
    conf_dir: &str,
    own_site: &str,
    path: &str,
    conf_prefix: &str,
) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(conf_dir).map_err(|e| format!("cannot read '{conf_dir}': {e}"))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read '{conf_dir}': {e}"))?;
        let file_name = entry.file_name();
        let is_other_config = file_name
            .to_str()
            .and_then(site_name_of_config)
            .is_some_and(|name| name != own_site);
        if !is_other_config || entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let config_path = entry.path();
        let shown = config_path.display().to_string();
        let bytes = match fs::read(&config_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot read '{shown}': {e}")),
            Ok(bytes) => bytes,
        };
        let config = String::from_utf8_lossy(&bytes);
        if config_file_uses_dir(&config_path, &config, path, conf_prefix) {
            found.push(shown);
        }
    }
    found.sort();
    Ok(found)
}

/// Why a new site (or WordPress for an existing one) would clash with
/// another configured site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameConflict {
    /// These configs differ from the name only in letter case (legacy
    /// sites): nginx would treat the new site as a conflicting server name.
    CaseVariant(Vec<String>),
    /// These sites map to the same database name.
    SharedDb(Vec<String>),
}

/// Decides whether `site_name` clashes with another configured site.
///
/// # Arguments
///
/// * `site_name` - The site to create, or to add WordPress to.
/// * `configured` - From [`config_site_names`].
/// * `check_case` - Check letter-case variants (`spawn`).
/// * `needs_db` - The command creates the site's database (WordPress).
///
/// # Returns
///
/// The first conflict (case variants before shared database names).
pub fn name_conflict(
    site_name: &str,
    configured: &[String],
    check_case: bool,
    needs_db: bool,
) -> Option<NameConflict> {
    let variants = case_variants(site_name, configured);
    if check_case && !variants.is_empty() {
        return Some(NameConflict::CaseVariant(variants));
    }
    let sharers = sites_sharing_db(site_name, configured);
    (needs_db && !sharers.is_empty()).then_some(NameConflict::SharedDb(sharers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{NGINX_CONF_PREFIX, SITES_SSL_PATH};
    use crate::nginx::config::{NginxConfig, NginxProtocol};
    use tempfile::TempDir;

    /// Owned names for the pure functions.
    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn site_name_of_config_strips_either_suffix() {
        assert_eq!(site_name_of_config("a.b.conf"), Some("a.b"));
        assert_eq!(site_name_of_config("a.b.conf.deactivated"), Some("a.b"));
        assert_eq!(site_name_of_config("a.b.conf.bak"), None);
        assert_eq!(site_name_of_config(".conf"), None);
        assert_eq!(site_name_of_config("readme"), None);
    }

    #[test]
    fn config_site_names_lists_files_and_symlinks_not_dirs() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("b.x.conf"), "").unwrap();
        fs::write(dir.join("b.x.conf.deactivated"), "").unwrap();
        fs::write(dir.join("a.x.conf.deactivated"), "").unwrap();
        fs::write(dir.join("notes.txt"), "").unwrap();
        fs::create_dir(dir.join("d.x.conf")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), dir.join("l.x.conf")).unwrap();
        assert_eq!(
            config_site_names(dir.to_str().unwrap()),
            Ok(names(&["a.x", "b.x", "l.x"]))
        );
    }

    #[test]
    fn config_site_names_of_missing_dir_is_an_error() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("none");
        assert!(config_site_names(missing.to_str().unwrap()).is_err());
    }

    #[test]
    fn case_variants_ignore_the_site_itself_and_other_names() {
        let configured = names(&["Leg.x", "leg.x", "LEG.X", "other.x"]);
        assert_eq!(
            case_variants("leg.x", &configured),
            names(&["Leg.x", "LEG.X"])
        );
        assert!(case_variants("new.x", &configured).is_empty());
    }

    #[test]
    fn sites_sharing_db_finds_dot_dash_collisions_only() {
        let configured = names(&["col-a.x", "col.a.x", "col_a.x", "cola.x", "Col-a.x"]);
        assert_eq!(
            sites_sharing_db("col.a.x", &configured),
            names(&["col-a.x", "col_a.x"])
        );
        assert!(sites_sharing_db("solo.x", &configured).is_empty());
    }

    #[test]
    fn db_drop_decision_covers_every_branch() {
        let configured = Ok(names(&["col-a.x", "col.a.x", "solo.x"]));
        let all = |_: &str| true;
        assert_eq!(db_drop_decision("solo.x", &configured, all), DbDrop::Drop);
        assert_eq!(
            db_drop_decision("col.a.x", &configured, all),
            DbDrop::KeepShared(names(&["col-a.x"]))
        );
        assert_eq!(
            db_drop_decision("x.x", &Err("denied".into()), all),
            DbDrop::KeepUnknown("denied".into())
        );
    }

    #[test]
    fn db_drop_decision_ignores_sharers_that_cannot_use_a_db() {
        let configured = Ok(names(&["col-a.x", "col.a.x", "col_a.x"]));
        let only_col_a = |name: &str| name == "col_a.x";
        assert_eq!(
            db_drop_decision("col.a.x", &configured, only_col_a),
            DbDrop::KeepShared(names(&["col_a.x"]))
        );
        assert_eq!(
            db_drop_decision("col.a.x", &configured, |_| false),
            DbDrop::Drop
        );
    }

    /// A managed config for `name` in `conf_dir` and its root (optionally
    /// with `wp-config.php`) under `sites`.
    fn managed_site(conf_dir: &Path, sites: &Path, name: &str, wp: bool) {
        let marker = crate::constants::NGINX_HTTP_CONFIG_MARKER;
        fs::write(
            conf_dir.join(format!("{name}.conf")),
            format!("# {marker}\n"),
        )
        .unwrap();
        fs::create_dir_all(sites.join(name)).unwrap();
        if wp {
            fs::write(sites.join(name).join("wp-config.php"), "<?php").unwrap();
        }
    }

    #[test]
    fn is_static_managed_site_needs_proof() {
        let tmp = TempDir::new().unwrap();
        let (conf, sites) = (tmp.path().join("conf.d"), tmp.path().join("html"));
        fs::create_dir_all(&conf).unwrap();
        fs::create_dir_all(&sites).unwrap();
        managed_site(&conf, &sites, "static.x", false);
        managed_site(&conf, &sites, "wp.x", true);
        managed_site(&conf, &sites, "noroot.x", false);
        fs::remove_dir(sites.join("noroot.x")).unwrap();
        fs::write(conf.join("hand.x.conf"), "server {}").unwrap();
        fs::create_dir_all(sites.join("hand.x")).unwrap();
        managed_site(&conf, &sites, "mixed.x", false);
        fs::write(conf.join("mixed.x.conf.deactivated"), "server {}").unwrap();
        managed_site(&conf, &sites, "link.x", false);
        std::os::unix::fs::symlink("/nonexistent", sites.join("link.x/wp-config.php")).unwrap();
        let (c, h) = (conf.to_str().unwrap(), sites.to_str().unwrap());
        assert!(is_static_managed_site(c, h, "static.x"));
        for name in ["wp.x", "noroot.x", "hand.x", "mixed.x", "link.x", "none.x"] {
            assert!(!is_static_managed_site(c, h, name), "{name}");
        }
    }

    #[test]
    fn config_references_path_needs_the_whole_path() {
        let dir = "/etc/nginx/ssl/x.com";
        for config in [
            "ssl_certificate /etc/nginx/ssl/x.com/fullchain.pem;",
            "root /etc/nginx/ssl/x.com;",
            "alias \"/etc/nginx/ssl/x.com\";",
            "root /etc/nginx/ssl/x.com",
            "# old: /etc/nginx/ssl/x.com.bak and /etc/nginx/ssl/x.com/key",
        ] {
            assert!(config_references_path(config, dir), "{config}");
        }
        for config in [
            "",
            "listen 443 ssl;",
            "ssl_certificate /etc/nginx/ssl/x.com.old/fullchain.pem;",
            "root /etc/nginx/ssl/x.com-2;",
            "root /etc/nginx/ssl/x.com_b;",
            "root /etc/nginx/ssl/x.comX;",
        ] {
            assert!(!config_references_path(config, dir), "{config}");
        }
        assert!(!config_references_path("anything", ""));
    }

    #[test]
    fn config_uses_path_resolves_conf_prefix_relative_paths() {
        let (dir, prefix) = ("/etc/nginx/ssl/x.com", "/etc/nginx");
        for config in [
            "ssl_certificate ssl/x.com/fullchain.pem;",
            "ssl_certificate\tssl/x.com/fullchain.pem;",
            "ssl_certificate \"ssl/x.com/fullchain.pem\";",
            "ssl_certificate 'ssl/x.com/k';",
            "ssl/x.com/k",
            "ssl_certificate /etc/nginx/ssl/x.com/k;",
        ] {
            assert!(config_uses_path(config, dir, prefix), "{config}");
        }
        for config in [
            "ssl_certificate /srv/ssl/x.com/k;",
            "ssl_certificate myssl/x.com/k;",
            "ssl_certificate ssl/x.com.old/k;",
            "ssl_certificate ssl/x.comm/k;",
            "",
        ] {
            assert!(!config_uses_path(config, dir, prefix), "{config}");
        }
        // Outside the prefix only the absolute form counts.
        assert!(!config_uses_path("root html/x;", "/var/www/html/x", prefix));
        assert!(config_uses_path(
            "root /var/www/html/x;",
            "/var/www/html/x",
            prefix
        ));
        // The prefix itself has no relative form.
        assert!(!config_uses_path("x", "/etc/nginx", prefix));
    }

    #[test]
    fn config_uses_path_sees_other_spellings_of_the_path() {
        let (dir, prefix) = ("/etc/nginx/ssl/x.com", "/etc/nginx");
        for config in [
            "ssl_certificate ./ssl/x.com/fullchain.pem;",
            "ssl_certificate /etc/nginx//ssl/x.com/fullchain.pem;",
            "ssl_certificate /etc/nginx/./ssl/x.com/fullchain.pem;",
            "ssl_certificate //etc/nginx/ssl//x.com//k;",
            "ssl_certificate ssl/./x.com/k;",
            "ssl_certificate ssl/../ssl/x.com/k;",
            "ssl_certificate /etc/nginx/conf.d/../ssl/x.com/k;",
            "ssl_certificate \"./ssl/x.com/k\";",
            "#./ssl/x.com/k",
            "include ./ssl/x.com;",
        ] {
            assert!(config_uses_path(config, dir, prefix), "{config}");
        }
        for config in [
            "ssl_certificate ./ssl/x.com.old/k;",
            "ssl_certificate /etc/nginx//ssl/x.comm/k;",
            "ssl_certificate ssl/x.com/../../y/k;",
            "ssl_certificate $ssl_dir/k;",
        ] {
            assert!(!config_uses_path(config, dir, prefix), "{config}");
        }
        // Absolute paths outside the prefix are normalized too.
        assert!(config_uses_path(
            "root /var/www//html/./x;",
            "/var/www/html/x",
            prefix
        ));
        assert!(!config_uses_path("x", "", prefix));
    }

    #[test]
    fn config_uses_dir_follows_symlinks() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().to_str().unwrap();
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, tmp.path().join(name)).unwrap();
        };
        fs::create_dir_all(tmp.path().join("ssl/x.com")).unwrap();
        link("ssl", "certs");
        link("ssl", "my links");
        link("ssl/x.com/k", "pem");
        link("x.com", "ssl/o.com");
        link("/nowhere/x.com", "ssl/gone.com");
        let dir = format!("{prefix}/ssl/x.com");
        let absolute = format!("ssl_certificate {prefix}/certs/x.com/k;");
        for config in [
            &*absolute,
            "ssl_certificate certs/x.com/k;",
            "ssl_certificate \"certs/x.com/k\";",
            "ssl_certificate \"my links/x.com/k\";",
            "ssl_certificate pem;",
            "ssl_certificate ssl/o.com/k;",
            "#ssl_certificate ssl/o.com/k;",
            "include certs/x.com/*.conf;",
            // As before, without a symlink.
            "ssl_certificate ssl/x.com/k;",
        ] {
            assert!(config_uses_dir(config, &dir, prefix), "{config}");
        }
        for config in [
            "ssl_certificate certs/y.com/k;",
            "ssl_certificate certs/$host/k;",
            "ssl_certificate ssl/gone.com/k;",
            "location / { root /; }",
            "",
        ] {
            assert!(!config_uses_dir(config, &dir, prefix), "{config}");
        }
        assert!(!config_uses_dir("a/b", "", prefix));
        // The directory is named through the symlink, its user is not.
        let named = format!("{prefix}/certs/x.com");
        assert!(config_uses_dir("a ssl/x.com/k;", &named, prefix));
    }

    /// In the dump and in `conf.d`; the site's own config still does not count.
    #[test]
    fn both_searches_follow_symlinks() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().to_str().unwrap();
        fs::create_dir_all(tmp.path().join("ssl/a.x")).unwrap();
        fs::create_dir(tmp.path().join("conf.d")).unwrap();
        std::os::unix::fs::symlink("ssl", tmp.path().join("certs")).unwrap();
        let dir = format!("{prefix}/ssl/a.x");
        let uses = "ssl_certificate certs/a.x/k;";
        let conf_d = format!("{prefix}/conf.d");
        let other = format!("{conf_d}/b.x.conf.deactivated");
        for path in [&other, &format!("{conf_d}/a.x.conf")] {
            fs::write(path, uses).unwrap();
        }
        let found = configs_referencing(&conf_d, "a.x", &dir, prefix);
        assert_eq!(found, Ok(vec![other]));
        let dump =
            format!("# configuration file /c/a:\n{uses}\n# configuration file /c/b:\n{uses}\n");
        let own = Some(("/c/a", uses));
        assert_eq!(dump_files_referencing(&dump, own, &dir, prefix), ["/c/b"]);
    }

    /// A config kept in the directory and linked into nginx: nginx would find a
    /// dangling symlink. One that is only in the directory just goes away.
    #[test]
    fn a_config_that_is_a_symlink_into_the_directory_uses_it() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().to_str().unwrap();
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, tmp.path().join(name)).unwrap();
        };
        for dir in ["www/a.x", "www/b.x", "conf.d", "extra"] {
            fs::create_dir_all(tmp.path().join(dir)).unwrap();
        }
        for file in ["www/a.x/n.conf", "www/b.x/n.conf"] {
            fs::write(tmp.path().join(file), "gzip on;").unwrap();
        }
        link("www", "sites");
        link("../www/a.x/n.conf", "conf.d/direct.conf");
        link("../sites/a.x/n.conf", "conf.d/through.conf.deactivated");
        link("direct.conf", "conf.d/chain.conf");
        link("../www/a.x/n.conf", "conf.d/a.x.conf");
        link("../www/a.x/gone.conf", "conf.d/dangling.conf");
        link("../www/b.x/n.conf", "conf.d/b.x.conf");
        link("../www/a.x/n.conf", "extra/l");
        let dir = format!("{prefix}/www/a.x");
        let conf_d = format!("{prefix}/conf.d");
        let expected = ["chain.conf", "direct.conf", "through.conf.deactivated"];
        assert_eq!(
            configs_referencing(&conf_d, "a.x", &dir, prefix),
            Ok(expected.map(|name| format!("{conf_d}/{name}")).to_vec())
        );
        let users = |file: &str| {
            let dump = format!("# configuration file {file}:\ngzip on;\n");
            dump_files_referencing(&dump, None, &dir, prefix)
        };
        let linked = format!("{prefix}/extra/l");
        assert_eq!(users(&linked), [linked]);
        assert_eq!(users("extra/l"), ["extra/l"]);
        for file in ["www/a.x/n.conf", "sites/a.x/n.conf", "conf.d/b.x.conf"] {
            assert!(users(&format!("{prefix}/{file}")).is_empty(), "{file}");
        }
    }

    #[test]
    fn normalize_config_path_is_lexical() {
        let p = "/etc/nginx";
        for (token, expected) in [
            ("ssl/x", "/etc/nginx/ssl/x"),
            ("./ssl/x", "/etc/nginx/ssl/x"),
            ("/a//b/./c/", "/a/b/c"),
            ("/a/b/../c", "/a/c"),
            ("/../../a", "/a"),
            ("../x", "/etc/x"),
            ("/", "/"),
        ] {
            assert_eq!(
                normalize_config_path(token, p).as_deref(),
                Some(expected),
                "{token}"
            );
        }
        assert_eq!(normalize_config_path("", p), None);
    }

    /// An `nginx -T` dump of three files (one `include`d, one from
    /// `sites-enabled`), as nginx prints it.
    const DUMP: &str = "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n\
# configuration file /etc/nginx/nginx.conf:\n\
http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n\
\n\
# configuration file /etc/nginx/conf.d/a.x.conf:\n\
server { root /var/www/html/a.x; ssl_certificate /etc/nginx/ssl/a.x/f.pem; }\n\
\n\
# configuration file /etc/nginx/snippets/a.inc:\n\
ssl_certificate ssl/a.x/f.pem;\n\
\n\
# configuration file /etc/nginx/sites-enabled/other:\n\
server { root /var/www/html/a.x; }\n";

    #[test]
    fn dump_sections_splits_on_headers_and_strips_nginx_newline() {
        let sections = dump_sections(DUMP);
        let files: Vec<&str> = sections.iter().map(|s| s.0).collect();
        assert_eq!(
            files,
            [
                "/etc/nginx/nginx.conf",
                "/etc/nginx/conf.d/a.x.conf",
                "/etc/nginx/snippets/a.inc",
                "/etc/nginx/sites-enabled/other"
            ]
        );
        assert_eq!(sections[2].1, "ssl_certificate ssl/a.x/f.pem;\n");
        assert_eq!(sections[3].1, "server { root /var/www/html/a.x; }");
        assert!(dump_sections("no headers\n").is_empty());
        assert!(dump_sections("").is_empty());
        // A header without content (empty file, last in the dump).
        assert_eq!(
            dump_sections("# configuration file /e/x:\n"),
            [("/e/x", "")]
        );
        // Not headers: no trailing colon, or not at a line start.
        assert!(
            dump_sections("# configuration file /e/x\n x # configuration file /y:\n").is_empty()
        );
    }

    #[test]
    fn dump_files_referencing_skips_only_the_identical_own_file() {
        let own_body =
            "server { root /var/www/html/a.x; ssl_certificate /etc/nginx/ssl/a.x/f.pem; }\n";
        let own = Some(("/etc/nginx/conf.d/a.x.conf", own_body));
        let p = "/etc/nginx";
        assert_eq!(
            dump_files_referencing(DUMP, own, "/etc/nginx/ssl/a.x", p),
            ["/etc/nginx/snippets/a.inc"]
        );
        assert_eq!(
            dump_files_referencing(DUMP, own, "/var/www/html/a.x", p),
            ["/etc/nginx/sites-enabled/other"]
        );
        // No own config (or a different one on disk): its section counts.
        for other_own in [None, Some(("/etc/nginx/conf.d/a.x.conf", "changed"))] {
            assert_eq!(
                dump_files_referencing(DUMP, other_own, "/etc/nginx/ssl/a.x", p),
                ["/etc/nginx/conf.d/a.x.conf", "/etc/nginx/snippets/a.inc"]
            );
        }
        assert!(dump_files_referencing(DUMP, own, "/var/www/html/b.x", p).is_empty());
    }

    #[test]
    fn dump_files_referencing_is_not_fooled_by_a_spoofed_header() {
        let own_body = "server { }";
        let dump = "# configuration file /c/a.x.conf:\nserver { }\n\n\
# configuration file /c/evil.conf:\n\
# configuration file /c/a.x.conf:\n\
ssl_certificate /etc/nginx/ssl/a.x/k;\n";
        // The spoofed section's text differs from the real own file: counted.
        assert_eq!(
            dump_files_referencing(
                dump,
                Some(("/c/a.x.conf", own_body)),
                "/etc/nginx/ssl/a.x",
                "/etc/nginx"
            ),
            ["/c/a.x.conf"]
        );
    }

    #[test]
    fn configs_referencing_skips_own_and_unrelated_files() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let used = "root /var/www/html/a.x;";
        fs::write(dir.join("a.x.conf"), used).unwrap();
        fs::write(dir.join("a.x.conf.deactivated"), used).unwrap();
        fs::write(dir.join("b.x.conf"), used).unwrap();
        fs::write(dir.join("c.x.conf.deactivated"), used).unwrap();
        fs::write(dir.join("d.x.conf"), "root /var/www/html/a.x.old;").unwrap();
        fs::write(dir.join("notes.txt"), used).unwrap();
        fs::create_dir(dir.join("e.x.conf")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), dir.join("f.x.conf")).unwrap();
        std::os::unix::fs::symlink(dir.join("a.x.conf"), dir.join("g.x.conf")).unwrap();
        let shown = |n: &str| dir.join(n).display().to_string();
        assert_eq!(
            configs_referencing(
                dir.to_str().unwrap(),
                "a.x",
                "/var/www/html/a.x",
                "/etc/nginx"
            ),
            Ok(vec![
                shown("b.x.conf"),
                shown("c.x.conf.deactivated"),
                shown("g.x.conf")
            ])
        );
        assert_eq!(
            configs_referencing(
                dir.to_str().unwrap(),
                "a.x",
                "/var/www/html/z.x",
                "/etc/nginx"
            ),
            Ok(vec![])
        );
    }

    #[test]
    fn a_generated_config_uses_only_the_directories_of_its_own_site() {
        let uses = |name: &str, dir: &str| {
            let (sites, conf_d) = (SITES_PATH.to_string(), NGINX_CONF_D_PATH.to_string());
            let config = NginxConfig::new(name.to_string(), sites, conf_d, true);
            [NginxProtocol::Http, NginxProtocol::Https]
                .map(|protocol| config.generate_config(protocol))
                .iter()
                .any(|text| config_uses_dir(text, dir, NGINX_CONF_PREFIX))
        };
        for dir in [SITES_PATH, SITES_SSL_PATH] {
            assert!(uses("a.x", &format!("{dir}/a.x")));
            assert!(!uses("b.x", &format!("{dir}/a.x")));
        }
    }

    #[test]
    fn configs_referencing_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("none");
        assert!(configs_referencing(missing.to_str().unwrap(), "a.x", "/x", "/etc/nginx").is_err());
        // A config that is a symlink loop cannot be read: error, not skipped.
        let dir = tmp.path();
        std::os::unix::fs::symlink(dir.join("loop.x.conf"), dir.join("loop.x.conf")).unwrap();
        assert!(configs_referencing(dir.to_str().unwrap(), "a.x", "/x", "/etc/nginx").is_err());
    }

    #[test]
    fn name_conflict_covers_every_branch() {
        let configured = names(&["Col-a.x", "col-a.x"]);
        // "col.a.x" has a DB twin (col-a.x) but no case variant.
        assert_eq!(
            name_conflict("col.a.x", &configured, true, true),
            Some(NameConflict::SharedDb(names(&["col-a.x"])))
        );
        assert_eq!(name_conflict("col.a.x", &configured, true, false), None);
        // "col-a.x" itself: case variant first, when checked.
        let legacy = names(&["Col-a.x", "col.a.x"]);
        assert_eq!(
            name_conflict("col-a.x", &legacy, true, true),
            Some(NameConflict::CaseVariant(names(&["Col-a.x"])))
        );
        assert_eq!(
            name_conflict("col-a.x", &legacy, false, true),
            Some(NameConflict::SharedDb(names(&["col.a.x"])))
        );
        assert_eq!(name_conflict("col-a.x", &legacy, false, false), None);
        assert_eq!(name_conflict("solo.x", &legacy, true, true), None);
    }
}
