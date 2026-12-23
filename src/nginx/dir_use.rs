//! Which Nginx configs use a directory: asked before `delete` removes one, and
//! before a person is told to remove one. A certificate that is missing breaks
//! the configuration of the whole host.

use crate::constants::{NGINX_CONF_D_PATH, NGINX_CONF_PREFIX};
use crate::nginx::conf_scan::{configs_referencing, dump_files_referencing};
use crate::nginx::config::dump_nginx_configuration;

/// The configs that use `dir`: files in the `nginx -T` dump (the site's own
/// active config skipped) and other sites' configs in `conf.d`, deactivated
/// ones too, sorted and deduplicated.
///
/// # Arguments
///
/// * `site_name` - The site whose own configs do not count; empty: all count.
/// * `dir` - The directory about to be removed.
/// * `dump` - [`dump_nginx_configuration`]'s result.
/// * `own` - The site's own active config `(path, content)`, if readable.
///
/// # Errors
///
/// `nginx -T` failed or a `conf.d` config could not be read.
pub fn dir_users(
    site_name: &str,
    dir: &str,
    dump: &Result<String, String>,
    own: Option<(&str, &str)>,
) -> Result<Vec<String>, String> {
    let dump = dump.as_ref().map_err(|e| e.replace('\n', " "))?;
    let mut users = dump_files_referencing(dump, own, dir, NGINX_CONF_PREFIX);
    users.extend(configs_referencing(
        NGINX_CONF_D_PATH,
        site_name,
        dir,
        NGINX_CONF_PREFIX,
    )?);
    users.sort();
    users.dedup();
    Ok(users)
}

/// Every config on this host that uses `dir`, whosever it is ([`dir_users`]).
///
/// # Arguments
///
/// * `dir` - The directory somebody may be told to remove.
///
/// # Errors
///
/// See [`dir_users`].
pub fn all_dir_users(dir: &str) -> Result<Vec<String>, String> {
    dir_users("", dir, &dump_nginx_configuration(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing under `conf.d` can use this directory on any host.
    const DIR: &str = "/etc/nginx/ssl/dir-use.e2sp.test";

    /// An `nginx -T` dump of files with these bodies.
    fn dump(files: &[(&str, &str)]) -> Result<String, String> {
        let sections = files
            .iter()
            .map(|(path, body)| format!("# configuration file {path}:\n{body}\n"));
        Ok(sections.collect())
    }

    /// Needs no `conf.d` on the host: the failure is found before.
    #[test]
    fn a_failed_dump_is_an_error_on_one_line() {
        let failed = Err("nginx -T failed:\n    | why".to_string());
        let error = dir_users("", DIR, &failed, None).unwrap_err();
        assert_eq!(error, "nginx -T failed:     | why");
    }

    /// `include`d files count; with an empty name also the site's own config.
    #[test]
    #[ignore]
    fn every_loaded_file_counts_but_the_own_config_only_if_asked_as_root() {
        let _root = crate::test_support::root_test_lock();
        let own = format!("{NGINX_CONF_D_PATH}/dir-use.e2sp.test.conf");
        let uses = format!("ssl_certificate {DIR}/fullchain.pem;");
        let snippet = "/etc/nginx/snippets/tls.conf";
        let dump = dump(&[(snippet, &uses), (&own, &uses), ("/etc/nginx/x", "")]);
        let users = |site, own| dir_users(site, DIR, &dump, own).unwrap();
        assert_eq!(users("", None), [own.as_str(), snippet]);
        assert_eq!(users("dir-use.e2sp.test", Some((&own, &uses))), [snippet]);
    }

    /// Also a deactivated config, which nginx does not load, of any site.
    #[test]
    #[ignore]
    fn all_dir_users_reads_the_host_as_root() {
        let _root = crate::test_support::root_test_lock();
        assert_eq!(all_dir_users(DIR), Ok(vec![]));
        let config = format!("{NGINX_CONF_D_PATH}/dir-use.e2sp.test.conf.deactivated");
        std::fs::write(&config, format!("ssl_certificate {DIR}/x;")).unwrap();
        let users = all_dir_users(DIR);
        std::fs::remove_file(&config).unwrap();
        assert_eq!(users, Ok(vec![config]));
    }
}
