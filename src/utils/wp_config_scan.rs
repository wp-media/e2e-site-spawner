//! Which `wp-config.php` files may use a database.
//!
//! e2sp derives database names from site names, but a site's
//! `wp-config.php` can name any database. This looks for such a reference
//! before e2sp tells anybody how to drop one. A hit, or a file that cannot be
//! read, is a reason to keep the database. No hit is **no proof** that it is
//! unused: `DB_NAME` may be computed, or the site may live elsewhere.

use std::io::ErrorKind;
use std::path::Path;

use crate::utils::safe_dir::SafeDir;
use crate::utils::untrusted::clean_line;

/// Largest `wp-config.php` read; a larger one counts as unreadable (site
/// trees are world-writable, so the size is not trusted).
const MAX_WP_CONFIG_BYTES: u64 = 1024 * 1024;

/// Lists every `<sites_path>/<site>/wp-config.php` that names `db_name`, or
/// that cannot be checked (fail closed).
///
/// Files are read through [`SafeDir`]: no symlink made by a site is followed.
///
/// # Arguments
///
/// * `sites_path` - The directory holding the site roots.
/// * `db_name` - A valid database name.
///
/// # Returns
///
/// Sorted lines for people: the path, plus the reason if it could not be read.
pub fn wp_configs_naming_db(sites_path: &str, db_name: &str) -> Vec<String> {
    let entries = std::fs::read_dir(sites_path).and_then(Iterator::collect::<Result<Vec<_>, _>>);
    let mut found: Vec<String> = match entries {
        Ok(entries) => entries
            .iter()
            .filter_map(|entry| check_site(&entry.path(), db_name))
            .collect(),
        Err(e) => vec![format!("{sites_path} (cannot be read: {e})")],
    };
    found.sort();
    found
}

/// Checks the `wp-config.php` of one site for [`wp_configs_naming_db`].
///
/// # Arguments
///
/// * `root` - The site root; anything but a directory is no site.
/// * `db_name` - The database name.
///
/// # Returns
///
/// `None` if there is no such file or it does not name the database.
fn check_site(root: &Path, db_name: &str) -> Option<String> {
    if !root.is_dir() {
        return None;
    }
    let path = root.join("wp-config.php");
    let line = match SafeDir::open(root)
        .and_then(|site| site.read_text_file("wp-config.php", MAX_WP_CONFIG_BYTES))
    {
        Ok(text) if names_database(&text, db_name) => path.display().to_string(),
        Ok(_) => return None,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => format!("{} (cannot be read: {e})", path.display()),
    };
    Some(clean_line(&line))
}

/// Whether `text` contains `db_name` as a whole word, ignoring ASCII case
/// (pure). Comments count too: a false hit only keeps a database.
///
/// # Arguments
///
/// * `text` - Content of a `wp-config.php`.
/// * `db_name` - The database name (`[A-Za-z0-9_]`).
fn names_database(text: &str, db_name: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|word| word.eq_ignore_ascii_case(db_name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// The database looked for.
    const DB: &str = "wp_x_test";

    #[test]
    fn names_database_needs_the_whole_name() {
        for text in [
            "define( 'DB_NAME', 'wp_x_test' );",
            "define(\"DB_NAME\",\"WP_X_Test\");",
            "// was wp_x_test",
            "wp_x_test",
        ] {
            assert!(names_database(text, DB), "{text}");
        }
        for text in ["", "'wp_x_test2'", "'old_wp_x_test'", "'wp_x'", "wp-x-test"] {
            assert!(!names_database(text, DB), "{text}");
        }
    }

    /// Another site's reference is found, whatever the site is called; sites
    /// without one, static sites, files and dangling links are not listed.
    #[test]
    fn lists_only_sites_naming_the_database() {
        let tmp = TempDir::new().unwrap();
        let site = |name: &str| {
            let dir = tmp.path().join(name);
            fs::create_dir(&dir).unwrap();
            dir.join("wp-config.php")
        };
        let hit = site("renamed.test");
        fs::write(&hit, "<?php define('DB_NAME', 'wp_x_test');").unwrap();
        fs::write(site("other.test"), "<?php define('DB_NAME', 'wp_other');").unwrap();
        site("static.test");
        fs::write(tmp.path().join("index.html"), DB).unwrap();
        std::os::unix::fs::symlink("/nonexistent", tmp.path().join("gone.test")).unwrap();
        assert_eq!(
            wp_configs_naming_db(tmp.path().to_str().unwrap(), DB),
            [hit.to_str().unwrap()]
        );
    }

    #[test]
    fn what_cannot_be_read_is_listed_with_its_cause() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("linked.test");
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink("/nonexistent", root.join("wp-config.php")).unwrap();
        let found = wp_configs_naming_db(tmp.path().to_str().unwrap(), DB);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("linked.test/wp-config.php (cannot be read: "),
            "{found:?}"
        );

        let missing = tmp.path().join("none");
        let found = wp_configs_naming_db(missing.to_str().unwrap(), DB);
        assert!(found[0].contains("cannot be read"), "{found:?}");
    }
}
