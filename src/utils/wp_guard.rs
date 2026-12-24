//! Keeps a new WordPress closed to visitors until `--setup` has installed it.
//!
//! Nginx serves the site while e2sp adds WordPress, and whoever reaches
//! `install.php` or `setup-config.php` first becomes its administrator, or makes it
//! use his database. So with `--setup` ([`crate::utils::wp_guard::Access::Closed`]):
//!
//! 1. [`crate::utils::wp_guard::close_new_site`] creates a `wp-config.php` that holds
//!    only the guard, before any file of WordPress is there. Every page of WordPress
//!    loads that file first, and `setup-config.php` refuses to work if there is one.
//! 2. The real `wp-config.php`, with the guard on top, replaces it atomically
//!    ([`crate::utils::wp_guard::write_config`]).
//! 3. [`crate::utils::wp_guard::open_site`] takes the guard out, atomically, once
//!    WordPress is installed.
//!
//! A run that fails or is killed anywhere before step 3 leaves the site closed. The
//! guard lets the PHP CLI through, so WP-CLI works all the time.
//!
//! The file on the disk is not enough: PHP may go on running an older one of the same
//! path from OPcache, for some seconds or for good. A deleted site of the same name had
//! one, and its database had the same name, too. So after step 1, and before anything
//! of WordPress is unpacked, [`crate::utils::guard_probe`] asks PHP which one it runs.
//! A site that was open is never closed: somebody may have been there before.

use std::io;
use std::path::Path;

use crate::utils::safe_dir::SafeDir;
use crate::utils::sites::{self, FileCreationError, MAX_WP_CONFIG_SAMPLE_BYTES};

/// The file every page of WordPress loads first.
pub(crate) const WP_CONFIG_FILE: &str = "wp-config.php";

/// Largest `wp-config.php` read (site trees are writable for others, so the size is
/// not trusted). Twice the largest sample, to which e2sp adds its lines: a file that
/// e2sp has closed must be one that it can open.
const MAX_WP_CONFIG_BYTES: u64 = 2 * MAX_WP_CONFIG_SAMPLE_BYTES;

/// First line of the guard. Also recognised by later versions: never change it.
const GUARD_BEGIN: &str = "/* e2sp: closed until WordPress is installed (begin) */";

/// Last line of the guard. Also recognised by later versions: never change it.
const GUARD_END: &str = "/* e2sp: closed until WordPress is installed (end) */";

/// HTTP status with which the guard answers. Never change it, as [`GUARD_BEGIN`].
const GUARD_STATUS: u16 = 503;

/// What it answers. Never change it, as [`GUARD_BEGIN`].
const GUARD_BODY: &str = "Service Unavailable\n";

/// PHP opening tag.
const PHP_OPEN_TAG: &str = "<?php";

/// Who may reach a new WordPress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Everybody: a person finishes the installation in the browser.
    Open,
    /// Only the PHP CLI, until [`open_site`]: `--setup` finishes it.
    Closed,
}

/// The guard: whole lines of PHP, for the top of a `wp-config.php` (pure).
///
/// It drops itself from OPcache, or PHP could go on running it after the site was
/// opened: for `opcache.revalidate_freq` seconds, or for good with
/// `opcache.validate_timestamps=0`.
fn guard() -> String {
    format!(
        "{GUARD_BEGIN}\n\
         /* Else any visitor could install it. Finish and open it: sudo e2sp update <site> --setup */\n\
         if ( PHP_SAPI !== 'cli' ) {{\n\
         \tif ( function_exists( 'opcache_invalidate' ) ) {{\n\
         \t\t@opcache_invalidate( __FILE__, true );\n\
         \t}}\n\
         \thttp_response_code( {GUARD_STATUS} );\n\
         \theader( 'Retry-After: 30' );\n\
         \theader( 'Cache-Control: no-store' );\n\
         \theader( 'Content-Type: text/plain; charset=utf-8' );\n\
         \texit( \"{}\" );\n\
         }}\n\
         {GUARD_END}\n",
        GUARD_BODY.escape_default()
    )
}

/// Whether PHP has answered with the [`guard`] (pure). Only for an answer that comes
/// straight from PHP: Nginx has pages with this status, too.
///
/// # Arguments
///
/// * `status`, `body` - Of the answer.
pub(crate) fn is_guard_answer(status: u16, body: &[u8]) -> bool {
    status == GUARD_STATUS && body == GUARD_BODY.as_bytes()
}

/// A `wp-config.php` that holds nothing but the guard (pure).
fn placeholder() -> String {
    format!("{PHP_OPEN_TAG}\n{}", guard())
}

/// `config` with the guard as the first thing that PHP runs (pure).
///
/// # Arguments
///
/// * `config` - A complete `wp-config.php`.
fn with_guard(config: &str) -> String {
    let guard = guard();
    match config.split_once('\n') {
        Some((first, rest)) if first.trim_end() == PHP_OPEN_TAG => {
            format!("{first}\n{guard}{rest}")
        }
        // Not the sample of WordPress: a PHP block of its own is right before anything.
        _ => format!("{PHP_OPEN_TAG}\n{guard}?>\n{config}"),
    }
}

/// `config` without the guard (pure). Works on bytes: people write comments in any
/// encoding.
///
/// # Returns
///
/// `None` if there is none.
///
/// # Errors
///
/// It has only one of the two marker lines, in this order: somebody has edited it.
fn without_guard(config: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let lines: Vec<&[u8]> = config.split_inclusive(|byte| *byte == b'\n').collect();
    let find = |marker: &str| {
        let mut lines = lines.iter();
        lines.position(|line| line.trim_ascii() == marker.as_bytes())
    };
    match (find(GUARD_BEGIN), find(GUARD_END)) {
        (None, None) => Ok(None),
        (Some(begin), Some(end)) if begin < end => {
            Ok(Some([&lines[..begin], &lines[end + 1..]].concat().concat()))
        }
        _ => Err(io::Error::other(format!(
            "the lines that keep the site closed were edited; put '{GUARD_BEGIN}' before them and '{GUARD_END}' after them again"
        ))),
    }
}

/// Whether `config` is only a [`placeholder`], also one of another e2sp version (pure).
fn is_placeholder(config: &[u8]) -> bool {
    matches!(without_guard(config), Ok(Some(rest)) if rest.trim_ascii() == PHP_OPEN_TAG.as_bytes())
}

/// Whether `config` has the guard, or a part of it (pure).
fn has_guard(config: &[u8]) -> bool {
    !matches!(without_guard(config), Ok(None))
}

/// The `wp-config.php` in `site_root`.
///
/// # Errors
///
/// See [`SafeDir::open`] and [`SafeDir::read_file`].
fn read_config(site_root: &Path) -> io::Result<Vec<u8>> {
    SafeDir::open(site_root)?.read_file(WP_CONFIG_FILE, MAX_WP_CONFIG_BYTES)
}

/// Whether there is a WordPress configuration in `site_root`: a `wp-config.php`
/// (symlinks followed) that is more than what [`close_new_site`] created.
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
pub(crate) fn has_wp_config(site_root: &Path) -> bool {
    site_root.join(WP_CONFIG_FILE).exists() && !has_placeholder(site_root)
}

/// Whether the `wp-config.php` in `site_root` is only the placeholder of
/// [`close_new_site`]. `false` if it cannot be read.
fn has_placeholder(site_root: &Path) -> bool {
    read_config(site_root).is_ok_and(|config| is_placeholder(&config))
}

/// Whether the site answers every visitor of WordPress with a 503 because no setup
/// has finished. `false` if its `wp-config.php` is none that e2sp could have written
/// (a symlink, a huge file, ...).
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
pub(crate) fn is_closed(site_root: &Path) -> bool {
    read_config(site_root).is_ok_and(|config| has_guard(&config))
}

/// Closes a site that has no WordPress yet: call it before the first file of
/// WordPress is there. Nothing to do if an earlier run left it closed like that.
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
///
/// # Errors
///
/// There is another `wp-config.php`, or the file cannot be created.
pub(crate) fn close_new_site(site_root: &Path) -> Result<(), FileCreationError> {
    if has_placeholder(site_root) {
        return Ok(());
    }
    sites::create_site_file(&config_path(site_root), &placeholder())
}

/// Writes the first real `wp-config.php` of a site; it replaces the placeholder of
/// [`close_new_site`], if there is one, but no other file.
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
/// * `config` - Its content.
/// * `access` - Whether to put the guard into it.
///
/// # Errors
///
/// There is another `wp-config.php`, or it cannot be written. A placeholder is still
/// there then.
pub(crate) fn write_config(
    site_root: &Path,
    config: &str,
    access: Access,
) -> Result<(), FileCreationError> {
    let config = match access {
        Access::Open => config.to_string(),
        Access::Closed => with_guard(config),
    };
    if !has_placeholder(site_root) {
        return sites::create_site_file(&config_path(site_root), &config);
    }
    edit_config(site_root, |current| {
        if is_placeholder(current) {
            return Ok(Some(config.into_bytes()));
        }
        Err(io::Error::other("somebody has just changed it"))
    })
    .map_err(|e| {
        let path = config_path(site_root);
        FileCreationError::FileWriteFailed(format!("Cannot replace '{path}': {e}"))
    })
}

/// Lets visitors in: takes the guard out of `wp-config.php`. Call it only once
/// WordPress is installed, and only for a site that was closed ([`is_closed`]).
/// Nothing to do without a guard.
///
/// # Arguments
///
/// * `site_root` - The site's root directory.
///
/// # Errors
///
/// Why the site is still closed.
pub(crate) fn open_site(site_root: &Path) -> io::Result<()> {
    edit_config(site_root, without_guard)
}

/// Changes the `wp-config.php` in `site_root` atomically
/// ([`SafeDir::edit_file`]).
fn edit_config(
    site_root: &Path,
    edit: impl FnOnce(&[u8]) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<()> {
    // It may hold the password of the database: nginx never sends a `.php` file.
    let random: u64 = rand::random();
    let temp = format!(".e2sp-wp-config-{}-{random:016x}.php", std::process::id());
    SafeDir::open(site_root)?.edit_file(WP_CONFIG_FILE, &temp, MAX_WP_CONFIG_BYTES, edit)
}

/// Path of the `wp-config.php` in `site_root`.
fn config_path(site_root: &Path) -> String {
    site_root.join(WP_CONFIG_FILE).display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// A `wp-config.php` like the ones e2sp makes.
    const CONFIG: &str = "<?php\n/** Base */\ndefine( 'DB_NAME', 'a' );\nrequire_once ABSPATH . 'wp-settings.php';\n";

    /// A site root with this `wp-config.php`.
    fn site(config: Option<&str>) -> (TempDir, PathBuf) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("site");
        fs::create_dir(&root).unwrap();
        if let Some(config) = config {
            fs::write(root.join(WP_CONFIG_FILE), config).unwrap();
        }
        (tmp, root)
    }

    /// The `wp-config.php` in `root`.
    fn config_in(root: &Path) -> String {
        fs::read_to_string(root.join(WP_CONFIG_FILE)).unwrap()
    }

    /// Nothing but `wp-config.php` is in `root`: no temporary file was left.
    fn assert_nothing_else(root: &Path) {
        let names = fs::read_dir(root).unwrap();
        let names: Vec<_> = names.map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, [WP_CONFIG_FILE]);
    }

    /// PHP runs the guard before anything else of the file, and it tells nothing.
    #[test]
    fn the_guard_is_the_first_thing_that_runs() {
        let closed = with_guard(CONFIG);
        let first = format!("<?php\n{GUARD_BEGIN}\n");
        assert!(closed.starts_with(&first), "{closed}");
        assert!(closed.ends_with(CONFIG.strip_prefix("<?php\n").unwrap()));
        assert_eq!(placeholder(), format!("<?php\n{}", guard()));
        // WP-CLI leaves out the line that loads WordPress; there must be one only.
        assert!(!guard().contains("wp-settings.php"));
        assert!(guard().starts_with(GUARD_BEGIN) && guard().ends_with(&format!("{GUARD_END}\n")));
    }

    #[test]
    fn opening_restores_the_config_exactly() {
        for config in [
            CONFIG,
            "<?php\r\n$a = 1;\r\n",
            "<?php\n",
            "<?php\nno line end",
        ] {
            let open = without_guard(with_guard(config).as_bytes());
            assert_eq!(open.unwrap().unwrap(), config.as_bytes());
            assert_eq!(without_guard(config.as_bytes()).unwrap(), None);
        }
    }

    /// The archive of a mirror may have any sample: the guard still comes first, and
    /// the rest is as it was.
    #[test]
    fn an_unusual_config_gets_a_php_block_of_its_own() {
        for config in ["<?php $a = 1;\n", "<html>\n<?php\n", "", "<?php"] {
            let closed = with_guard(config);
            assert!(closed.starts_with(&format!("<?php\n{GUARD_BEGIN}\n")));
            assert!(closed.ends_with(&format!("{GUARD_END}\n?>\n{config}")));
            let open = without_guard(closed.as_bytes()).unwrap().unwrap();
            assert_eq!(open, format!("<?php\n?>\n{config}").as_bytes());
        }
    }

    /// A guard with other lines inside, e.g. of a later version, is recognised as well.
    #[test]
    fn only_the_two_marker_lines_count() {
        let other = format!("<?php\n {GUARD_BEGIN} \nexit;\n{GUARD_END}\n");
        assert!(has_guard(other.as_bytes()) && is_placeholder(other.as_bytes()));
        let config = format!("{other}$a = 1;\n");
        let config = config.as_bytes();
        assert!(has_guard(config) && !is_placeholder(config));
        assert_eq!(without_guard(config).unwrap().unwrap(), b"<?php\n$a = 1;\n");
    }

    /// Half a guard counts as closed, and only a person can take it out.
    #[test]
    fn an_edited_guard_is_closed_but_cannot_be_opened() {
        let whole = with_guard(CONFIG);
        let swapped = format!("<?php\n{GUARD_END}\n{GUARD_BEGIN}\n");
        for config in [
            whole.replace(GUARD_BEGIN, ""),
            whole.replace(GUARD_END, ""),
            swapped,
        ] {
            assert!(has_guard(config.as_bytes()) && !is_placeholder(config.as_bytes()));
            let (_tmp, root) = site(Some(&config));
            assert!(is_closed(&root) && has_wp_config(&root));
            let error = open_site(&root).unwrap_err().to_string();
            assert!(error.contains("were edited; put"), "{error}");
            assert_eq!(config_in(&root), config);
            assert_nothing_else(&root);
        }
    }

    /// The whole way of a new site: closed without a config, closed with one, open.
    #[test]
    fn a_new_site_is_closed_until_it_is_opened() {
        let (_tmp, root) = site(None);
        assert!(!has_wp_config(&root) && !is_closed(&root));
        // The second time as after a killed run.
        for _ in 0..2 {
            close_new_site(&root).unwrap();
            assert_eq!(config_in(&root), placeholder());
        }
        assert!(!has_wp_config(&root) && is_closed(&root));

        let mode = fs::Permissions::from_mode(0o640);
        fs::set_permissions(root.join(WP_CONFIG_FILE), mode).unwrap();
        write_config(&root, CONFIG, Access::Closed).unwrap();
        assert_eq!(config_in(&root), with_guard(CONFIG));
        assert!(has_wp_config(&root) && is_closed(&root));

        // The second time there is nothing to do.
        for _ in 0..2 {
            open_site(&root).unwrap();
            assert_eq!(config_in(&root), CONFIG);
        }
        assert!(has_wp_config(&root) && !is_closed(&root));
        let meta = fs::metadata(root.join(WP_CONFIG_FILE)).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert_nothing_else(&root);
    }

    #[test]
    fn a_config_for_everybody_has_no_guard() {
        let (_tmp, root) = site(None);
        write_config(&root, CONFIG, Access::Open).unwrap();
        assert_eq!(config_in(&root), CONFIG);
        // `--wp` alone goes on where a killed `--wp --setup` has stopped.
        let (_tmp, root) = site(Some(&placeholder()));
        write_config(&root, CONFIG, Access::Open).unwrap();
        assert_eq!(config_in(&root), CONFIG);
    }

    /// Whoever wrote it: neither closing nor writing replaces a real config, not even a
    /// closed one, and no link is followed.
    #[test]
    fn a_config_of_somebody_else_stays() {
        let closed = with_guard(CONFIG);
        for config in [CONFIG, &closed, ""] {
            let (_tmp, root) = site(Some(config));
            let refused = close_new_site(&root).unwrap_err().to_string();
            assert!(refused.contains("already exists"), "{refused}");
            for access in [Access::Open, Access::Closed] {
                assert!(write_config(&root, "<?php\n", access).is_err());
            }
            assert_eq!(config_in(&root), config);
        }
        let (tmp, root) = site(None);
        let target = tmp.path().join("target.php");
        fs::write(&target, with_guard(CONFIG)).unwrap();
        symlink(&target, root.join(WP_CONFIG_FILE)).unwrap();
        assert!(has_wp_config(&root) && !is_closed(&root));
        assert!(close_new_site(&root).is_err() && open_site(&root).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), with_guard(CONFIG));
    }

    #[test]
    fn a_site_without_a_config_cannot_be_opened() {
        let (_tmp, root) = site(None);
        assert_eq!(
            open_site(&root).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// The probe must know the answer of the guard as it is, and nothing else.
    #[test]
    fn the_answer_of_the_guard_is_known() {
        assert!(guard().contains("\thttp_response_code( 503 );\n"));
        assert!(guard().contains("\texit( \"Service Unavailable\\n\" );\n"));
        assert!(is_guard_answer(503, b"Service Unavailable\n"));
        for (status, body) in [
            (200, "Service Unavailable\n"),
            (503, ""),
            (503, "Service Unavailable\n<html>"),
            (503, "Briefly unavailable for scheduled maintenance."),
        ] {
            assert!(!is_guard_answer(status, body.as_bytes()), "{status} {body}");
        }
    }

    /// Whatever a person has put into a config, e2sp can open it if it was closed, and
    /// does not take it for closed if it was not.
    #[test]
    fn a_config_of_any_encoding_and_size_is_opened() {
        let long = "# long\n".repeat(MAX_WP_CONFIG_SAMPLE_BYTES as usize / 7);
        for extra in [&b"// d\xe9j\xe0 vu\n"[..], b"\0\xff\n", long.as_bytes()] {
            let open = [CONFIG.as_bytes(), extra].concat();
            let closed = [with_guard(CONFIG).as_bytes(), extra].concat();
            let (_tmp, root) = site(None);
            let path = root.join(WP_CONFIG_FILE);
            fs::write(&path, &open).unwrap();
            assert!(!is_closed(&root));
            fs::write(&path, &closed).unwrap();
            assert!(is_closed(&root));
            open_site(&root).unwrap();
            assert_eq!(fs::read(&path).unwrap(), open);
        }
    }
}
