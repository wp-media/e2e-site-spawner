//! Cross-site checks over every config in the Nginx `conf.d` directory.
//!
//! A site's own files ([`crate::nginx::managed`]) are not enough to decide
//! what `delete` / `spawn` may touch: another site can map to the same
//! database (`create_db_name` folds `.` and `-` to `_`, so `a-b.x` and `a.b.x`
//! share `wp_a_b_x`), and a site created before names were lowercased can
//! differ only in letter case. [`crate::nginx::conf_scan::config_site_names`]
//! does the directory read; the other functions are pure.

use std::fs;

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
/// # Arguments
///
/// * `site_name` - The site being deleted.
/// * `configured` - [`config_site_names`]'s result.
pub fn db_drop_decision(site_name: &str, configured: &Result<Vec<String>, String>) -> DbDrop {
    match configured {
        Err(e) => DbDrop::KeepUnknown(e.clone()),
        Ok(names) => match sites_sharing_db(site_name, names) {
            sharers if sharers.is_empty() => DbDrop::Drop,
            sharers => DbDrop::KeepShared(sharers),
        },
    }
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
        assert_eq!(db_drop_decision("solo.x", &configured), DbDrop::Drop);
        assert_eq!(
            db_drop_decision("col.a.x", &configured),
            DbDrop::KeepShared(names(&["col-a.x"]))
        );
        assert_eq!(
            db_drop_decision("x.x", &Err("denied".into())),
            DbDrop::KeepUnknown("denied".into())
        );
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
