//! The temporary files through which e2sp replaces a config
//! ([`crate::nginx::overwrite_nginx_file`]): their names, and those that a killed
//! run left. nginx ignores them, as their names do not end in `.conf`.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Characters of the random part of a name: a `u64` in hexadecimal.
const RANDOM_LEN: usize = 16;

/// The name of a temporary file: `.<target>.<pid>.<random>.tmp` (pure).
///
/// # Arguments
///
/// * `target` - Name of the file it will replace.
/// * `pid` - Of this process.
/// * `random` - Makes it unique.
pub fn temp_file_name(target: &str, pid: u32, random: u64) -> String {
    format!(".{target}.{pid}.{random:0RANDOM_LEN$x}.tmp")
}

/// Whether [`temp_file_name`] made `name` for exactly `target` (pure): the
/// target of `.a.test.conf.1.….tmp` is `a.test.conf`, nothing shorter or longer.
fn is_temp_file_of(name: &str, target: &str) -> bool {
    let parts = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(target))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .and_then(|rest| rest.split_once('.'));
    let Some((Ok(pid), Ok(random))) =
        parts.map(|(pid, random)| (pid.parse(), u64::from_str_radix(random, 16)))
    else {
        return false;
    };
    // Parsing is lenient (`+1`, capitals, fewer digits); the name is not.
    temp_file_name(target, pid, random) == name
}

/// The temporary files of a config that a killed run left, sorted.
///
/// Only the caller's host lock tells them from those of a run that is active.
///
/// # Arguments
///
/// * `config` - Path of the config, `<conf.d>/<site>.conf`.
/// * `owner` - User they must belong to: root.
///
/// # Returns
///
/// Regular files with an exact name; a symlink, or a file of somebody else, is
/// not e2sp's.
///
/// # Errors
///
/// The directory cannot be read.
pub fn temp_files_of(config: &Path, owner: u32) -> io::Result<Vec<PathBuf>> {
    let (Some(dir), Some(target)) = (config.parent(), config.file_name().and_then(|n| n.to_str()))
    else {
        return Ok(Vec::new());
    };
    let is_ours = |path: &Path| {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.uid() == owner)
    };
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .is_some_and(|name| is_temp_file_of(name, target))
            && is_ours(&entry.path())
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// A name as e2sp makes it for `a.test`.
    const NAME: &str = ".a.test.conf.42.00000000000000ff.tmp";

    #[test]
    fn names_have_the_shipped_form() {
        assert_eq!(temp_file_name("a.test.conf", 42, 255), NAME);
        let largest = temp_file_name("a.test.conf", u32::MAX, u64::MAX);
        assert!(is_temp_file_of(&largest, "a.test.conf"), "{largest}");
    }

    #[test]
    fn a_name_belongs_to_exactly_one_target() {
        assert!(is_temp_file_of(NAME, "a.test.conf"));
        for other in ["test.conf", "a.test", "b.a.test.conf", "a.test.conf.42", ""] {
            assert!(!is_temp_file_of(NAME, other), "{other}");
        }
        for name in [
            "a.test.conf.42.00000000000000ff.tmp",
            ".a.test.conf.42.00000000000000ff",
            ".a.test.conf.42.ff.tmp",
            ".a.test.conf.42.00000000000000FF.tmp",
            ".a.test.conf.42.000000000000000ff.tmp",
            ".a.test.conf.42.00000000000000fg.tmp",
            ".a.test.conf.+42.00000000000000ff.tmp",
            ".a.test.conf.042.00000000000000ff.tmp",
            ".a.test.conf..00000000000000ff.tmp",
            ".a.test.conf.x.00000000000000ff.tmp",
            ".a.test.conf.42.1.00000000000000ff.tmp",
            ".a.test.conf.deactivated.42.00000000000000ff.tmp",
            ".a.test.conf",
            ".b.a.test.conf.42.00000000000000ff.tmp",
            ".a.test.conf2.42.00000000000000ff.tmp",
            ".a-test.conf.42.00000000000000ff.tmp",
        ] {
            assert!(!is_temp_file_of(name, "a.test.conf"), "{name}");
        }
    }

    #[test]
    fn only_regular_files_of_the_owner_are_found() {
        let tmp = TempDir::new().unwrap();
        let path = |name: &str| tmp.path().join(name);
        let me = fs::metadata(tmp.path()).unwrap().uid();
        let config = path("a.test.conf");
        assert_eq!(
            temp_files_of(&config, me).unwrap(),
            [""; 0].map(PathBuf::from)
        );

        let second = temp_file_name("a.test.conf", 43, 1);
        for file in [
            NAME,
            &second,
            "a.test.conf",
            ".b.test.conf.1.00000000000000ff.tmp",
        ] {
            fs::write(path(file), "").unwrap();
        }
        let link = temp_file_name("a.test.conf", 44, 1);
        std::os::unix::fs::symlink(&config, path(&link)).unwrap();
        fs::create_dir(path(&temp_file_name("a.test.conf", 45, 1))).unwrap();
        let expected = [path(NAME), path(&second)];
        assert_eq!(temp_files_of(&config, me).unwrap(), expected);
        assert_eq!(temp_files_of(&config, me + 1).unwrap().len(), 0);
        assert!(temp_files_of(&path("none/a.test.conf"), me).is_err());
    }
}
