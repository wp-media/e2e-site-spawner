//! acme.sh's record of a domain (`<domain>.conf`): reads it without running it,
//! and changes the one line that says where the next renewal puts its token.
//!
//! No acme.sh command changes the webroot without a new certificate, so e2sp
//! edits the line itself. The file is shell code that acme.sh sources as root:
//! only a path that means nothing to a shell is written, and only over a line that
//! acme.sh itself wrote (`Le_Webroot='<path>'`). Everything else in the file
//! stays, byte for byte.
//!
//! acme.sh has no lock: what e2sp writes while acme.sh renews the same domain may
//! be overwritten.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::constants::SITES_PATH;
use crate::nginx::conf_scan::normalize_config_path;
use crate::nginx::temp_files::temp_file_name;
use crate::utils::fs_atomic::replace_contents;
use crate::utils::untrusted::inline;

/// The setting with the webroot.
const WEBROOT: &str = "Le_Webroot";

/// The largest file of acme.sh that is read. Real ones have a few KB.
const MAX_CONF_BYTES: u64 = 1024 * 1024;

/// Reads a settings file of acme.sh as text; bytes that are not UTF-8 are replaced. See
/// [`read_bytes`].
///
/// # Errors
///
/// See [`read_bytes`].
pub fn read(path: &Path) -> io::Result<String> {
    read_bytes(path).map(|content| String::from_utf8_lossy(&content).into_owned())
}

/// Reads a settings file of acme.sh, never waiting for anything. Follows symlinks, as
/// acme.sh does.
///
/// Opened once, without blocking, and judged by what was opened: a FIFO put there, also
/// at the last moment, would hold up e2sp, and with it the lock of the host.
///
/// # Arguments
///
/// * `path` - A domain conf, or `account.conf`.
///
/// # Errors
///
/// It cannot be read, is no regular file, or is larger than [`MAX_CONF_BYTES`].
fn read_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("it is no regular file"));
    }
    let mut content = Vec::new();
    // One byte more tells "too large" from "exactly at the limit".
    file.take(MAX_CONF_BYTES + 1).read_to_end(&mut content)?;
    if content.len() as u64 > MAX_CONF_BYTES {
        let why = format!("it is larger than {MAX_CONF_BYTES} bytes");
        return Err(io::Error::other(why));
    }
    Ok(content)
}

/// Reads `key` from an acme.sh domain conf without sourcing or evaluating it.
///
/// acme.sh writes one `KEY='value'` line per key (`_save_conf`), escaping a
/// single quote as `'\''`. Anything else — a missing, repeated or unquoted
/// key, or an escaped quote — is treated as unknown, which callers must read
/// as "do not trust".
///
/// # Arguments
///
/// * `conf` - The conf file contents
/// * `key` - The key, e.g. `Le_Webroot`
///
/// # Returns
///
/// * `Some(&str)` - The value of the single `key='value'` line
/// * `None` - The key is absent, repeated or not in the plain quoted form
pub fn value<'a>(conf: &'a str, key: &str) -> Option<&'a str> {
    let mut values = conf
        .lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='));
    let raw = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let value = raw.strip_prefix('\'')?.strip_suffix('\'')?;
    (!value.contains('\'')).then_some(value)
}

/// The webroot in `conf`; `None` if [`value`] does not know it.
pub fn webroot(conf: &str) -> Option<&str> {
    value(conf, WEBROOT)
}

/// Whether `line` mentions the setting with the webroot, in whatever form.
fn is_about_webroot(line: &str) -> bool {
    line.contains(WEBROOT)
}

/// The lines of `conf` about the webroot, in whatever form, that are no comments (pure).
pub fn active_webroot_lines(conf: &str) -> impl Iterator<Item = &str> {
    conf.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| is_about_webroot(line))
}

/// Every directory that the lines about the webroot name, in whatever form, as it is
/// written there (pure).
pub fn webroot_dirs_as_written(conf: &str) -> impl Iterator<Item = &str> {
    active_webroot_lines(conf)
        .flat_map(|line| line.split([',', '=', '\'', '"', ' ', '\t']))
        .filter(|word| word.starts_with('/'))
}

/// [`webroot_dirs_as_written`], each in its shortest spelling (pure): no `//`, `.` or
/// `..`. Symlinks are not looked up.
pub fn webroot_dirs(conf: &str) -> impl Iterator<Item = String> {
    webroot_dirs_as_written(conf).filter_map(|dir| normalize_config_path(dir, "/"))
}

/// `/var/www`: it and what is below it may be open to every local user.
pub fn open_dir() -> &'static Path {
    let sites = Path::new(SITES_PATH);
    sites.parent().unwrap_or(sites)
}

/// Whether a domain conf names a webroot in [`open_dir`], in whatever form (pure).
pub fn writes_into_open_dir(conf: &str) -> bool {
    webroot_dirs(conf).any(|dir| Path::new(&dir).starts_with(open_dir()))
}

/// Whether `path` is `dir` (absolute, in its shortest spelling), maybe with `//`, `/./`
/// or a `/` at the end (pure). Not with `..`, which a symlink can lead elsewhere.
pub fn is_spelling_of(path: &str, dir: &str) -> bool {
    path.starts_with('/')
        && !path.split('/').any(|level| level == "..")
        && normalize_config_path(path, "/").as_deref() == Some(dir)
}

/// Whether acme.sh has nothing to validate the domain with (pure): no
/// `Le_Webroot`, or only empty ones. It keeps every mode there, `dns_cf` or `no`
/// (its own server), too, so every renewal fails then (seen with 3.1.8).
///
/// # Arguments
///
/// * `conf` - The domain conf.
pub fn lacks_validation(conf: &str) -> bool {
    let is_empty = |line: &str| {
        let value = line.split_once('=').map(|(_, value)| value);
        value.is_some_and(|value| value.trim_matches(['\'', '"', ' ', '\t', '\r']).is_empty())
    };
    active_webroot_lines(conf).all(is_empty)
}

/// The names of the certificate (pure): the domain, then the others.
///
/// # Arguments
///
/// * `conf` - The domain conf.
///
/// # Returns
///
/// `None` if [`value`] does not know the domain, or knows no value of a `Le_Alt` that
/// is there. Without other names acme.sh writes `no`.
pub fn names(conf: &str) -> Option<Vec<&str>> {
    let domain = value(conf, "Le_Domain").filter(|domain| !domain.is_empty())?;
    let others = match value(conf, "Le_Alt") {
        None if conf.contains("Le_Alt") => return None,
        None | Some("" | "no") => "",
        Some(others) => others,
    };
    let others = others.split(',').filter(|name| !name.is_empty());
    Some(std::iter::once(domain).chain(others).collect())
}

/// Replaces the webroot `from` by `to` in the file `conf`, atomically. The caller has
/// just read it by [`read`], and so knows that it is a regular file.
///
/// # Arguments
///
/// * `conf` - The domain conf, or one that `acme.sh --remove` renamed.
/// * `from` - The value it has.
/// * `to` - The new one.
///
/// # Errors
///
/// The file is a symlink, cannot be read or replaced, or has no line that e2sp
/// may change ([`with_webroot`]). Then it is unchanged.
pub fn change_webroot(conf: &Path, from: &str, to: &str) -> io::Result<()> {
    let changed = with_webroot(&fs::read(conf)?, from, to)
        .ok_or_else(|| io::Error::other(format!("it has no plain line {}", webroot_line(from))))?;
    replace(conf, &changed)
}

/// The line for a webroot, as acme.sh writes it.
pub fn webroot_line(webroot: &str) -> String {
    format!("{WEBROOT}='{webroot}'")
}

/// `conf` with the webroot `to` instead of `from` (pure).
///
/// # Returns
///
/// `None` unless exactly one line sets the webroot, just as acme.sh writes it and
/// to `from`, nothing else in the file mentions the setting (a second line, maybe
/// indented, could win), and `to` is a path without special characters.
fn with_webroot(conf: &[u8], from: &str, to: &str) -> Option<Vec<u8>> {
    let mentions = conf.windows(WEBROOT.len());
    let mentions = mentions.filter(|text| *text == WEBROOT.as_bytes()).count();
    let is_expected = webroot_lines(conf) == [webroot_line(from).into_bytes()];
    if mentions != 1 || !is_expected || !is_plain_path(to) {
        return None;
    }
    with_webroot_lines(conf, &[webroot_line(to).into_bytes()])
}

/// Whether `path` is absolute and safe in every kind of shell quotes (pure).
fn is_plain_path(path: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    path.starts_with('/') && path.chars().all(is_plain)
}

/// Whether `line` sets the webroot, in whatever form (pure). acme.sh finds the
/// line to replace in the same way.
fn is_webroot_line(line: &[u8]) -> bool {
    line.strip_prefix(WEBROOT.as_bytes())
        .is_some_and(|rest| rest.starts_with(b"="))
}

/// Every line that sets the webroot, without its line end (pure).
fn webroot_lines(conf: &[u8]) -> Vec<Vec<u8>> {
    conf.split(|byte| *byte == b'\n')
        .filter(|line| is_webroot_line(line))
        .map(<[u8]>::to_vec)
        .collect()
}

/// `conf` with `lines` in the place of its webroot lines, one by one; what it has
/// more of is left out (pure).
///
/// # Returns
///
/// `None` if it has fewer of them.
fn with_webroot_lines(conf: &[u8], lines: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut lines = lines.iter();
    let mut changed = Vec::with_capacity(conf.len());
    for line in conf.split_inclusive(|byte| *byte == b'\n') {
        if !is_webroot_line(line) {
            changed.extend_from_slice(line);
        } else if let Some(new) = lines.next() {
            changed.extend_from_slice(new);
            changed.extend(line.strip_suffix(b"\n").map(|_| b'\n'));
        }
    }
    lines.next().is_none().then_some(changed)
}

/// Gives the file `conf` new contents, atomically, with its owner and mode.
///
/// # Errors
///
/// It is no regular file (a symlink is not followed), or cannot be replaced.
fn replace(conf: &Path, content: &[u8]) -> io::Result<()> {
    let meta = fs::symlink_metadata(conf)?;
    if !meta.is_file() {
        return Err(io::Error::other("it is a symlink or no regular file"));
    }
    let name = conf.file_name().unwrap_or_default().to_string_lossy();
    let temp = conf.with_file_name(temp_file_name(&name, std::process::id(), rand::random()));
    replace_contents(conf, &temp, content, &meta)
}

/// The webroot of a registration as it was before a run: `acme.sh --issue`
/// overwrites it before the domain is validated, and keeps that after a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedWebroot {
    /// The domain conf.
    conf: PathBuf,
    /// Its lines that set the webroot: normally one; none in a conf that only
    /// `--install-cert` wrote.
    lines: Vec<Vec<u8>>,
}

impl SavedWebroot {
    /// Remembers what the file `conf` has now.
    ///
    /// # Errors
    ///
    /// It cannot be read.
    pub fn read(conf: PathBuf) -> io::Result<Self> {
        let lines = webroot_lines(&read_bytes(&conf)?);
        Ok(Self { conf, lines })
    }

    /// Puts it back; changes nothing if the file still has it.
    ///
    /// # Returns
    ///
    /// Whether the file had to be changed.
    ///
    /// # Errors
    ///
    /// For people: the file, why, and the line it should have.
    pub fn put_back(&self) -> Result<bool, String> {
        self.try_put_back().map_err(|e| {
            let lines = self.lines.join(&b'\n');
            let lines = inline(&String::from_utf8_lossy(&lines));
            let conf = self.conf.display();
            match &*lines {
                "" => format!("'{conf}': {e}. Remove its line that begins with {WEBROOT}="),
                line => format!("'{conf}': {e}. The line was: {line}"),
            }
        })
    }

    /// [`Self::put_back`] with the bare error.
    fn try_put_back(&self) -> io::Result<bool> {
        let now = read_bytes(&self.conf)?;
        if webroot_lines(&now) == self.lines {
            return Ok(false);
        }
        let before = with_webroot_lines(&now, &self.lines)
            .ok_or_else(|| io::Error::other(format!("it lacks its {WEBROOT} line")))?;
        replace(&self.conf, &before)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    const SITE: &str = "/var/www/html/a.test";
    const NEW: &str = "/var/lib/e2sp/acme";

    /// A conf as acme.sh writes it, with `webroot` in place of that line, and with
    /// bytes that are no UTF-8.
    fn conf(webroot: &str) -> Vec<u8> {
        let head = b"Le_Domain='a.test'\nLe_Alt='no'\n".as_slice();
        let tail = b"\nLe_API='https://ca/dir'\nSAVED_X='\xff $(x) \\'\n".as_slice();
        [head, webroot.as_bytes(), tail].concat()
    }

    #[test]
    fn only_a_regular_file_of_a_sane_size_is_read() {
        let dir = TempDir::new().unwrap();
        let path = file(&dir, "Le_Webroot='/x'");
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        for path in [&path, &link] {
            let text = read(path).unwrap();
            assert_eq!(webroot(&text), Some("/x"));
            assert!(text.contains('\u{fffd}'), "{text}");
        }

        let set_size = |size| {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(size).unwrap();
        };
        set_size(MAX_CONF_BYTES);
        assert!(read(&path).is_ok());
        set_size(MAX_CONF_BYTES + 1);
        let refused = |path: &Path| read(path).unwrap_err().to_string();
        assert!(refused(&path).contains("larger than"));

        // Nor is it remembered.
        assert!(SavedWebroot::read(path.clone()).is_err());

        // Both would never end.
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        for path in [&*fifo, Path::new("/dev/zero"), dir.path()] {
            assert!(refused(path).contains("no regular file"), "{path:?}");
        }
        assert!(read(&dir.path().join("none")).is_err());
    }

    /// A file with [`conf`] of `webroot`, mode `0600`.
    fn file(dir: &TempDir, webroot: &str) -> PathBuf {
        let path = dir.path().join("a.test.conf");
        fs::write(&path, conf(webroot)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    #[test]
    fn every_directory_of_a_webroot_is_found() {
        for (line, expected) in [
            ("Le_Webroot='/a//b/./c/'", &["/a/b/c"][..]),
            ("export Le_Webroot=\"/a,dns_cf,/b/../c\"", &["/a", "/c"]),
            ("Le_Webroot=/a", &["/a"]),
            ("Le_Webroot='dns_cf'", &[]),
            ("# Le_Webroot='/a'", &[]),
            ("Le_Other='/a'", &[]),
        ] {
            assert!(webroot_dirs(line).eq(expected.iter().copied()), "{line}");
        }
    }

    #[test]
    fn another_spelling_is_the_same_directory() {
        for path in [SITE, "/var/www/html/a.test/", "//var/./www//html/a.test/."] {
            assert!(is_spelling_of(path, SITE), "{path}");
        }
        for path in [
            "",
            "var/www/html/a.test",
            "/var/www/html/x/../a.test",
            "/var/www/html/a.test/x",
            "/var/www/html/a.tes",
            "/var/www/html/A.test",
        ] {
            assert!(!is_spelling_of(path, SITE), "{path}");
        }
    }

    #[test]
    fn names_are_the_domain_and_all_others() {
        for (conf, expected) in [
            ("Le_Domain='a.test'\nLe_Alt='no'\n", Some(vec!["a.test"])),
            ("Le_Domain='a.test'\nLe_Alt=''\n", Some(vec!["a.test"])),
            ("Le_Domain='a.test'\n", Some(vec!["a.test"])),
            (
                "Le_Domain='a.test'\nLe_Alt='b.test,*.a.test'\n",
                Some(vec!["a.test", "b.test", "*.a.test"]),
            ),
            // Not known, so nobody may take it for one name.
            ("Le_Domain='a.test'\nLe_Alt=b.test\n", None),
            ("Le_Domain='a.test'\nLe_Alt='no'\nLe_Alt='b.test'\n", None),
            ("Le_Domain=''\nLe_Alt='no'\n", None),
            ("Le_Alt='no'\n", None),
        ] {
            assert_eq!(names(conf), expected, "{conf}");
        }
    }

    #[test]
    fn value_reads_single_quoted_value() {
        assert_eq!(
            value("Le_Domain='a.test'\nLe_Webroot='/x'\n", "Le_Webroot"),
            Some("/x")
        );
        assert_eq!(value("Le_Alt=''", "Le_Alt"), Some(""));
    }

    #[test]
    fn value_ignores_keys_sharing_a_prefix() {
        let conf = "Le_DomainX='evil.com'\nLe_Domain='example.com'\n";
        assert_eq!(value(conf, "Le_Domain"), Some("example.com"));
    }

    #[test]
    fn value_rejects_untrusted_forms() {
        // Missing, unquoted, unterminated, escaped quote (shell code), repeated,
        // and a commented-out key.
        assert_eq!(value("", "Le_Webroot"), None);
        assert_eq!(value("Le_Webroot=/x", "Le_Webroot"), None);
        assert_eq!(value("Le_Webroot='/x", "Le_Webroot"), None);
        assert_eq!(value("Le_Webroot='/x'\\''$(id)'", "Le_Webroot"), None);
        assert_eq!(
            value("Le_Webroot='/x'\nLe_Webroot='/y'", "Le_Webroot"),
            None
        );
        assert_eq!(value("#Le_Webroot='/x'", "Le_Webroot"), None);
    }

    #[test]
    fn with_webroot_changes_only_that_line() {
        let changed = with_webroot(&conf(&webroot_line(SITE)), SITE, NEW).unwrap();
        assert_eq!(changed, conf(&webroot_line(NEW)));
        let back = with_webroot(&changed, NEW, SITE).unwrap();
        assert_eq!(back, conf(&webroot_line(SITE)));
        // The last line, without a line end.
        let changed = with_webroot(b"A='1'\nLe_Webroot='/a'", "/a", "/b").unwrap();
        assert_eq!(changed, b"A='1'\nLe_Webroot='/b'");
    }

    #[test]
    fn with_webroot_refuses_any_other_form() {
        let line = webroot_line(SITE);
        for other in [
            "".to_string(),
            format!("Le_Webroot={SITE}"),
            format!("Le_Webroot=\"{SITE}\""),
            format!("{line} "),
            format!("{line}\r"),
            format!(" {line}"),
            format!("#{line}"),
            format!("{line}\n{line}"),
            format!("{line}\n  Le_Webroot='/x'"),
            format!("{line}\nexport Le_Webroot"),
            webroot_line("dns_cf"),
            webroot_line(&format!("{SITE},{SITE}")),
            webroot_line(&format!("{SITE}/")),
            webroot_line("/srv/x"),
        ] {
            assert_eq!(with_webroot(&conf(&other), SITE, NEW), None, "{other}");
        }
    }

    /// acme.sh sources the file as root.
    #[test]
    fn with_webroot_writes_only_plain_paths() {
        let conf = conf(&webroot_line(SITE));
        for unsafe_path in [
            "", "relative", "/a'b", "/a b", "/a\nb", "/a$b", "/a`b`", "/a\\", "/a\"", "/ä", "/a,/b",
        ] {
            assert_eq!(
                with_webroot(&conf, SITE, unsafe_path),
                None,
                "{unsafe_path}"
            );
        }
    }

    #[test]
    fn change_webroot_replaces_the_file_with_its_mode() {
        let dir = TempDir::new().unwrap();
        let path = file(&dir, &webroot_line(SITE));
        change_webroot(&path, SITE, NEW).unwrap();
        assert_eq!(fs::read(&path).unwrap(), conf(&webroot_line(NEW)));
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn change_webroot_refuses_symlinks_and_unknown_lines() {
        let dir = TempDir::new().unwrap();
        let path = file(&dir, &webroot_line(SITE));
        let error = change_webroot(&path, "/srv/x", NEW).unwrap_err();
        assert!(error.to_string().contains("Le_Webroot='/srv/x'"), "{error}");

        let link = dir.path().join("link.conf");
        symlink(&path, &link).unwrap();
        change_webroot(&link, SITE, NEW).unwrap_err();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read(&path).unwrap(), conf(&webroot_line(SITE)));
        assert!(change_webroot(&dir.path().join("none"), SITE, NEW).is_err());
    }

    /// Whatever the lines were, also in forms that e2sp would never write.
    #[test]
    fn saved_webroot_is_put_back_exactly() {
        let ours = webroot_line(NEW);
        for (before, after) in [
            (webroot_line("/srv/x"), ours.clone()),
            (webroot_line("dns_cf"), ours.clone()),
            ("Le_Webroot=\"$HOME/x\"".to_string(), ours.clone()),
            // acme.sh replaces every line.
            (
                "Le_Webroot='/a'\nLe_Webroot='/b'".to_string(),
                format!("{ours}\n{ours}"),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let path = file(&dir, &before);
            let saved = SavedWebroot::read(path.clone()).unwrap();
            assert_eq!(saved.put_back(), Ok(false));
            fs::write(&path, conf(&after)).unwrap();
            assert_eq!(saved.put_back(), Ok(true));
            assert_eq!(fs::read(&path).unwrap(), conf(&before));
        }
    }

    /// A conf without the line gets rid of the one that `--issue` added.
    #[test]
    fn saved_webroot_removes_an_added_line() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a.test.conf");
        fs::write(&path, "Le_RealKeyPath='/k'\n").unwrap();
        let saved = SavedWebroot::read(path.clone()).unwrap();
        let added = format!("Le_RealKeyPath='/k'\n{}\n", webroot_line(NEW));
        fs::write(&path, added).unwrap();
        assert_eq!(saved.put_back(), Ok(true));
        assert_eq!(fs::read(&path).unwrap(), b"Le_RealKeyPath='/k'\n");

        fs::write(&path, webroot_line(NEW)).unwrap();
        fs::rename(&path, dir.path().join("away")).unwrap();
        let error = saved.put_back().unwrap_err();
        assert!(error.contains("Remove its line"), "{error}");
    }

    #[test]
    fn saved_webroot_that_cannot_be_put_back_is_named() {
        let dir = TempDir::new().unwrap();
        let path = file(&dir, &webroot_line("/srv/x"));
        let saved = SavedWebroot::read(path.clone()).unwrap();
        let moved = dir.path().join("moved");
        fs::write(&path, conf(&webroot_line(NEW))).unwrap();
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        let error = saved.put_back().unwrap_err();
        assert!(error.contains("a.test.conf"), "{error}");
        assert!(
            error.ends_with("The line was: Le_Webroot='/srv/x'"),
            "{error}"
        );
        assert_eq!(fs::read(&moved).unwrap(), conf(&webroot_line(NEW)));

        // The line is gone: nowhere to put it.
        fs::remove_file(&path).unwrap();
        fs::write(&path, "Le_Alt='no'\n").unwrap();
        assert!(saved.put_back().unwrap_err().contains("lacks"));
    }
}
