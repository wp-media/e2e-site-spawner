//! The configuration as Nginx reads it: `nginx -T` prints every file once, this
//! puts each where it is `include`d (pure).
//!
//! Measured with nginx 1.26: a relative path belongs to the directory of the main
//! file, wherever the `include` is. The header of a file has the path as the
//! `include` gives it (`/etc/nginx/./x//y.conf`). A mask without a match is no
//! error, and a `*` finds no hidden file (glob(3)). The braces of every file
//! balance on their own.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::CString;

use crate::nginx::conf_scan::{dump_sections, normalize_config_path};
use crate::nginx::https_block::{Token, tokenize};

/// Nginx stops at its limit of open files (often 1024). Only a file that includes
/// itself comes near this one, and Nginx loads no such config.
const MAX_DEPTH: usize = 100;

/// A directive.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Directive {
    /// Its name and arguments.
    pub(super) words: Vec<String>,
    /// What is in its `{ }`; `None` for one that ends with `;`.
    pub(super) block: Option<Vec<Directive>>,
}

/// The files that Nginx loads.
pub(super) struct ConfigFiles {
    /// Normalized path and content of each, the main one first.
    files: Vec<(String, Vec<Directive>)>,
    /// What relative paths belong to: the directory of the main file.
    prefix: String,
    /// Those that [`Self::included`] has returned.
    seen: RefCell<BTreeSet<usize>>,
}

impl ConfigFiles {
    /// Parses a dump.
    ///
    /// # Arguments
    ///
    /// * `dump` - From [`crate::nginx::config::dump_nginx_configuration`].
    pub(super) fn of(dump: &str) -> Self {
        let sections = dump_sections(dump);
        let main = sections.first().map_or("", |(file, _)| file);
        let prefix = main.rsplit_once('/').map_or("", |(dir, _)| dir).to_string();
        let parsed = sections.iter().map(|(file, text)| {
            let path = normalize_config_path(file, &prefix).unwrap_or_default();
            (path, parse(text))
        });
        Self {
            files: parsed.collect(),
            prefix,
            seen: RefCell::default(),
        }
    }

    /// Calls `read` with the content of the main file, then of each that no other one
    /// includes. Nginx loads none of the latter: a comment that looks like the header
    /// of a file has cut one in two, and nobody knows where the second part belongs.
    ///
    /// # Errors
    ///
    /// That of `read`.
    pub(super) fn each_top_file<'a, E>(
        &'a self,
        mut read: impl FnMut(&'a [Directive]) -> Result<(), E>,
    ) -> Result<(), E> {
        for (index, (_, content)) in self.files.iter().enumerate() {
            if !self.seen.borrow().contains(&index) {
                read(content)?;
            }
        }
        Ok(())
    }

    /// What counts for every site: the directives of `http`, from whichever file, blocks
    /// like `server` included, but not what is in those (pure).
    ///
    /// # Errors
    ///
    /// See [`Self::included`].
    pub(super) fn for_all_sites(&self) -> Result<Vec<&Directive>, String> {
        let mut found = Vec::new();
        self.each_top_file(|content| self.add_for_all_sites(content, false, 0, &mut found))?;
        Ok(found)
    }

    /// [`Self::for_all_sites`] in `content`.
    ///
    /// # Arguments
    ///
    /// * `in_http` - `content` is in the `http` block.
    /// * `depth` - See [`Self::included`].
    fn add_for_all_sites<'a>(
        &'a self,
        content: &'a [Directive],
        in_http: bool,
        depth: usize,
        found: &mut Vec<&'a Directive>,
    ) -> Result<(), String> {
        for directive in content {
            match (directive.words.as_slice(), &directive.block) {
                ([name, mask], None) if name == "include" => {
                    for file in self.included(mask, depth)? {
                        self.add_for_all_sites(file, in_http, depth + 1, found)?;
                    }
                }
                ([name], Some(inner)) if name == "http" => {
                    self.add_for_all_sites(inner, true, depth, found)?;
                }
                _ if in_http => found.push(directive),
                _ => {}
            }
        }
        Ok(())
    }

    /// The files of an `include`.
    ///
    /// # Arguments
    ///
    /// * `mask` - Its argument.
    /// * `depth` - How many files are being read.
    ///
    /// # Errors
    ///
    /// Too many: a file includes itself.
    pub(super) fn included(&self, mask: &str, depth: usize) -> Result<Vec<&[Directive]>, String> {
        if depth > MAX_DEPTH {
            return Err(format!(
                "the configuration of Nginx has more than {MAX_DEPTH} files that include each other"
            ));
        }
        let mask = normalize_config_path(mask, &self.prefix).unwrap_or_default();
        let is_mask = mask.contains(['*', '?', '[']);
        let is_meant = |path: &str| path == mask || (is_mask && matches_mask(path, &mask));
        let found = self.files.iter().enumerate();
        Ok(found
            .filter(|(_, (path, _))| is_meant(path))
            .map(|(index, (_, content))| {
                self.seen.borrow_mut().insert(index);
                content.as_slice()
            })
            .collect())
    }
}

/// Whether glob(3), which Nginx uses, finds `path` for `mask`.
fn matches_mask(path: &str, mask: &str) -> bool {
    let (Ok(path), Ok(mask)) = (CString::new(path), CString::new(mask)) else {
        return false;
    };
    let flags = libc::FNM_PATHNAME | libc::FNM_PERIOD;
    // SAFETY: both are NUL-terminated strings that live until the call returns, and
    // fnmatch(3) only reads them.
    unsafe { libc::fnmatch(mask.as_ptr(), path.as_ptr(), flags) == 0 }
}

/// The directives of a file. Half a file is read as if the braces that are missing
/// were there.
pub(super) fn parse(text: &str) -> Vec<Directive> {
    let mut words = Vec::new();
    let mut current = Vec::new();
    // The blocks around `current`: the directives before each, and its words.
    let mut outer: Vec<(Vec<Directive>, Vec<String>)> = Vec::new();
    let close = |inner: &mut Vec<Directive>, (mut before, words): (Vec<_>, _)| {
        let block = Some(std::mem::take(inner));
        before.push(Directive { words, block });
        *inner = before;
    };
    for token in tokenize(text) {
        match token {
            Token::Word(word) => words.push(word),
            Token::End => current.push(Directive {
                words: std::mem::take(&mut words),
                block: None,
            }),
            Token::Open => outer.push((std::mem::take(&mut current), std::mem::take(&mut words))),
            Token::Close => {
                words.clear();
                if let Some(around) = outer.pop() {
                    close(&mut current, around);
                }
            }
        }
    }
    while let Some(around) = outer.pop() {
        close(&mut current, around);
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dump of these files.
    fn dump(files: &[(&str, &str)]) -> ConfigFiles {
        let sections = files
            .iter()
            .map(|(file, text)| format!("# configuration file {file}:\n{text}\n"));
        ConfigFiles::of(&sections.collect::<String>())
    }

    /// The first words of all simple directives, in the order in which Nginx reads
    /// them; `|` begins another top file.
    fn read(files: &ConfigFiles) -> Result<String, String> {
        fn names(
            files: &ConfigFiles,
            content: &[Directive],
            depth: usize,
        ) -> Result<String, String> {
            let mut found = String::new();
            for Directive { words, block } in content {
                found += &match (words.as_slice(), block) {
                    ([name, mask], None) if name == "include" => {
                        let mut all = String::new();
                        for file in files.included(mask, depth)? {
                            all += &names(files, file, depth + 1)?;
                        }
                        all
                    }
                    (_, Some(block)) => format!("{{{}}}", names(files, block, depth)?),
                    (words, None) => words[0].clone(),
                };
            }
            Ok(found)
        }
        let mut found = Vec::new();
        files.each_top_file(|content| {
            found.push(names(files, content, 0)?);
            Ok::<(), String>(())
        })?;
        Ok(found.join("|"))
    }

    #[test]
    fn a_file_is_read_wherever_it_is_included() {
        let main = "a; include 's/x.conf'; b { include /etc/nginx/./s//x.conf; c; } d;";
        // Relative to the main file, not to the file with the `include`.
        let files = dump(&[
            ("/etc/nginx/nginx.conf", main),
            ("/etc/nginx/s/x.conf", "x; include s/y; z;"),
            ("/etc/nginx/s/y", "y;"),
        ]);
        assert_eq!(read(&files).unwrap(), "axyz{xyzc}d");
    }

    #[test]
    fn a_mask_finds_what_glob_finds() {
        let names = [
            "/n/d/a.conf",
            "/n/d/b.conf",
            "/n/d/b.conf.old",
            "/n/d/.h.conf",
            "/n/e/a.conf",
            "/n/e/f/a.conf",
        ];
        for (mask, expected) in [
            ("d/*.conf", "01"),
            ("d/*.conf*", "012"),
            ("d//./?.conf", "01"),
            ("/n/d/[!a].conf", "1"),
            ("d/.*.conf", "3"),
            ("*/a.conf", "04"),
            ("d/a.conf", "0"),
            ("d/a", ""),
            ("none/*.conf", ""),
            ("*.conf", ""),
        ] {
            let contents: Vec<_> = (0..names.len()).map(|i| format!("{i};")).collect();
            let main = format!("include {mask};");
            let mut all = vec![("/n/nginx.conf.main", main.as_str())];
            all.extend(names.into_iter().zip(contents.iter().map(String::as_str)));
            let found = read(&dump(&all)).unwrap();
            assert_eq!(found.split('|').next(), Some(expected), "{mask}");
        }
    }

    /// Such a comment cuts the file. Nothing of it may get lost.
    #[test]
    fn what_nobody_includes_is_read_on_its_own() {
        let files = dump(&[
            ("/n/nginx.conf", "a; b { c;"),
            ("/pasted.conf", "d; include x; } e;"),
            ("/n/x", "x;"),
        ]);
        assert_eq!(read(&files).unwrap(), "a{c}|dxe");
        assert_eq!(read(&dump(&[])).unwrap(), "");
    }

    #[test]
    fn what_counts_for_all_sites_is_found_in_every_file() {
        let main = "user x; events { a; } stream { b; } http { c; include d/*; server { x; } }";
        let files = dump(&[
            ("/n/nginx.conf", main),
            ("/n/d/1", "d; server { x; include y; } map $a $b { x y; }"),
            ("/n/d/2", "e; include y;"),
            ("/n/y", "y;"),
        ]);
        let found = files.for_all_sites().unwrap();
        let names: Vec<_> = found.iter().map(|d| d.words[0].as_str()).collect();
        assert_eq!(names, ["c", "d", "server", "map", "e", "y", "server"]);
        let itself = dump(&[
            ("/n/nginx.conf", "http { include x; }"),
            ("/n/x", "include x;"),
        ]);
        assert!(itself.for_all_sites().is_err());
    }

    /// Nginx loads no such config; this must end all the same.
    #[test]
    fn a_file_that_includes_itself_is_an_error() {
        for mask in ["x", "[x]*"] {
            let include = format!("include {mask}; include {mask};");
            let files = dump(&[("/n/nginx.conf", &include), ("/n/x", &include)]);
            assert!(read(&files).unwrap_err().contains("include each other"));
        }
    }
}
