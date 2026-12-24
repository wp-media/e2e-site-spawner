//! Golden files: the exact human output of e2sp, one file per stream
//! (`tests/golden/human/<case>.{stdout,stderr}`), compared in full. The same for
//! documents and logs of `--json` (`tests/golden/json/<command>/`).
//!
//! - Values that differ between runs are masked ([`mask`]), each by a tight
//!   pattern, so a changed length or character is still a difference.
//! - `E2SP_UPDATE_GOLDEN=1` rewrites the files; such a run always fails, so it
//!   can never pass as a check. Review the `git diff`, then run without it.
//! - Not checked: how stdout and stderr interleave. They are separate pipes, so
//!   only the order within each stream is known.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::LazyLock;

use regex::Regex;

/// Env var that rewrites the golden files; only the exact value `1` counts.
pub const UPDATE_ENV: &str = "E2SP_UPDATE_GOLDEN";

/// Stands for the e2sp path (it depends on the build directory).
const PROGRAM_MASK: &str = "<E2SP>";

/// Stands for a generated password.
const PASSWORD_MASK: &str = "<PASSWORD>";

/// Shortest run of letters and digits treated as a possible secret. The
/// longest one in e2sp's own texts is `administrator` (13), apart from
/// [`KNOWN_RUNS`].
const SECRET_RUN: usize = 16;

/// Longer runs in e2sp's own texts: the host of the WP-CLI download, and the
/// random part in the names of the temporary configs that a test makes.
const KNOWN_RUNS: [&str; 2] = ["githubusercontent", "0123456789abcdef"];

/// Prefix nginx puts before its messages: date, time, level, pid#tid.
static NGINX_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?m)^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} \[(notice|warn)\] \d+#\d+: ")
});

/// A generated password: 24 letters or digits between its label and note.
static PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?m)^(  Password: )[A-Za-z0-9]{24}(  \(generated; )"));

/// The WP-CLI version in the preflight line.
static WP_CLI_VERSION: LazyLock<Regex> = LazyLock::new(|| regex(r"\(WP-CLI \d+\.\d+\.\d+\)"));

/// A generated password in a `--json` document: 24 letters or digits.
static JSON_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"("password":")[A-Za-z0-9]{24}(","password_source":"generated")"#));

/// The version of e2sp in a `--json` document.
static JSON_VERSION: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"("e2sp_version":")\d+\.\d+\.\d+(")"#));

/// Compiles one of the constant patterns above.
fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid pattern")
}

/// The name of the file that asks nginx for challenges: 43 letters or digits.
static CHALLENGE_FILE: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(/\.well-known/acme-challenge/)[A-Za-z0-9]{43}\b"));

/// Replaces what differs between runs or machines: the path `program`, the
/// date and process id of nginx's messages, generated passwords, the name of a
/// challenge file and the versions of WP-CLI and, in a document, e2sp. Everything else stays.
pub fn mask(text: &str, program: &str) -> String {
    let text = text.replace(program, PROGRAM_MASK);
    let text = NGINX_PREFIX.replace_all(&text, "<DATE> [$1] <PID>: ");
    let text = PASSWORD.replace_all(&text, format!("${{1}}{PASSWORD_MASK}${{2}}"));
    let text = JSON_PASSWORD.replace_all(&text, format!("${{1}}{PASSWORD_MASK}${{2}}"));
    let text = JSON_VERSION.replace_all(&text, "${1}<VERSION>${2}");
    let text = WP_CLI_VERSION.replace_all(&text, "(WP-CLI <VERSION>)");
    let text = CHALLENGE_FILE.replace_all(&text, "${1}<FILE>");
    text.into_owned()
}

/// First line of `masked` that may hold a real password: something other than
/// the mask or a profile's name after `Password:`, or [`SECRET_RUN`] letters
/// and digits in a row that are none of [`KNOWN_RUNS`]. Such text never goes into a golden file.
fn possible_secret(masked: &str) -> Option<&str> {
    let unmasked_password = |line: &str| {
        line.split_once("Password: ").is_some_and(|(_, value)| {
            !value.starts_with(PASSWORD_MASK) && !value.starts_with("from profile '")
        })
    };
    let long_run = |line: &str| {
        line.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|run| run.len() >= SECRET_RUN && !KNOWN_RUNS.contains(&run))
    };
    masked
        .lines()
        .find(|line| unmasked_password(line) || long_run(line))
}

/// `line` with colours, line ends and other invisible characters escaped.
fn visible(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\'' | '"' => c.to_string(),
            _ => c.escape_debug().to_string(),
        })
        .collect()
}

/// Readable difference of two texts, or `None` if they are equal: the changed
/// lines (`-` golden, `+` actual) between the common start and end, with up to
/// two unchanged lines around them. Changed lines are escaped, so colours, line
/// ends and trailing spaces are visible.
fn diff(golden: &str, actual: &str) -> Option<String> {
    if golden == actual {
        return None;
    }
    let old: Vec<&str> = golden.split_inclusive('\n').collect();
    let new: Vec<&str> = actual.split_inclusive('\n').collect();
    let shortest = old.len().min(new.len());
    let start = (0..shortest).take_while(|&i| old[i] == new[i]).count();
    let end = (1..=shortest - start)
        .take_while(|&i| old[old.len() - i] == new[new.len() - i])
        .count();

    let unchanged = |line: &&str| format!("  {}", line.trim_end_matches('\n'));
    let changed = |sign: char| move |line: &&str| format!("{sign} {}", visible(line));
    let mut lines = vec![format!("  @@ line {} @@", start + 1)];
    lines.extend(old[start.saturating_sub(2)..start].iter().map(unchanged));
    lines.extend(old[start..old.len() - end].iter().map(changed('-')));
    lines.extend(new[start..new.len() - end].iter().map(changed('+')));
    lines.extend(old[old.len() - end..].iter().take(2).map(unchanged));
    Some(lines.join("\n"))
}

/// Golden files of one directory, and what to do with them.
pub struct Golden {
    dir: PathBuf,
    program: String,
    update: bool,
    problems: usize,
}

impl Golden {
    /// Compares `output` with the golden files of `case` (letters, digits and
    /// `-`) and its exit code with `code`. Every problem is printed and
    /// counted; [`golden_test`] fails at the end, so one run shows them all.
    pub fn check(&mut self, case: &str, code: i32, output: &Output) {
        for problem in self.problems_of(case, code, output) {
            eprintln!("{problem}\n");
            self.problems += 1;
        }
    }

    /// The problems of one case: a wrong exit code, then one per stream.
    fn problems_of(&self, case: &str, code: i32, output: &Output) -> Vec<String> {
        let mut problems = Vec::new();
        if output.status.code() != Some(code) {
            let status = output.status;
            problems.push(format!("{case}: expected exit code {code}, got {status}"));
        }
        for (stream, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            let file = self.dir.join(format!("{case}.{stream}"));
            let result = match std::str::from_utf8(bytes) {
                Err(e) => Err(format!("output is not UTF-8: {e}")),
                Ok(text) if self.update => rewrite(&file, &mask(text, &self.program)),
                Ok(text) => compare(&file, &mask(text, &self.program)),
            };
            if let Err(problem) = result {
                problems.push(format!("{case}.{stream}: {problem}"));
            }
        }
        problems
    }
}

/// Compares `actual` with the golden `file`.
fn compare(file: &Path, actual: &str) -> Result<(), String> {
    let golden = std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read {}: {e}\n{actual}", file.display()))?;
    match diff(&golden, actual) {
        None => Ok(()),
        Some(diff) => Err(format!("differs (- golden, + actual)\n{diff}")),
    }
}

/// Writes `actual` to the golden `file` if it differs, and says so as an
/// error. Refuses text with a [`possible_secret`]. The file gets the owner of
/// its directory: the Docker runs are root, the repository is not.
fn rewrite(file: &Path, actual: &str) -> Result<(), String> {
    if let Some(line) = possible_secret(actual) {
        return Err(format!("not written, may hold a password: {line}"));
    }
    if std::fs::read_to_string(file).is_ok_and(|golden| golden == actual) {
        return Ok(());
    }
    let write = || {
        std::fs::write(file, actual)?;
        let dir = std::fs::metadata(file.parent().unwrap_or(file))?;
        use std::os::unix::fs::MetadataExt;
        std::os::unix::fs::chown(file, Some(dir.uid()), Some(dir.gid()))
    };
    write().map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    Err("rewritten".to_string())
}

/// Whether an [`UPDATE_ENV`] value asks for a rewrite.
fn is_update_value(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| v == "1")
}

/// Runs `test` with the golden files in `dir` for the binary `program`.
///
/// # Panics
/// If a [`Golden::check`] found a problem, and after every [`UPDATE_ENV`] run.
pub fn golden_test(dir: &Path, program: &str, test: impl FnOnce(&mut Golden)) {
    let update = is_update_value(std::env::var_os(UPDATE_ENV).as_deref());
    run_golden_test(dir, program, update, test);
}

/// [`golden_test`] with the update mode as an argument.
fn run_golden_test(dir: &Path, program: &str, update: bool, test: impl FnOnce(&mut Golden)) {
    let mut golden = Golden {
        dir: dir.to_path_buf(),
        program: program.to_string(),
        update,
        problems: 0,
    };
    test(&mut golden);
    assert!(
        !update,
        "{UPDATE_ENV}=1 rewrites golden files instead of checking them: review `git diff`, then run without it"
    );
    assert!(
        golden.problems == 0,
        "{} golden problem(s), see above. If the new output is intended, rerun with {UPDATE_ENV}=1 (docker/README.md)",
        golden.problems
    );
}

/// The cases a test file compares: the first argument of every `.check(` call
/// in its `source`, which must be a string literal.
///
/// # Panics
/// On another kind of argument, or one that is no plain file name.
fn cases_in(source: &str) -> Vec<&str> {
    source
        .split(".check(")
        .skip(1)
        .map(|call| {
            let case = call.trim_start().strip_prefix('"');
            let case = case.and_then(|rest| rest.split('"').next());
            case.filter(|c| {
                !c.is_empty() && c.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            })
            .unwrap_or_else(|| panic!("no literal case name in: .check({:.40}", call))
        })
        .collect()
}

/// What is wrong with the files in `dir` for the test file `source`: a case
/// used twice, a missing file, a file no case uses, a [`possible_secret`].
pub fn directory_problems(dir: &Path, source: &str) -> Vec<String> {
    let mut expected: Vec<String> = cases_in(source)
        .iter()
        .flat_map(|case| [format!("{case}.stderr"), format!("{case}.stdout")])
        .collect();
    expected.sort();
    let mut problems: Vec<String> = expected
        .windows(2)
        .filter(|pair| pair[0] == pair[1])
        .map(|pair| format!("{}: case used twice", pair[0]))
        .collect();
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .expect("golden directory")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    let missing = expected.iter().filter(|name| !found.contains(name));
    problems.extend(missing.map(|name| format!("{name}: missing")));
    for name in &found {
        if !expected.contains(name) {
            problems.push(format!("{name}: no test uses it, delete it"));
        }
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        if possible_secret(&text).is_some() {
            problems.push(format!("{name}: may hold a password"));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    /// 24 letters and digits, like a generated password.
    const PASS: &str = "Abcdefghijkl0123456789xZ";

    /// An [`Output`] with the given exit code and streams.
    fn output(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    /// Runs one check of case `a` in `dir`; returns the panic message, if any.
    fn failure(dir: &Path, update: bool, code: i32, out: Output) -> Option<String> {
        let run = || run_golden_test(dir, "/bin/e2sp", update, |g| g.check("a", code, &out));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).err()?;
        Some(*panic.downcast::<String>().expect("formatted message"))
    }

    #[test]
    fn mask_replaces_the_program_path() {
        assert_eq!(
            mask(
                "$ sudo /t/debug/e2sp list\n$ /t/debug/e2sp list",
                "/t/debug/e2sp"
            ),
            "$ sudo <E2SP> list\n$ <E2SP> list"
        );
    }

    #[test]
    fn mask_replaces_only_the_varying_part_of_an_nginx_line() {
        assert_eq!(
            mask(
                "2026/12/22 18:42:21 [notice] 82#82: signal process started\n",
                "/p"
            ),
            "<DATE> [notice] <PID>: signal process started\n"
        );
        for other in [
            "2026/12/22 18:42:21 [emerg] 82#82: x",
            "2026-12-22 18:42:21 [warn] 82#82: x",
            "a 2026/12/22 18:42:21 [warn] 82#82: x",
        ] {
            assert_eq!(mask(other, "/p"), other);
        }
    }

    #[test]
    fn mask_replaces_exactly_24_password_characters() {
        let line = |password: &str| format!("  Password: {password}  (generated; shown only once)");
        assert_eq!(mask(&line(PASS), "/p"), line("<PASSWORD>"));
        let (short, long) = (&PASS[1..], format!("{PASS}a"));
        let symbol = PASS.replace('0', "-");
        for other in [short, &long, &symbol] {
            assert_eq!(mask(&line(other), "/p"), line(other));
        }
        let relabelled = format!("  Pass: {PASS}  (generated; shown only once)");
        assert_eq!(mask(&relabelled, "/p"), relabelled);
    }

    /// Only a generated password of the exact length, and only as `password`.
    #[test]
    fn mask_replaces_passwords_and_version_of_a_document() {
        let user = |field: &str, password: &str, source: &str| {
            format!(r#"{{"{field}":"{password}","password_source":"{source}"}}"#)
        };
        assert_eq!(
            mask(&user("password", PASS, "generated"), "/p"),
            user("password", "<PASSWORD>", "generated")
        );
        for other in [
            user("password", PASS, "profile"),
            user("password", &PASS[1..], "generated"),
            user("email", PASS, "generated"),
        ] {
            assert_eq!(mask(&other, "/p"), other);
        }
        assert_eq!(
            mask(r#"{"schema_version":1,"e2sp_version":"0.2.0"}"#, "/p"),
            r#"{"schema_version":1,"e2sp_version":"<VERSION>"}"#
        );
    }

    #[test]
    fn mask_replaces_the_name_of_a_challenge_file() {
        let url = |name: &str| format!("'http://a.test/.well-known/acme-challenge/{name}' x");
        let name = "Ab3".repeat(14) + "Z";
        assert_eq!(mask(&url(&name), "/p"), url("<FILE>"));
        for other in [&name[1..], &(name.clone() + "9"), ""] {
            assert_eq!(mask(&url(other), "/p"), url(other));
        }
    }

    #[test]
    fn mask_replaces_the_wp_cli_version() {
        assert_eq!(
            mask("passed (WP-CLI 3.0.1)", "/p"),
            "passed (WP-CLI <VERSION>)"
        );
        assert_eq!(mask("passed (WP-CLI 3.0)", "/p"), "passed (WP-CLI 3.0)");
    }

    #[test]
    fn possible_secret_finds_unmasked_passwords() {
        for clean in [
            "",
            "  Password: <PASSWORD>  (generated; shown only once)",
            "  Password: from profile 'qa'",
            "  Role:     administrator",
        ] {
            assert_eq!(possible_secret(clean), None);
        }
        let relabelled = format!("ok\nPass={PASS}");
        for secret in ["  Password: short", &relabelled] {
            assert_eq!(possible_secret(secret), secret.lines().last());
        }
    }

    /// A known run is excused only as a whole, not as a part of a longer one.
    #[test]
    fn possible_secret_excuses_known_runs() {
        assert_eq!(possible_secret("https://raw.githubusercontent.com/x"), None);
        assert!(possible_secret("githubusercontent7").is_some());
        let beside = format!("githubusercontent {PASS}");
        assert!(possible_secret(&beside).is_some());
    }

    #[test]
    fn diff_shows_changed_lines_with_context() {
        assert_eq!(diff("a\n", "a\n"), None);
        assert_eq!(
            diff("1\n2\n3\nold\n5\n6\n7\n", "1\n2\n3\nnew \n5\n6\n7\n").unwrap(),
            "  @@ line 4 @@\n  2\n  3\n- old\\n\n+ new \\n\n  5\n  6"
        );
    }

    #[test]
    fn diff_shows_added_lines_line_ends_and_colours() {
        assert_eq!(diff("", "a\n").unwrap(), "  @@ line 1 @@\n+ a\\n");
        assert_eq!(
            diff("a\na\n", "a\n").unwrap(),
            "  @@ line 2 @@\n  a\n- a\\n"
        );
        assert_eq!(diff("a\n", "a").unwrap(), "  @@ line 1 @@\n- a\\n\n+ a");
        assert!(
            diff("ok", "\u{1b}[1mok")
                .unwrap()
                .contains("+ \\u{1b}[1mok")
        );
    }

    #[test]
    fn visible_escapes_only_what_cannot_be_seen() {
        assert_eq!(
            visible("✓ 'a' \"b\"\t\u{1b}[0m\r\n"),
            "✓ 'a' \"b\"\\t\\u{1b}[0m\\r\\n"
        );
    }

    #[test]
    fn only_the_value_one_updates() {
        assert!(is_update_value(Some(OsStr::new("1"))));
        for other in ["", "0", "true", "11"] {
            assert!(!is_update_value(Some(OsStr::new(other))), "{other:?}");
        }
        assert!(!is_update_value(None));
    }

    #[test]
    fn a_check_fails_on_exit_code_stdout_stderr_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let problems = |code, out| failure(dir.path(), false, code, out);
        assert!(
            problems(0, output(0, "o", "e"))
                .unwrap()
                .starts_with("2 golden")
        );
        std::fs::write(dir.path().join("a.stdout"), "o").unwrap();
        std::fs::write(dir.path().join("a.stderr"), "e").unwrap();
        assert_eq!(problems(0, output(0, "o", "e")), None);
        for different in [
            output(1, "o", "e"),
            output(0, "O", "e"),
            output(0, "o", "E"),
        ] {
            assert!(problems(0, different).unwrap().starts_with("1 golden"));
        }
    }

    #[test]
    fn an_update_writes_the_masked_text_and_always_fails() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..2 {
            let message = failure(dir.path(), true, 0, output(0, "/bin/e2sp x", "")).unwrap();
            assert!(message.contains("review `git diff`"), "{message}");
        }
        let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
        assert_eq!(
            (read("a.stdout"), read("a.stderr")),
            ("<E2SP> x".into(), String::new())
        );
    }

    #[test]
    fn an_update_never_writes_a_possible_password() {
        let dir = tempfile::tempdir().unwrap();
        assert!(failure(dir.path(), true, 0, output(0, PASS, "")).is_some());
        assert!(!dir.path().join("a.stdout").exists());
        assert!(dir.path().join("a.stderr").exists());
    }

    #[test]
    fn cases_come_from_every_check_call() {
        assert_eq!(
            cases_in("g.check(\"a\", 0, &x);\ng.check(\n    \"b-1\",\n    1, &y)"),
            ["a", "b-1"]
        );
        for bad in [
            "g.check(name, 0)",
            "g.check(\"../a\", 0)",
            "g.check(\"\", 0)",
        ] {
            assert!(std::panic::catch_unwind(|| cases_in(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn directory_problems_names_missing_orphaned_doubled_and_secret_files() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("a.stdout", "ok");
        write("a.stderr", "");
        assert!(directory_problems(dir.path(), "g.check(\"a\", 0)").is_empty());
        write("old.stdout", PASS);
        assert_eq!(
            directory_problems(
                dir.path(),
                "g.check(\"a\", 0) g.check(\"a\", 0) g.check(\"b\", 0)"
            ),
            [
                "a.stderr: case used twice",
                "a.stdout: case used twice",
                "b.stderr: missing",
                "b.stdout: missing",
                "old.stdout: no test uses it, delete it",
                "old.stdout: may hold a password",
            ]
        );
    }
}
