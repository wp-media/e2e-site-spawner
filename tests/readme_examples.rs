//! The guide "Use from scripts and agents" in README.md, checked against the
//! program: every shell example runs as written, every JSON example passes the
//! strict reader, and every published code and command is documented.
//!
//! A shell example is a block that is not `json`, whatever it is called, with the line `<!-- example: <name> -->`
//! before it. Its text is taken from the README when the test runs, so a changed
//! example is tested without a change here.

/// Strict reader of the document.
#[path = "support/json.rs"]
mod json;
/// Runs, guards and failures shared with the other root tests.
#[path = "support/spawn_env.rs"]
mod spawn_env;
/// Root-test gates shared with `tests/integration_tests.rs`.
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};

use serde_json::Value;

use json::{
    DeleteResult, ListResult, MigrationResult, PasswordSource, SpawnResult, ToggleResult,
    UpdateResult,
};
use spawn_env::*;
use support::{e2e_image_or_skip, fake_acme_or_skip, root_test_lock};

/// The document under test.
const README: &str = include_str!("../README.md");

/// Heading of the guide.
const GUIDE: &str = "\n## Use from scripts and agents\n";

/// Every example, each with a root test below that takes all its branches.
const EXAMPLES: [&str; 8] = [
    "call",
    "complete",
    "done-flags",
    "finish-setup",
    "list",
    "mask",
    "migrate",
    "recover",
];

// ===== Reading the README =====

/// The guide, up to the next chapter.
fn guide() -> &'static str {
    let (_, guide) = README.split_once(GUIDE).expect("the guide");
    guide.split_once("\n## ").map_or(guide, |(guide, _)| guide)
}

/// A fenced block of the guide.
struct Block {
    /// Its language.
    language: &'static str,
    /// The line before it, without white space around it.
    before: &'static str,
    /// Its text, without the indentation of the fence.
    text: String,
}

impl Block {
    /// Whether it is a shell example: all that is not JSON has to be run.
    fn is_shell(&self) -> bool {
        self.language != "json"
    }
}

/// The fenced blocks of `markdown`, in order.
fn blocks(markdown: &'static str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut before = "";
    let mut lines = markdown.lines();
    while let Some(line) = lines.next() {
        if let Some((indent, language)) = line.split_once("```") {
            let text = lines
                .by_ref()
                .take_while(|line| line.trim() != "```")
                .map(|line| line.strip_prefix(indent).unwrap_or(line).to_string() + "\n")
                .collect();
            blocks.push(Block {
                language,
                before,
                text,
            });
        }
        before = line.trim();
    }
    blocks
}

/// The shell examples of the guide by name; one without a name is `""`.
fn examples() -> BTreeMap<&'static str, String> {
    let shell = blocks(guide()).into_iter().filter(Block::is_shell);
    let named = shell.map(|block| {
        let name = block.before.strip_prefix("<!-- example: ");
        let name = name.and_then(|name| name.strip_suffix(" -->"));
        (name.unwrap_or(""), block.text)
    });
    named.collect()
}

/// A row of a table that explains codes.
struct CodeRow {
    /// The kind of its codes, as in `golden/json/codes.txt`.
    kind: &'static str,
    /// Its codes, from the first column.
    codes: Vec<&'static str>,
    /// The commands they come from, if the table has a column for that.
    from: Option<&'static str>,
    /// The last column.
    explanation: &'static str,
}

/// The rows of every table in `markdown` whose first column has codes of errors
/// or warnings.
fn code_rows(markdown: &'static str) -> Vec<CodeRow> {
    let mut rows = Vec::new();
    let mut header: Option<Vec<&str>> = None;
    for line in markdown.lines() {
        let Some(row) = line.strip_prefix('|') else {
            header = None;
            continue;
        };
        let cells: Vec<&str> = row
            .trim_end_matches('|')
            .split(" | ")
            .map(str::trim)
            .collect();
        let Some(header) = &header else {
            header = Some(cells);
            continue;
        };
        let kind = match header[0] {
            "`error.code`" => "error",
            "`warnings[].code`" => "warning",
            _ => continue,
        };
        // The line below the header.
        if cells[0].starts_with("---") {
            continue;
        }
        let has_from = header[1] == "From";
        // Elsewhere other words follow, e.g. "`x`, `rollback` set".
        let codes = quoted(cells[0]).take(if has_from { usize::MAX } else { 1 });
        rows.push(CodeRow {
            kind,
            codes: codes.collect(),
            from: has_from.then(|| cells[1]),
            explanation: cells[cells.len() - 1],
        });
    }
    rows
}

/// The words between backticks in `text`.
fn quoted(text: &'static str) -> impl Iterator<Item = &'static str> {
    text.split('`').skip(1).step_by(2)
}

/// The codes of `kind` in `golden/json/codes.txt`.
fn published(kind: &str) -> BTreeSet<&'static str> {
    let lines = include_str!("golden/json/codes.txt").lines();
    let codes = lines.filter_map(|line| line.strip_prefix(kind)?.strip_prefix(' '));
    codes.collect()
}

/// The commands that a cell "From" names: `all`, `all but`, commands with or
/// without a flag, or a flag alone. Panics if it says anything else.
fn commands_from(cell: &str) -> BTreeSet<String> {
    let all: BTreeSet<String> = json::commands(E2SP).into_iter().collect();
    let mut named = BTreeSet::new();
    for word in cell.split('`').skip(1).step_by(2) {
        match word.split(' ').next().unwrap() {
            "--ssl" | "--setup" => named.extend(["spawn", "update"].map(String::from)),
            command if all.contains(command) => {
                named.insert(command.to_string());
            }
            other => panic!("{other} in {cell}"),
        }
    }
    if cell.starts_with("all but ") {
        all.difference(&named).cloned().collect()
    } else if cell == "all" {
        all
    } else {
        assert!(!named.is_empty(), "{cell}");
        named
    }
}

/// Kind, code and commands of every row with a column "From". Where that has as
/// many parts between `;` as there are codes, each part is about one of them.
fn origins() -> BTreeMap<(&'static str, &'static str), BTreeSet<String>> {
    let mut origins = BTreeMap::new();
    for row in code_rows(guide()) {
        let Some(from) = row.from else { continue };
        let parts: Vec<&str> = from.split(';').map(str::trim).collect();
        for (i, code) in row.codes.iter().enumerate() {
            let of_code = if parts.len() == row.codes.len() {
                parts[i]
            } else {
                from
            };
            let twice = origins.insert((row.kind, *code), commands_from(of_code));
            assert_eq!(twice, None, "{code} has two rows");
        }
    }
    origins
}

/// `(kind, code)` of the error, the warnings and the sites of `migrate-acme` in
/// `document`.
fn codes_of(document: &Value) -> Vec<(&'static str, String)> {
    let code = |kind, value: &Value| Some((kind, value["code"].as_str()?.to_string()));
    let warnings = document["warnings"].as_array().expect("warnings");
    let warnings = warnings.iter().filter_map(|w| code("warning", w));
    let sites = document["result"]["sites"].as_array().into_iter().flatten();
    let sites = sites.filter_map(|site| code("error", site));
    code("error", &document["error"])
        .into_iter()
        .chain(warnings)
        .chain(sites)
        .collect()
}

/// `value` as a run that ended with it would print it, by this version.
fn as_output(mut value: Value) -> Output {
    value["e2sp_version"] = env!("CARGO_PKG_VERSION").into();
    let code = i32::from(value["ok"] == false);
    Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: format!("{value}\n").into_bytes(),
        stderr: Vec::new(),
    }
}

// ===== Without root =====

/// Each shell example has a name and a test, and no `jq` program hides in the
/// text, where nothing would run it.
#[test]
fn every_shell_example_is_tested() {
    let shell = blocks(guide()).iter().filter(|b| b.is_shell()).count();
    assert_eq!(shell, EXAMPLES.len(), "an example without a name or a test");
    assert!(examples().into_keys().eq(EXAMPLES));
    assert!(!guide().contains("`jq -"), "move it to an example");
    // `blocks` does not know the other kind of fence.
    assert!(!guide().contains("~~~"), "use ``` for a block");
}

#[test]
fn blocks_reads_language_line_before_and_indented_text() {
    let found =
        blocks("a\n<!-- x -->\n```bash\n1\n  2\n```\n\n  - b\n  ```json\n  {\n  }\n  ```\n");
    let found: Vec<_> = found
        .iter()
        .map(|b| (b.language, b.before, &*b.text))
        .collect();
    let expected = [
        ("bash", "<!-- x -->", "1\n  2\n"),
        ("json", "- b", "{\n}\n"),
    ];
    assert_eq!(found, expected);
}

/// Fields, codes and the rules of the envelope, by the command an example is of.
#[test]
fn every_json_example_is_a_valid_document() {
    let mut commands = Vec::new();
    for block in blocks(guide()).iter().filter(|b| b.language == "json") {
        let value: Value = serde_json::from_str(&block.text).expect(&block.text);
        let command = value["command"].as_str().expect("command").to_string();
        let out = as_output(value);
        match &*command {
            "spawn" => drop(json::document::<SpawnResult>(&out)),
            "list" => drop(json::document::<ListResult>(&out)),
            "delete" => drop(json::document::<DeleteResult>(&out)),
            "update" => drop(json::document::<UpdateResult>(&out)),
            "migrate-acme" => {
                let document = json::document::<MigrationResult>(&out);
                document.result.expect("sites").assert_valid();
            }
            other => panic!("an example of {other}: read its result here"),
        }
        commands.push(command);
    }
    let expected = ["spawn", "spawn", "list", "delete", "update", "migrate-acme"];
    assert_eq!(commands, expected);

    // The short one stands in the text.
    let (_, toggle) = guide().split_once("`result` of a `deactivate`: `").unwrap();
    let toggle = toggle.split('`').next().unwrap();
    let toggle: ToggleResult = serde_json::from_str(toggle).expect(toggle);
    assert!(toggle.exists && toggle.changed && toggle.active == Some(false));
}

/// A new code must be explained where consumers look for it.
#[test]
fn every_published_code_is_in_the_guide() {
    let codes = include_str!("golden/json/codes.txt").lines();
    let missing: Vec<&str> = codes
        .filter(|line| !line.starts_with('#'))
        .filter(|line| {
            let (_, code) = line.split_once(' ').expect("kind and code");
            !guide().contains(&format!("`{code}`"))
        })
        .collect();
    assert!(missing.is_empty(), "{missing:?}");
}

/// A code that is only mentioned somewhere, or whose row only leads to a section
/// that has no row for it, is not explained. Nor does the guide have others.
#[test]
fn every_error_and_warning_has_its_row() {
    for kind in ["error", "warning"] {
        let mut explained = BTreeSet::new();
        for row in code_rows(guide()).iter().filter(|row| row.kind == kind) {
            assert!(!row.codes.is_empty() && !row.explanation.is_empty());
            if !row.explanation.starts_with("See ") {
                explained.extend(&row.codes);
            }
        }
        assert_eq!(explained, published(kind), "{kind}");
        let origins = origins().into_keys().filter(|origin| origin.0 == kind);
        let in_overview: BTreeSet<&str> = origins.map(|origin| origin.1).collect();
        assert_eq!(
            in_overview,
            published(kind),
            "{kind}: the table with \"From\""
        );
    }
}

/// The column "From" has the command of every golden document. That it names no
/// command too many is not checked.
#[test]
fn every_golden_document_comes_from_where_the_guide_says() {
    let origins = origins();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/json");
    let mut checked = 0;
    for directory in ["spawn", "delete", "toggle", "update", "migrate"] {
        for file in std::fs::read_dir(root.join(directory)).unwrap() {
            let path = file.unwrap().path();
            if path
                .extension()
                .is_none_or(|extension| extension != "stdout")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let document: Value = serde_json::from_str(&text).unwrap();
            let command = document["command"].as_str().unwrap();
            for (kind, code) in codes_of(&document) {
                let from = &origins[&(kind, &*code)];
                assert!(from.contains(command), "{code}: {}", path.display());
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

#[test]
fn code_rows_reads_only_tables_of_codes() {
    let rows = code_rows(
        "| `error.code` | From | Cause |\n| --- | --- | --- |\n| `a`, `b` | `list`; all | x |\n\n\
         | `state` | y |\n| --- | --- |\n| `c` | z |\ntext `d`\n\
         | `warnings[].code` | What |\n| --- | --- |\n| `e`, `rollback` set | See x |\n",
    );
    let rows: Vec<_> = rows
        .iter()
        .map(|row| (row.kind, &*row.codes, row.from, row.explanation))
        .collect();
    let expected = [
        ("error", &["a", "b"][..], Some("`list`; all"), "x"),
        ("warning", &["e"], None, "See x"),
    ];
    assert_eq!(rows, expected);
}

#[test]
fn commands_from_reads_every_way_to_name_them() {
    let named = |cell| {
        commands_from(cell)
            .into_iter()
            .collect::<Vec<_>>()
            .join(" ")
    };
    let all = named("all");
    assert_eq!(all.split(' ').count(), 7, "{all}");
    assert_eq!(named("all but `list`"), all.replace("list ", ""));
    assert_eq!(named("`--ssl`, `delete`"), "delete spawn update");
    assert_eq!(named("`update --ssl`"), "update");
}

/// Every command of `--help` has its own section.
#[test]
fn every_command_is_in_the_guide() {
    let commands = json::commands(E2SP);
    let headings: Vec<&str> = guide().lines().filter(|l| l.starts_with("### ")).collect();
    for command in commands {
        let named = |heading: &&str| heading.contains(&format!("`{command} --json`"));
        assert!(headings.iter().any(named), "{command}: {headings:?}");
    }
}

// ===== As root =====

/// Where an example runs: an empty directory, and a `PATH` with `e2sp` and a
/// `sudo` that takes `-n` (the image's own takes no option).
struct Shell {
    /// Working directory of the examples, with the files they make.
    dir: tempfile::TempDir,
    /// The programs.
    stubs: Stubs,
}

impl Shell {
    /// With `stubs` as well.
    fn new(stubs: Stubs) -> Self {
        std::os::unix::fs::symlink(E2SP, stubs.0.path().join("e2sp")).unwrap();
        let sudo = "[ \"$1\" = -n ] || exec /usr/local/bin/sudo \"$@\"\nshift\nexec \"$@\"";
        Self {
            dir: tempfile::tempdir().unwrap(),
            stubs: stubs.with("sudo", sudo),
        }
    }

    /// Replaces `sudo` by `script`.
    fn sudo(&mut self, script: &str) {
        let sudo = self.stubs.0.path().join("sudo");
        let script = format!("#!/bin/sh\n{script}\n");
        support::write_executable(&sudo, script.as_bytes(), 0o755);
    }

    /// Runs the example `name` for the site `site`, as a script that stops at
    /// the first error: an example must fit into both kinds.
    fn run(&self, name: &str, site: &str) -> Ran {
        self.run_with(name, &[("site", site)])
    }

    /// [`Self::run`] with the shell variables `variables`.
    fn run_with(&self, name: &str, variables: &[(&str, &str)]) -> Ran {
        let examples = examples();
        let out = Command::new("bash")
            .args(["-euc", &examples[name]])
            .env("PATH", self.stubs.path())
            .envs(variables.iter().copied())
            .current_dir(self.dir.path())
            .output()
            .unwrap();
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    /// Runs `e2sp <args> --json` into `result.json`, for the examples that read
    /// it.
    fn e2sp(&self, args: &[&str]) {
        let args = [args, &["--json"]].concat();
        let out = e2sp_with(&args, &[("PATH", &self.stubs.path())]);
        std::fs::write(self.file("result.json"), out.stdout).unwrap();
    }

    /// Path of the file `name` of an example.
    fn file(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }
}

/// How an example ended.
#[derive(Debug, PartialEq)]
struct Ran {
    /// Exit code.
    code: Option<i32>,
    /// What it printed.
    stdout: String,
    /// What it printed to stderr.
    stderr: String,
}

impl Ran {
    /// An example that ended with `code` and printed this.
    fn with(code: i32, stdout: &str, stderr: &str) -> Self {
        Self {
            code: Some(code),
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        }
    }
}

/// [`e2e_image_or_skip`]: the examples need `jq`, and break what they use.
fn may_run(test: &str) -> bool {
    e2e_image_or_skip(test, "it replaces programs and the config of the host")
}

/// `call` prints the login, the error, or that there is no result; `mask` hides
/// every password, and is silent without one.
#[test]
#[ignore]
fn call_and_mask_as_root() {
    let _root = root_test_lock();
    if !may_run("call_and_mask_as_root") {
        return;
    }
    let profile = "[profiles.default]\nadmin_password = \"50%25 off & 'more'\"\n";
    let _config = TestFile::create(CONFIG, profile);
    let site = Site::fresh("readme-call.e2sp.test");
    let _wp_cli = SimulatedWpCli::install();
    let mut shell = Shell::new(Stubs::new().wordpress(&WORDPRESS_FILES, ""));

    let login = "test\n50%25 off & 'more'\n";
    assert_eq!(shell.run("call", site.0), Ran::with(0, login, ""));
    for name in ["result.json", "e2sp.log"] {
        let mode = shell.file(name).metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    let document = json::document::<SpawnResult>(&Output {
        status: ExitStatus::from_raw(0),
        stdout: std::fs::read(shell.file("result.json")).unwrap(),
        stderr: Vec::new(),
    });
    let users = document.result.unwrap().wordpress.unwrap().users;
    assert_eq!(users[1].password_source, PasswordSource::Generated);
    let masks = format!(
        "::add-mask::50%2525 off & 'more'\n::add-mask::{}\n",
        users[1].password
    );
    assert_eq!(shell.run("mask", ""), Ran::with(0, &masks, ""));

    let taken = "site_exists (unchanged): Site 'readme-call.e2sp.test' seems to already exist. Cannot continue.\n";
    assert_eq!(shell.run("call", site.0), Ran::with(0, "", taken));
    assert_eq!(shell.run("mask", ""), Ran::with(0, "", ""));

    for (sudo, code) in [("exit 1", 1), ("kill -9 $$", 137)] {
        shell.sudo(sudo);
        let ran = shell.run("call", site.0);
        assert_eq!((ran.code, &*ran.stdout), (Some(0), ""), "{ran:?}");
        let lost = format!("no result (exit {code}), see e2sp.log\n");
        assert!(ran.stderr.ends_with(&lost), "{ran:?}");
    }
}

/// `list` prints the managed sites only, and nothing if `list` fails.
#[test]
#[ignore]
fn list_as_root() {
    let _root = root_test_lock();
    if !may_run("list_as_root") {
        return;
    }
    let site = Site::fresh("readme-list.e2sp.test");
    spawn_static(&site);
    let unmanaged = "server { listen 80; server_name readme-other.e2sp.test; }\n";
    let path = format!("{CONF_D}/readme-other.e2sp.test.conf");
    let _unmanaged = TestFile::create(path, unmanaged);
    let mut shell = Shell::new(Stubs::new());
    let ran = shell.run("list", "");
    assert_eq!((ran.code, &*ran.stderr), (Some(0), ""));
    let sites: Vec<&str> = ran.stdout.lines().collect();
    assert!(sites.contains(&site.0), "{sites:?}");
    assert!(!sites.contains(&"readme-other.e2sp.test"), "{sites:?}");

    shell.sudo("exit 1");
    assert_eq!(shell.run("list", ""), Ran::with(1, "", ""));
}

/// `complete` is silent only if everything is done.
#[test]
#[ignore]
fn complete_as_root() {
    let _root = root_test_lock();
    let test = "complete_as_root";
    if !may_run(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("readme-done.e2sp.test");
    respawn_wordpress(&site);
    let wp_cli = SimulatedWpCli::install();
    wp_cli.set("fails", "core is-installed");
    let shell = Shell::new(Stubs::new());
    let incomplete = Ran::with(0, "", "not everything is done\n");
    let cases: [(&[&str], bool); 5] = [
        (&["update", site.0, "--php", "8.5"], true),
        // The certificate is new, but WordPress cannot be asked: `skipped`.
        (&["update", site.0, "--ssl"], false),
        // The other site has the same database name: `kept`.
        (&["delete", "readme.done.e2sp.test"], false),
        (&["delete", "no.valid/name"], false),
        // No `steps` at all.
        (&["deactivate", site.0], true),
    ];
    for (args, complete) in cases {
        shell.e2sp(args);
        let ran = shell.run("complete", "");
        let document = std::fs::read_to_string(shell.file("result.json")).unwrap();
        if complete {
            assert_eq!(ran, Ran::with(0, "", ""), "{document}");
        } else {
            assert_eq!(ran, incomplete, "{document}");
        }
    }
}

/// `recover` finishes the run; it stops at a command that fails, and says so if
/// there is none.
#[test]
#[ignore]
fn recover_as_root() {
    let _root = root_test_lock();
    if !may_run("recover_as_root") {
        return;
    }
    let site = Site::fresh("readme-recover.e2sp.test");
    respawn_wordpress(&site);
    let shell = Shell::new(Stubs::new());
    let socket = DbSocket;
    let broken = Command::new("sh").args(["-c", BREAK_DB]).status();
    assert!(broken.unwrap().success());
    shell.e2sp(&["delete", site.0]);

    let person = "not cleaned up, a person must look\n";
    let ran = shell.run("recover", "");
    assert_eq!(ran.code, Some(1), "{ran:?}");
    let failed = format!("failed: e2sp delete {} --force\n{person}", site.0);
    assert!(ran.stderr.ends_with(&failed), "{ran:?}");

    drop(socket);
    let ran = shell.run("recover", "");
    assert_eq!(ran.code, Some(0), "{ran:?}");
    assert!(!ran.stderr.contains("a person must look"), "{ran:?}");
    Site::assert_deleted(site.0);
    let databases = support::db_client()
        .args(["-Nse", "SHOW DATABASES LIKE 'wp_readme_recover_e2sp_test'"])
        .output()
        .unwrap();
    assert!(databases.status.success() && databases.stdout.is_empty());

    // Refused: `recovery` is empty.
    shell.e2sp(&["activate", site.0]);
    assert_eq!(shell.run("recover", ""), Ran::with(1, "", person));
    assert!(!Path::new(&config_of(&site)).exists());
}

/// `done-flags` names exactly the flags that would be refused: a tool that
/// follows the rule for repeating an `update` ends, though the first run fails
/// in one part and the second in another.
#[test]
#[ignore]
fn done_flags_as_root() {
    let _root = root_test_lock();
    let test = "done_flags_as_root";
    if !may_run(test) || !fake_acme_or_skip(test) {
        return;
    }
    let site = Site::fresh("readme-repeat.e2sp.test");
    spawn_static(&site);
    let wp_cli = SimulatedWpCli::install();
    let shell = Shell::new(Stubs::new().wordpress(&WORDPRESS_FILES, ""));
    let path = shell.stubs.path();
    let update = |flags: &[&str], env: &[(&str, &str)]| {
        let args = [&["update", site.0], flags, &["--json"]].concat();
        let out = e2sp_with(&args, &[&[("PATH", &*path)], env].concat());
        std::fs::write(shell.file("result.json"), &out.stdout).unwrap();
        let document = json::document::<UpdateResult>(&out);
        let error = document.error.map(|error| (error.code, error.state));
        (error, shell.run("done-flags", "").stdout)
    };
    let failed = |code: &str| Some((code.to_string(), "partial".to_string()));

    // The certificate is refused, so neither `--wp` nor the setup runs.
    let all = ["--php", "8.3", "--wp", "--ssl", "--setup"];
    let first = update(&all, &[ACME_REFUSES]);
    assert_eq!(first, (failed("ssl_failed"), String::new()));

    // As the rule says; now a step after the installation fails.
    wp_cli.set("fails", "rewrite structure");
    let second = update(&all, &[]);
    let expected = (
        failed("wordpress_setup_failed"),
        "--wp\n--setup\n".to_string(),
    );
    assert_eq!(second, expected);
    let rest = ["--php", "8.3", "--ssl", "--setup"];

    // `--setup` again would be refused before anything runs.
    wp_cli.set("fails", "");
    let refused = Some(("wordpress_already_installed".into(), "unchanged".into()));
    assert_eq!(update(&rest, &[]), (refused, "--setup\n".to_string()));
    let last = update(&["--php", "8.3", "--ssl"], &[]);
    assert_eq!(last, (None, String::new()));
    let (error, done) = update(&["--wp"], &[]);
    assert_eq!(
        (error.unwrap().0, &*done),
        ("already_enabled".into(), "--wp\n")
    );
}

/// `finish-setup` completes the setup of a real WordPress wherever it stopped,
/// and can be repeated. Downloads wordpress.org.
#[test]
#[ignore]
fn finish_setup_as_root() {
    let _root = root_test_lock();
    if !may_run("finish_setup_as_root") {
        return;
    }
    let site = Site::fresh("readme-finish.e2sp.test");
    let out = e2sp(&["spawn", site.0]);
    assert!(out.status.success(), "{out:?}");
    let url = format!("http://{}", site.0);
    let get = |args: &[&str]| {
        let out = wp(&site, args);
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end()
            .to_string()
    };
    let install = [
        "core",
        "install",
        &format!("--url={url}"),
        "--title=x",
        "--admin_user=test",
        "--admin_email=a@x.test",
        "--admin_password=lost-password",
        "--skip-email",
    ];
    assert!(wp(&site, &install).status.success());
    let shell = Shell::new(Stubs::new());
    // As after a kill before the roles were there, then before the administrator
    // was, then before its role was set, then when everything is done.
    let states: [&[&str]; 4] = [
        &["option", "delete", "wp_user_roles"],
        &["user", "delete", "test", "--yes"],
        &["user", "set-role", "test", "subscriber"],
        &["cli", "version"],
    ];
    for (round, state) in states.into_iter().enumerate() {
        assert!(wp(&site, state).status.success(), "{state:?}");
        let [admin, second] = ["admin", "second"].map(|who| format!("{who} 'x' $1 {round}"));
        let ran = shell.run_with(
            "finish-setup",
            &[
                ("site", site.0),
                ("admin_password", &admin),
                ("second_password", &second),
            ],
        );
        assert_eq!((ran.code, &*ran.stdout), (Some(0), ""), "{ran:?}");
        for (user, role, password) in [
            ("test", "administrator", &admin),
            ("non-admin", "contributor", &second),
        ] {
            assert_eq!(get(&["user", "get", user, "--field=roles"]), role);
            assert!(can_log_in(&site, &url, user, password), "{user}");
        }
        assert_eq!(get(&["option", "get", "timezone_string"]), "UTC");
        assert_eq!(get(&["option", "get", "blog_public"]), "0");
        let permalinks = get(&["option", "get", "permalink_structure"]);
        assert_eq!(permalinks, "/%postname%/");
    }
}

/// `migrate` is silent if all is in order, repeats a run that needs only that, and says
/// what a person must look at.
#[test]
#[ignore]
fn migrate_as_root() {
    let _root = root_test_lock();
    let test = "migrate_as_root";
    if !may_run(test) || !fake_acme_or_skip(test) {
        return;
    }
    let [a, b] = ["readme-move-a.e2sp.test", "readme-move-b.e2sp.test"].map(Site::fresh);
    respawn_legacy_https(&a);
    respawn_legacy_https(&b);
    let is_moved = |site| webroot_of(site).as_deref() == Some(support::CHALLENGE_ROOT);

    let silent = Ran::with(0, "", "");
    let shell = Shell::new(cron_writes_back(&a));
    assert_eq!(shell.run("migrate", ""), silent);
    assert!(shell.stubs.0.path().join("done").exists());
    assert!(is_moved(&a) && is_moved(&b));

    let mut shell = Shell::new(Stubs::new());
    assert_eq!(shell.run("migrate", ""), silent);
    {
        let foreign = ForeignRegistration::create("readme-move-foreign.e2sp.test");
        let ran = shell.run("migrate", "");
        let says = format!("challenge_dir_exposed: '{}' is no site", foreign.0);
        assert!(
            ran.code == Some(0) && ran.stderr.starts_with(&says),
            "{ran:?}"
        );
    }
    let edited = legacy_https_config_of(&b).replace("# Serve ACME challenges", "# mine");
    set_webroot_line(&b, &format!("Le_Webroot='/var/www/html/{}'", b.0));
    load_config(&b, &edited);
    let ran = shell.run("migrate", "");
    let first = format!("{}: challenge_not_served\n", b.0);
    assert!(
        ran.code == Some(1) && ran.stderr.starts_with(&first),
        "{ran:?}"
    );
    assert!(ran.stderr.contains("so e2sp does not change it"), "{ran:?}");
    let last = "\nnot done: migration_incomplete\n";
    assert!(ran.stderr.ends_with(last), "{ran:?}");

    // Refused before any site: no `result`.
    std::fs::write(shell.file("result.json"), "").unwrap();
    shell.sudo("shift; PATH=/usr/bin:/bin exec \"$(command -v e2sp)\" migrate-acme --json");
    let ran = shell.run("migrate", "");
    assert_eq!(ran, Ran::with(1, "", "not done: acme_unavailable\n"));
    shell.sudo("exit 1");
    let lost = Ran::with(1, "", "no result, see e2sp.log\n");
    assert_eq!(shell.run("migrate", ""), lost);
}
