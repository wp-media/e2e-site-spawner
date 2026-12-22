//! Tests of the scripts that split the Docker e2e tests over containers:
//! `docker/common/shards.sh` and `docker/run-shards.sh`. A test that silently
//! runs in no container would go unnoticed, so each guard against that is
//! broken here on purpose. Shell stubs replace the test binaries and `docker`.

/// Shared test helpers (`write_executable`).
mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use support::write_executable;

/// Stands in for a libtest binary; its tests are the lines of `<self>.tests`.
/// Like libtest it ignores an unknown `--exact` name. The files `<self>.fail`
/// (a test that fails), `<self>.says` (extra output) and `<self>.exit` (exit
/// code after a good result) change a run.
const TEST_BINARY: &str = r#"#!/bin/sh
case "$*" in "--ignored --list --format terse") sed 's/$/: test/' "$0.tests"; exit ;; esac
[ "$1 $2 $3" = "--ignored --test-threads=1 --exact" ] || exit 9
shift 3
passed=0
for name in "$@"; do
    grep -qxF "$name" "$0.tests" || continue
    if [ "$name" = "$(cat "$0.fail" 2>/dev/null)" ]; then
        echo "test $name ... FAILED"
        echo "test result: FAILED. $passed passed; 1 failed; 0 ignored; 0 measured"
        exit 101
    fi
    echo "test $name ... ok"
    passed=$((passed + 1))
done
cat "$0.says" 2>/dev/null
echo "test result: ok. $passed passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
exit "$(cat "$0.exit" 2>/dev/null || echo 0)"
"#;

/// Stands in for `docker`; logs its calls in `$STUB/calls`, container state is
/// in `$STUB/<container>/`. `run`
/// does what the runner does with `--shard`, unless a file says otherwise:
/// `<container>.crash` (print it, exit 137, no report), `<container>.shard`
/// (run that shard instead), `<container>.hang` (wait to be killed). With
/// `slow-kill`, `kill` takes 1 s.
const DOCKER: &str = r#"#!/bin/bash
echo "$*" >> "$STUB/calls"
case "$1" in
    run)
        name="$3" shard=1/1
        while [ $# -gt 0 ]; do [ "$1" != --shard ] || shard="$2"; shift; done
        [ ! -e "$STUB/$name.crash" ] || { cat "$STUB/$name.crash"; exit 137; }
        [ ! -e "$STUB/$name.shard" ] || shard=$(cat "$STUB/$name.shard")
        mkdir "$STUB/$name"
        if [ -e "$STUB/$name.hang" ]; then echo hanging; echo $$ > "$STUB/$name/pid"; exec sleep 60; fi
        "$SHARDS_SH" plan "$shard" "$STUB/$name/shard" "$STUB"/bin-? || exit
        "$SHARDS_SH" run "$STUB/$name/shard" "$STUB"/bin-? ;;
    cp) from="${2%%:*}"; cp -r "$STUB/$from/shard" "$3" ;;
    kill)
        [ ! -e "$STUB/slow-kill" ] || sleep 1
        shift
        for name in "$@"; do [ ! -e "$STUB/$name/pid" ] || kill "$(cat "$STUB/$name/pid")"; done ;;
esac
"#;

/// The scripts next to stub test binaries `bin-0` (7 tests, one slow) and
/// `bin-1` (3 tests), all in a temporary directory.
struct Fixture {
    /// Holds everything; removed on drop.
    dir: tempfile::TempDir,
}

impl Fixture {
    /// Creates the scripts, the stubs and their tests.
    fn new() -> Self {
        let fixture = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        let docker = Path::new(env!("CARGO_MANIFEST_DIR")).join("docker");
        for script in ["common/shards.sh", "run-shards.sh"] {
            let content = std::fs::read(docker.join(script)).unwrap();
            std::fs::create_dir_all(fixture.path("docker/common")).unwrap();
            write_executable(&fixture.path("docker").join(script), &content, 0o755);
        }
        fixture.write("docker/common/slow-tests.txt", "# Slow\nslow 60\n");
        std::fs::create_dir(fixture.path("path")).unwrap();
        write_executable(&fixture.path("path/docker"), DOCKER.as_bytes(), 0o755);
        let names = [
            "tests::slow\na::t1\na::t2\na::t3\na::t4\na::t5\na::t6\n",
            "a::t1\nb::t2\nb::t3\n",
        ];
        for (index, tests) in names.iter().enumerate() {
            write_executable(&fixture.bin(index), TEST_BINARY.as_bytes(), 0o755);
            fixture.write(&format!("bin-{index}.tests"), tests);
        }
        fixture
    }

    /// `name` inside the temporary directory.
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Stub test binary number `index`.
    fn bin(&self, index: usize) -> PathBuf {
        self.path(&format!("bin-{index}"))
    }

    /// Writes the file `name`.
    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.path(name), content).unwrap();
    }

    /// The lines of the file `name`.
    fn lines(&self, name: &str) -> Vec<String> {
        let text = std::fs::read_to_string(self.path(name)).unwrap();
        text.lines().map(str::to_string).collect()
    }

    /// Runs `shards.sh <args>` with the temporary directory as working one.
    fn shards(&self, args: &[&str]) -> Run {
        let mut command = Command::new(self.path("docker/common/shards.sh"));
        Run::of(command.args(args).current_dir(self.dir.path()))
    }

    /// Plans and runs shard `shard` of 3 with the report in `s<shard>`.
    fn run_shard(&self, shard: usize) -> Run {
        let (part, dir) = (format!("{shard}/3"), format!("s{shard}"));
        self.shards(&["plan", &part, &dir, "./bin-0", "./bin-1"])
            .assert_code(0);
        self.shards(&["run", &dir, "./bin-0", "./bin-1"])
    }

    /// `run-shards.sh` with `shards` containers `c-*` on the `docker` stub,
    /// retrying after "network error".
    fn host_command(&self, shards: &str) -> Command {
        let mut command = Command::new(self.path("docker/run-shards.sh"));
        command
            .args(["--shards", shards, "--image", "img", "--out", "out"])
            .args(["--name", "c", "--retry-on", "network (error|down)", "--"])
            .args(["--db", "mariadb"]);
        self.with_stubs(&mut command);
        command
    }

    /// Makes `command` run in the temporary directory, with the `docker` stub.
    fn with_stubs<'a>(&self, command: &'a mut Command) -> &'a mut Command {
        let search = format!(
            "{}:{}",
            self.path("path").display(),
            std::env::var("PATH").unwrap()
        );
        command
            .current_dir(self.dir.path())
            .env("PATH", search)
            .env("STUB", self.dir.path())
            .env("SHARDS_SH", self.path("docker/common/shards.sh"))
            .env("GITHUB_OUTPUT", self.path("github-output"))
    }

    /// Runs [`Self::host_command`] with 3 shards.
    fn host(&self) -> Run {
        Run::of(&mut self.host_command("3"))
    }
}

/// A finished command: exit code and both outputs.
#[derive(Debug)]
struct Run {
    /// Exit code, `None` when killed.
    code: Option<i32>,
    /// Standard output followed by standard error.
    text: String,
}

impl Run {
    /// Runs `command` to its end.
    fn of(command: &mut Command) -> Self {
        let Output {
            status,
            stdout,
            stderr,
        } = command.output().unwrap();
        let text = String::from_utf8([stdout, stderr].concat()).unwrap();
        Self {
            code: status.code(),
            text,
        }
    }

    /// Without the lines about a container's start and end: the containers run
    /// at the same time, so one can appear between any two other lines.
    fn without_progress(mut self) -> Self {
        let is_progress = |line: &str| {
            line.starts_with("Shard ") && (line.contains(" started") || line.contains(" ended "))
        };
        let lines = self.text.split_inclusive('\n');
        self.text = lines.filter(|line| !is_progress(line)).collect();
        self
    }

    /// Asserts the exit code.
    #[track_caller]
    fn assert_code(&self, code: i32) -> &Self {
        assert_eq!(self.code, Some(code), "{}", self.text);
        self
    }

    /// Asserts that the output contains `text`.
    #[track_caller]
    fn assert_says(&self, text: &str) -> &Self {
        assert!(self.text.contains(text), "no {text:?} in:\n{}", self.text);
        self
    }
}

#[test]
fn test_shards_run_every_test_once() {
    let fixture = Fixture::new();
    for shard in 1..=3 {
        fixture.run_shard(shard).assert_code(0);
        assert_eq!(
            fixture.lines(&format!("s{shard}/ran.txt")),
            fixture.lines(&format!("s{shard}/mine.txt"))
        );
    }
    fixture
        .shards(&["check", "3", "s1", "s2", "s3"])
        .assert_code(0)
        .assert_says("3 shards ran all 10 tests");
}

#[test]
fn test_plan_gives_the_slow_test_a_shard_of_its_own() {
    let fixture = Fixture::new();
    fixture.run_shard(1).assert_code(0);
    assert_eq!(fixture.lines("s1/mine.txt"), ["0 tests::slow"]);
}

#[test]
fn test_plan_refuses_unusable_input() {
    let plan = ["plan", "1/3", "s", "./bin-0", "./bin-1"];

    let fixture = Fixture::new();
    fixture.write("bin-0.tests", "tests::renamed\na::t1\n");
    let refused = fixture.shards(&plan);
    refused.assert_code(1).assert_says("no such test: slow");

    let fixture = Fixture::new();
    fixture.write("docker/common/slow-tests.txt", "");
    fixture.shards(&plan).assert_code(0);
    for bin in ["bin-0.tests", "bin-1.tests"] {
        fixture.write(bin, "");
    }
    let refused = fixture.shards(&plan);
    refused.assert_code(1).assert_says("hold no ignored test");
    fixture.write("bin-0.tests", "a::t1\na::t2\n");
    let refused = fixture.shards(&["plan", "3/3", "s", "./bin-0"]);
    refused.assert_code(1).assert_says("3/3 has no test");

    let list_fails = "#!/bin/sh\necho 'a::t1: test'\nexit 3\n";
    let odd_line = "#!/bin/sh\necho 'a::t1: test'\necho 'a::b1: benchmark'\n";
    for (script, message) in [
        (list_fails, "cannot list the tests"),
        (odd_line, "unexpected line"),
    ] {
        let fixture = Fixture::new();
        write_executable(&fixture.bin(1), script.as_bytes(), 0o755);
        fixture.shards(&plan).assert_code(1).assert_says(message);
    }

    for part in ["0/3", "4/3", "1", "1/3x", ""] {
        let args = ["plan", part, "s", "./bin-0"];
        fixture.shards(&args).assert_code(2);
    }
}

#[test]
fn test_run_fails_unless_exactly_its_tests_passed() {
    let fixture = Fixture::new();
    fixture.run_shard(2).assert_code(0);
    // libtest exits 0 for a name it does not know.
    fixture.write("s2/mine.txt", "0 a::t1\n0 a::gone\n1 b::t2\n");
    let run = fixture.shards(&["run", "s2", "./bin-0", "./bin-1"]);
    run.assert_code(1).assert_says("1 of 2 tests passed");
    // The other binary still ran.
    assert_eq!(fixture.lines("s2/ran.txt"), ["1 b::t2"]);

    let fixture = Fixture::new();
    fixture.write("bin-1.fail", "b::t3\n");
    let codes: Vec<_> = (1..=3).map(|i| fixture.run_shard(i).code).collect();
    assert_eq!(codes.iter().filter(|c| **c == Some(1)).count(), 1);
    fixture
        .shards(&["check", "3", "s1", "s2", "s3"])
        .assert_code(1);

    // All tests passed, but the binary failed at its end.
    let fixture = Fixture::new();
    fixture.write("bin-0.exit", "3");
    fixture.run_shard(1).assert_code(1);

    fixture.shards(&["run", "none", "./bin-0"]).assert_code(1);
}

#[test]
fn test_run_accepts_only_the_pebble_skips() {
    let fixture = Fixture::new();
    // Exactly what the gate in `support` prints.
    let pebble =
        "SKIPPED (a): needs the real acme.sh with Pebble (e2e image built with ACME=pebble)\n";
    fixture.write("bin-0.says", pebble);
    fixture.run_shard(2).assert_code(0);
    let other = format!("{pebble}SKIPPED (b): acme.sh is not the e2sp fake\n");
    fixture.write("bin-0.says", &other);
    let run = fixture.run_shard(2);
    run.assert_code(1)
        .assert_says("the tests above were SKIPPED");
}

#[test]
fn test_check_refuses_an_incomplete_set() {
    let fixture = Fixture::new();
    for shard in 1..=3 {
        fixture.run_shard(shard).assert_code(0);
    }
    let check = |dirs: &[&str]| fixture.shards(&[&["check", "3"], dirs].concat());
    let missing = check(&["s1", "s2"]);
    missing.assert_code(1).assert_says("expected 3 shard");
    let duplicated = check(&["s1", "s2", "s2"]);
    duplicated.assert_code(1).assert_says("exactly once");
    check(&["s1", "s2", "none"]).assert_code(1);

    let ran = std::fs::read_to_string(fixture.path("s3/ran.txt")).unwrap();
    fixture.write("s3/ran.txt", ran.split_once('\n').unwrap().1);
    let lost = check(&["s1", "s2", "s3"]);
    lost.assert_code(1).assert_says("exactly once");

    // The script was killed before its end.
    std::fs::remove_file(fixture.path("s3/ran.txt")).unwrap();
    let killed = check(&["s1", "s2", "s3"]);
    killed.assert_code(1).assert_says("did not finish");

    fixture.write("bin-1.tests", "b::new\n");
    fixture.run_shard(3).assert_code(0);
    let differs = check(&["s1", "s2", "s3"]);
    differs.assert_code(1).assert_says("another test list");
}

#[test]
fn test_host_runs_and_checks_all_shards() {
    let fixture = Fixture::new();
    let run = fixture.host();
    run.assert_code(0)
        .assert_says("Shard 3/3: c-3 started")
        .assert_says("Shard 3/3: c-3 ended after ")
        .assert_says("::group::Shard 3/3: output of c-3")
        .assert_says("3 shards ran all 10 tests");
    assert!(!fixture.path("github-output").exists());
    // A used output directory could hold old reports.
    fixture.host().assert_code(1);
}

#[test]
fn test_host_detects_a_container_running_the_wrong_shard() {
    let fixture = Fixture::new();
    fixture.write("c-3.shard", "1/3");
    let run = fixture.host();
    run.assert_code(1).assert_says("did not run every test");
}

#[test]
fn test_host_fails_with_one_shard_and_does_not_retry_it() {
    let failing = Fixture::new();
    failing.write("bin-1.fail", "b::t3\n");
    let crashed = Fixture::new();
    crashed.write("c-2.crash", "Killed"); // Cut off: no newline.
    for (fixture, text) in [
        (failing, "test b::t3 ... FAILED"),
        (crashed, "output of c-2:\nKilled\n"),
    ] {
        let run = fixture.host().without_progress();
        run.assert_code(1).assert_says(text);
        assert_eq!(run.text.matches("::error::").count(), 1, "{}", run.text);
        assert!(!run.text.contains("retry"), "{}", run.text);
    }
}

#[test]
fn test_host_retries_only_the_shard_with_a_network_error() {
    let fixture = Fixture::new();
    fixture.write("c-2.crash", "network down\n");
    let run = fixture.host().without_progress();
    run.assert_code(0)
        .assert_says("::warning::E2E shard 2/3")
        .assert_says("::group::Shard 2/3: output of c-2\nnetwork down")
        .assert_says("output of c-2-retry")
        .assert_says("3 shards ran all 10 tests");
    assert_eq!(fixture.lines("github-output"), ["retried=true"]);
    assert!(!fixture.path("out/c-1-retry.out").exists());

    let fixture = Fixture::new();
    for container in ["c-2.crash", "c-2-retry.crash"] {
        fixture.write(container, "network error\n");
    }
    let run = fixture.host();
    run.assert_code(1).assert_says("output of c-2-retry:");
}

#[test]
fn test_host_single_shard_is_a_normal_run() {
    let fixture = Fixture::new();
    fixture.write("c-1.crash", "network down\n");
    // Also the retry: neither run was given a shard.
    let run = Run::of(&mut fixture.host_command("1"));
    run.assert_code(0);
    let calls = fixture.lines("calls");
    assert_eq!(calls.len(), 2, "{calls:?}");
    for call in calls {
        assert!(
            call.ends_with("img e2sp-e2e-run-tests --db mariadb"),
            "{call}"
        );
    }
}

#[test]
fn test_host_refuses_a_missing_shard_count() {
    let fixture = Fixture::new();
    for shards in ["", "0", "x"] {
        Run::of(&mut fixture.host_command(shards)).assert_code(2);
    }
}

/// The script of the workflow step that runs the tests, from e2e.yml.
fn workflow_step() -> String {
    let workflow = include_str!("../.github/workflows/e2e.yml");
    let step = workflow
        .split("\n      - ")
        .find(|step| step.starts_with("name: Run e2e tests in the containers\n"))
        .expect("the step");
    let (_, script) = step.split_once("\n        run: |\n").expect("its script");
    script.to_string()
}

/// Polls until `done`, at most 30 s.
#[track_caller]
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = std::time::Instant::now();
    while !done() {
        assert!(started.elapsed().as_secs() < 30, "never: {what}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Sends `signal` to process `pid`.
fn send(signal: &str, pid: u32) {
    let status = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status();
    assert!(status.unwrap().success());
}

/// A CI timeout or cancel: GitHub's runner signals only the step's shell,
/// first SIGINT, then (7.5 s later) SIGTERM. The SIGINT stops everything.
#[test]
fn test_workflow_step_stops_its_containers_on_a_timeout() {
    assert_step_stops_on_a_timeout(&["--default-signal=INT,TERM"], &["-INT"]);
}

/// Bash cannot trap a signal that was ignored when it started. If the runner
/// started its steps with SIGINT ignored, the SIGTERM would stop everything.
#[test]
fn test_workflow_step_stops_its_containers_with_sigint_ignored() {
    let dispositions = ["--ignore-signal=INT", "--default-signal=TERM"];
    assert_step_stops_on_a_timeout(&dispositions, &["-INT", "-TERM"]);
}

/// Runs the workflow's own step until its containers hang, sends it `signals`
/// and asserts: all containers are stopped before anything is printed, a
/// SIGTERM meanwhile changes nothing, every output is printed, nothing is
/// retried, exit 1. `dispositions` are `env` options that set what the step
/// inherits: `cargo test` itself may run with ignored signals, e.g. as a
/// background job of a script.
#[track_caller]
fn assert_step_stops_on_a_timeout(dispositions: &[&str], signals: &[&str]) {
    let fixture = Fixture::new();
    let containers = ["e2sp-e2e-1", "e2sp-e2e-2", "e2sp-e2e-3"];
    for container in containers {
        fixture.write(&format!("{container}.hang"), "");
    }
    fixture.write("slow-kill", "");
    fixture.write("e2e-bins", "bin-0\nbin-1\n");
    fixture.write("step.sh", &workflow_step());
    let log = || std::fs::read_to_string(fixture.path("log")).unwrap();
    // `env` becomes bash by `exec`, so the signals reach bash.
    let mut command = Command::new("env");
    command
        .args(dispositions)
        .args([
            "bash",
            "--noprofile",
            "--norc",
            "-eo",
            "pipefail",
            "step.sh",
        ])
        .env("RUNNER_TEMP", fixture.dir.path())
        .env("WP_DOWNLOAD_NET_ERROR", "hanging")
        .envs([("SHARDS", "3"), ("VARIANT", "nginx")])
        .envs([("DB", "mariadb"), ("ACME", "fake")])
        .stdout(std::fs::File::create(fixture.path("log")).unwrap());
    let mut step = fixture.with_stubs(&mut command).spawn().unwrap();
    wait_until("all containers run", || {
        containers.iter().all(|container| {
            let pid = std::fs::read_to_string(fixture.path(&format!("{container}/pid")));
            pid.is_ok_and(|pid| pid.ends_with('\n'))
        })
    });

    for signal in signals {
        send(signal, step.id());
    }
    wait_until("the containers are stopped", || {
        fixture.lines("calls").iter().any(|c| c.starts_with("kill"))
    });
    assert!(!log().contains("output of"), "{}", log());
    send("-TERM", step.id());

    assert_eq!(step.wait().unwrap().code(), Some(1), "{}", log());
    let log = log();
    for (index, container) in containers.iter().enumerate() {
        let shard = index + 1;
        for text in [
            format!("Shard {shard}/3: {container} started\n"),
            format!("::error::E2E shard {shard}/3 stopped; output of {container}:\nhanging\n"),
        ] {
            assert!(log.contains(&text), "no {text:?} in:\n{log}");
        }
    }
    assert!(!log.contains("retry"), "{log}");
}

/// A renamed slow test is found here, not only by the Docker run.
#[test]
fn test_slow_tests_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources: Vec<String> = ["src", "tests"]
        .iter()
        .flat_map(|dir| walkdir::WalkDir::new(root.join(dir)))
        .map(|entry| entry.unwrap().into_path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .map(|path| std::fs::read_to_string(path).unwrap())
        .collect();
    let listed = include_str!("../docker/common/slow-tests.txt")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    for line in listed {
        let (name, seconds) = line.split_once(' ').unwrap();
        assert!(seconds.parse::<f64>().unwrap() > 0.0, "{line}");
        let definition = format!("fn {name}()");
        assert!(sources.iter().any(|s| s.contains(&definition)), "{name}");
    }
}
