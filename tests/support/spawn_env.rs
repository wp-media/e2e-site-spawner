//! What the root tests with injected failures share (`human_golden.rs`, `json_*.rs`):
//! runs of e2sp in a known environment, guards that remove what a test leaves,
//! and ways to make each step fail offline.

#![allow(dead_code, reason = "each including test crate uses a subset")]

use std::fs::File;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigHandler, Signal, kill, signal};

use crate::support::{db_client, reload_completely, wait_for_pending_reloads, write_executable};

/// The e2sp binary under test.
pub const E2SP: &str = env!("CARGO_BIN_EXE_e2sp");

/// Where nginx loads the site configs from.
pub const CONF_D: &str = "/etc/nginx/conf.d";

/// The WP-CLI phar e2sp runs.
pub const WP_CLI: &str = "/usr/local/bin/wp";

/// Where [`FailingWpCli`] keeps the real phar meanwhile.
pub const REAL_WP_CLI: &str = "/usr/local/bin/wp.golden-real";

/// The config file e2sp reads.
pub const CONFIG: &str = "/etc/e2sp/config.toml";

/// Makes the fake acme.sh refuse the certificate.
pub const ACME_REFUSES: (&str, &str) = ("E2SP_FAKE_ACME_FAIL", "issue");

/// Runs `e2sp <args>` with only `PATH`, `HOME` and `env` set.
pub fn e2sp_with(args: &[&str], env: &[(&str, &str)]) -> Output {
    let kept = ["PATH", "HOME"].map(|name| (name, std::env::var_os(name).unwrap_or_default()));
    let mut command = Command::new(E2SP);
    command.args(args).env_clear().envs(kept);
    command.envs(env.iter().copied()).output().unwrap()
}

/// Runs `e2sp <args>` without colours.
pub fn e2sp(args: &[&str]) -> Output {
    e2sp_with(args, &[])
}

/// Runs `e2sp <args>` with colours.
pub fn e2sp_coloured(args: &[&str]) -> Output {
    e2sp_with(args, &[("CLICOLOR_FORCE", "1")])
}

/// Runs `e2sp <args>` without colours through the command `wrapper`, which
/// limits what e2sp may do, with `env` set as in [`e2sp_with`].
pub fn e2sp_limited(wrapper: &[&str], args: &[&str], env: &[(&str, &str)]) -> Output {
    let kept = ["PATH", "HOME"].map(|name| (name, std::env::var_os(name).unwrap_or_default()));
    let mut command = Command::new(wrapper[0]);
    command.args(&wrapper[1..]).arg(E2SP).args(args);
    command.env_clear().envs(kept).envs(env.iter().copied());
    command.output().unwrap()
}

/// Runs `e2sp <args>` on a stdout where every write fails.
pub fn into_full_disk(args: &[&str]) -> Output {
    run_into(args, &[], full_disk())
}

/// A file where every write fails.
pub fn full_disk() -> File {
    File::options().write(true).open("/dev/full").unwrap()
}

/// Runs `e2sp <args>` with `stdout` and, on top of the environment, `env`.
pub fn run_into(args: &[&str], env: &[(&str, &str)], stdout: impl Into<Stdio>) -> Output {
    let mut command = Command::new(E2SP);
    command.envs(env.iter().copied()).args(args);
    command.stdout(stdout).stderr(Stdio::piped());
    command.spawn().unwrap().wait_with_output().unwrap()
}

/// Starts `command`, an e2sp that is going to hang, and sends it SIGINT as soon
/// as the file `hangs` exists, i.e. as by Ctrl-C. Returns how it ended and its
/// stdout. What it changes before that does not reach nginx through a reload of
/// an earlier command ([`wait_for_pending_reloads`]).
///
/// # Panics
/// If it ends before that, or the file does not appear within 60 s.
pub fn interrupt_when(command: Command, hangs: &Path) -> (ExitStatus, Vec<u8>) {
    stop_when(command, hangs, Signal::SIGINT)
}

/// [`interrupt_when`] with any `stop` signal.
pub fn stop_when(mut command: Command, hangs: &Path, stop: Signal) -> (ExitStatus, Vec<u8>) {
    wait_for_pending_reloads();
    command.stdout(Stdio::piped()).stderr(Stdio::null());
    // The tests may have been started with SIGINT ignored.
    // SAFETY: only calls sigaction, which is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            signal(Signal::SIGINT, SigHandler::SigDfl)?;
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let started = Instant::now();
    while !hangs.exists() && started.elapsed() < Duration::from_secs(60) {
        assert!(child.try_wait().unwrap().is_none(), "ended early");
        std::thread::sleep(Duration::from_millis(20));
    }
    let hung = hangs.exists();
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
    kill(pid, stop).unwrap();
    let status = child.wait().unwrap();
    let mut stdout = Vec::new();
    child.stdout.unwrap().read_to_end(&mut stdout).unwrap();
    assert!(hung, "it never hung");
    (status, stdout)
}

/// Removes what one test leaves of its site, also after a panic.
pub struct Site(pub &'static str);

impl Site {
    /// Guard for `name`. Panics if any path of it exists already.
    pub fn fresh(name: &'static str) -> Self {
        Self::assert_absent(name);
        Self(name)
    }

    /// Panics if any path of the site `name` exists.
    pub fn assert_absent(name: &str) {
        Self::assert_deleted(name);
        let path = Self::acme_dir(name);
        assert!(!Path::new(&path).exists(), "{path} already exists");
    }

    /// Panics if anything of the site `name` exists that `delete` removes from
    /// the disk: acme.sh keeps the key and certificate of an unregistered domain.
    pub fn assert_deleted(name: &str) {
        let paths = [
            format!("{CONF_D}/{name}.conf"),
            format!("{CONF_D}/{name}.conf.deactivated"),
            format!("/var/www/html/{name}"),
            format!("/etc/nginx/ssl/{name}"),
            format!("{}/{name}.conf", Self::acme_dir(name)),
        ];
        for path in paths {
            assert!(!Path::new(&path).exists(), "{path} exists");
        }
    }

    /// acme.sh's directory for `name`; e2sp only unregisters the domain.
    pub fn acme_dir(name: &str) -> String {
        format!("/root/.acme.sh/{name}_ecc")
    }
}

impl Drop for Site {
    /// Deletes the site (exit 0 if it is already gone) and acme.sh's files.
    fn drop(&mut self) {
        let out = e2sp(&["delete", self.0, "--force"]);
        if !out.status.success() {
            eprintln!("cleanup of {} failed: {out:?}", self.0);
        }
        let _ = std::fs::remove_dir_all(Self::acme_dir(self.0));
    }
}

/// A file one test creates; removed on drop.
pub struct TestFile(pub PathBuf);

impl TestFile {
    /// Creates `path` (0600, with its directory). Panics if it exists.
    pub fn create(path: impl Into<PathBuf>, content: &str) -> Self {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let path = path.into();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut options = std::fs::OpenOptions::new();
        let mut file = options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let guard = Self(path);
        file.write_all(content.as_bytes()).unwrap();
        guard
    }
}

impl Drop for TestFile {
    /// Removes the file, best effort.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A symlink one test creates; removed on drop.
pub struct TestLink(TestFile);

impl TestLink {
    /// Creates the symlink `path` to `target`. Panics if `path` exists.
    pub fn create(target: &str, path: &str) -> Self {
        std::os::unix::fs::symlink(target, path).unwrap_or_else(|e| panic!("{path}: {e}"));
        Self(TestFile(path.into()))
    }
}

/// Runs `check` once per way in which `ssl_dir` can be used through a symlink (its
/// certificates, or as the place of the config itself), while `config` is an nginx config that does so. nginx must
/// accept its whole configuration before and after `check`.
pub fn with_linked_certificates(ssl_dir: &str, config: &str, check: impl Fn()) {
    let (parent, site) = ssl_dir.rsplit_once('/').unwrap();
    let link = "/etc/nginx/e2sp-test-link";
    let accepted = || {
        let nginx = Command::new("nginx").arg("-t").output().unwrap();
        assert!(nginx.status.success(), "{nginx:?}");
    };
    for (target, used) in [(parent, format!("{link}/{site}")), (ssl_dir, link.into())] {
        let _link = TestLink::create(target, link);
        let server = format!(
            "server {{ listen 8443 ssl; server_name linked.e2sp.test; \
             ssl_certificate {used}/fullchain.pem; ssl_certificate_key {used}/privkey.pem; }}\n"
        );
        let _config = TestFile::create(config, &server);
        accepted();
        check();
        accepted();
    }
    let kept = format!("{ssl_dir}/e2sp-test-kept.conf");
    let _kept = TestFile::create(&kept, "server { listen 81; }\n");
    let _config = TestLink::create(&kept, config);
    accepted();
    check();
    accepted();
}

/// Drops its database when it goes out of scope. Build it directly for one that
/// e2sp created.
pub struct Database(pub &'static str);

impl Database {
    /// Creates the empty database `name`. Panics if it exists.
    pub fn create(name: &'static str) -> Self {
        assert!(Self::sql(&format!("CREATE DATABASE {name}")), "{name}");
        Self(name)
    }

    /// Runs one statement as MySQL root; returns whether it succeeded.
    pub fn sql(statement: &str) -> bool {
        let status = db_client().args(["-e", statement]).status();
        status.unwrap().success()
    }
}

impl Drop for Database {
    /// Drops the database, best effort.
    fn drop(&mut self) {
        Self::sql(&format!("DROP DATABASE {}", self.0));
    }
}

/// Replaces the WP-CLI phar by a script that fails one command and passes
/// everything else on to the real one: a failure whose message depends on
/// neither WP-CLI nor the network. Restored on drop.
pub struct FailingWpCli;

impl FailingWpCli {
    /// Installs the script; `command` (e.g. `["user", "create"]`) fails.
    /// Panics if an earlier script was never restored.
    pub fn install(command: [&str; 2]) -> Self {
        let [group, action] = command;
        let script = format!(
            "<?php\n\
             if (in_array('{group}', $argv, true) && in_array('{action}', $argv, true)) {{\n\
             \x20   fwrite(STDERR, \"Error: injected\\n\");\n\
             \x20   exit(1);\n\
             }}\n\
             pcntl_exec(PHP_BINARY, ['{REAL_WP_CLI}', ...array_slice($argv, 1)]);\n\
             exit(99);\n"
        );
        Self::replace(&script)
    }

    /// Puts the PHP `script` in place of the phar. Panics if an earlier one was
    /// never restored.
    pub fn replace(script: &str) -> Self {
        assert!(!Path::new(REAL_WP_CLI).exists(), "{REAL_WP_CLI} exists");
        std::fs::rename(WP_CLI, REAL_WP_CLI).unwrap();
        let guard = Self;
        write_executable(Path::new(WP_CLI), script.as_bytes(), 0o755);
        guard
    }
}

impl Drop for FailingWpCli {
    /// Puts the real phar back over the script.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(REAL_WP_CLI, WP_CLI) {
            eprintln!("cannot restore {WP_CLI}: {e}");
        }
    }
}

/// Replaces the WP-CLI phar by a script that simulates an installed WordPress:
/// offline, and in every state a test asks for. Its state is a set of files in
/// [`SimulatedWpCli::STATE`]; tests and stubs change them during a run:
///
/// - `installed`, `multisite`: exist or not;
/// - `installed-late`: exists if only `core install` finds it installed;
/// - `siteurl`, `home`: the stored options, like every other option;
/// - `<option>.used`: what WordPress uses instead (a plugin or constant);
/// - `<option>.constant`: exists if a constant sets it;
/// - `<option>.ignored`: exists if a write is dropped although it "succeeds";
/// - `fails`: beginnings of the commands that fail, one per line;
/// - `fails-after-update`: becomes `fails` after the first `option update`;
/// - `leaks`: beginnings of the commands that fail and print, on both streams,
///   every password so far, one per line;
/// - `halves`: text such a command also prints between the halves of each;
/// - `waits`: beginning of a command that waits for the end of this file. It
///   creates `waiting` first ([`SimulatedWpCli::wait_until_waiting`]).
///
/// It adds each password it is given to `passwords`, one per line.
///
/// Restored on drop.
pub struct SimulatedWpCli(FailingWpCli);

impl SimulatedWpCli {
    /// Directory of the state.
    pub const STATE: &str = "/tmp/golden-wordpress";

    /// Installs the script; WordPress is not installed yet. Panics if an earlier
    /// script was never restored.
    pub fn install() -> Self {
        let guard = Self(FailingWpCli::replace(SIMULATED_WP_CLI));
        std::fs::create_dir(Self::STATE).unwrap();
        // WP-CLI runs as `www-data`.
        make_writable(Path::new(Self::STATE), 0o777);
        guard
    }

    /// Installs WordPress with the URLs `siteurl` and `home`; nothing else of
    /// an earlier state is left.
    pub fn installed(&self, siteurl: &str, home: &str) {
        self.not_installed();
        let state = [("installed", ""), ("siteurl", siteurl), ("home", home)];
        state.iter().for_each(|(name, value)| self.set(name, value));
    }

    /// WordPress is not installed; nothing of an earlier state is left.
    pub fn not_installed(&self) {
        for entry in std::fs::read_dir(Self::STATE).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }

    /// The passwords WP-CLI was given, in the order of the commands.
    pub fn passwords(&self) -> Vec<String> {
        let path = Path::new(Self::STATE).join("passwords");
        let passwords = std::fs::read_to_string(path).unwrap_or_default();
        passwords.lines().map(String::from).collect()
    }

    /// The file that exists as soon as a command of `waits` waits.
    pub fn waiting() -> PathBuf {
        Path::new(Self::STATE).join("waiting")
    }

    /// Returns when a command of `waits` waits. Panics after 60 s.
    pub fn wait_until_waiting() {
        let started = Instant::now();
        while !Self::waiting().exists() {
            assert!(started.elapsed() < Duration::from_secs(60), "nothing waits");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Lets the waiting command go on.
    pub fn go_on() {
        std::fs::remove_file(Path::new(Self::STATE).join("waits")).unwrap();
    }

    /// Writes the state file `name`.
    pub fn set(&self, name: &str, value: &str) {
        let path = Path::new(Self::STATE).join(name);
        std::fs::write(&path, value).unwrap();
        make_writable(&path, 0o666);
    }
}

impl Drop for SimulatedWpCli {
    /// Removes the state; the phar is restored by [`FailingWpCli`].
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(Self::STATE);
    }
}

/// Gives `path` the permission bits `mode`, whatever the umask is.
fn make_writable(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

/// The script of [`SimulatedWpCli`].
const SIMULATED_WP_CLI: &str = r#"<?php
chdir('/tmp/golden-wordpress');
$read = fn($name) => is_file($name) ? file_get_contents($name) : '';
$words = array_values(array_filter(array_slice($argv, 1), fn($word) => $word[0] !== '-'));
$command = implode(' ', $words);
$in = function ($name) use ($read, $command) {
    $begins = fn($beginning) => $beginning !== '' && str_starts_with($command, $beginning);
    return array_filter(explode("\n", $read($name)), $begins) !== [];
};
if (preg_grep('/^--prompt=/', $argv)) {
    file_put_contents('passwords', stream_get_contents(STDIN), FILE_APPEND);
}
if ($in('waits')) {
    touch('waiting');
    while (is_file('waits')) {
        usleep(20000);
        clearstatcache();
    }
}
if ($in('leaks')) {
    $leaked = $read('passwords');
    if (is_file('halves')) {
        $between = $read('halves');
        $halves = fn($password) => substr($password, 0, 4) . $between . substr($password, 4);
        $leaked = implode("\n", array_map($halves, explode("\n", rtrim($leaked, "\n")))) . "\n";
    }
    echo $leaked;
    fwrite(STDERR, "Error: injected\n" . $leaked);
    exit(1);
}
if ($in('fails')) {
    fwrite(STDERR, "Error: injected\n");
    exit(1);
}
$option = $words[2] ?? '';
switch ("$words[0] $words[1]") {
    case 'cli version':
        exit("WP-CLI 3.0.1\n");
    case 'core is-installed':
        exit(is_file('installed') ? 0 : 1);
    case 'core install':
        // Because of `--prompt`; the real one also repeats the password.
        echo 'wp ' . implode(' ', array_slice($argv, 1)) . "\n";
        if (is_file('installed') || is_file('installed-late')) {
            exit("WordPress is already installed.\n");
        }
        touch('installed');
        exit("Success: WordPress installed successfully.\n");
    case 'db query':
        if (str_contains($option, 'user_login')) {
            // Nobody has used the administrator that `core install` has made.
            exit(is_file('installed') ? "0\ttest\n" : '');
        }
        break;
    case 'option get':
        exit($read($option) . "\n");
    case 'option update':
        if (!is_file("$option.ignored")) {
            file_put_contents($option, stream_get_contents(STDIN));
        }
        if (is_file('fails-after-update')) {
            rename('fails-after-update', 'fails');
        }
        break;
}
if ($words[0] === 'eval') {
    $urls = fn($name) => [
        (int) is_file("$name.constant"),
        bin2hex($read(is_file("$name.used") ? "$name.used" : $name)),
        bin2hex($read($name)),
    ];
    $fields = ['E2SP-URLS', (int) is_file('multisite'), ...$urls('siteurl'), ...$urls('home')];
    exit(implode(':', $fields) . "\n");
}
echo "Success\n";
"#;

/// Runs WP-CLI on `site` as the web server user.
pub fn wp(site: &Site, args: &[&str]) -> Output {
    let mut command = Command::new("/usr/sbin/runuser");
    command.args(["-u", "www-data", "--", "env", "-i", "PATH=/usr/bin:/bin"]);
    command.args(["/usr/bin/php8.5", WP_CLI, "--skip-packages"]);
    command.arg(format!("--path=/var/www/html/{}", site.0));
    command.args(args).current_dir("/").output().unwrap()
}

/// Whether the login form at `url` accepts `user` with `password`.
pub fn can_log_in(site: &Site, url: &str, user: &str, password: &str) -> bool {
    let mut curl = Command::new("curl");
    for port in [80, 443] {
        curl.args(["--resolve", &format!("{}:{port}:127.0.0.1", site.0)]);
    }
    let out = curl
        .args(["-ksS", "-o", "/dev/null", "-w", "%{http_code}"])
        .args(["--data-urlencode", &format!("log={user}")])
        .args(["--data-urlencode", &format!("pwd={password}")])
        .arg(format!("{url}/wp-login.php"))
        .output()
        .unwrap();
    match String::from_utf8_lossy(&out.stdout).as_ref() {
        "302" => true,
        "200" => false,
        other => panic!("wp-login.php answered {other}: {out:?}"),
    }
}

/// A file moved out of the way; moved back on drop.
pub struct MovedAway(pub &'static str);

impl MovedAway {
    /// Hides `path`. Panics if an earlier one was never moved back.
    pub fn hide(path: &'static str) -> Self {
        let away = Self::away(path);
        assert!(!Path::new(&away).exists(), "{away} exists");
        std::fs::rename(path, away).unwrap();
        Self(path)
    }

    /// Where `path` is meanwhile.
    pub fn away(path: &str) -> String {
        format!("{path}.golden-away")
    }
}

impl Drop for MovedAway {
    /// Moves the file back.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(Self::away(self.0), self.0) {
            eprintln!("cannot restore {}: {e}", self.0);
        }
    }
}

/// The host without the default server of the nginx package; restored on drop, and
/// loaded or not only by the next reload.
struct NoDefaultServer;

impl NoDefaultServer {
    const ENABLED: &str = "/etc/nginx/sites-enabled/default";
    /// Out of the directory: nginx reads every file in it.
    const AWAY: &str = "/etc/nginx/default.golden-away";

    /// Moves the link to it away.
    fn hide() -> Self {
        std::fs::rename(Self::ENABLED, Self::AWAY).unwrap();
        Self
    }
}

impl Drop for NoDefaultServer {
    /// Moves it back.
    fn drop(&mut self) {
        if let Err(e) = std::fs::rename(Self::AWAY, Self::ENABLED) {
            eprintln!("cannot restore {}: {e}", Self::ENABLED);
        }
    }
}

/// Another mode for a path; the old one is restored on drop.
pub struct TestMode(&'static str, std::fs::Permissions);

impl TestMode {
    /// Gives `path` the permission bits `mode`.
    pub fn set(path: &'static str, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let guard = Self(path, std::fs::metadata(path).unwrap().permissions());
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        guard
    }
}

impl Drop for TestMode {
    /// Restores the mode, best effort (the path may be gone).
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(self.0, self.1.clone());
    }
}

/// Runs a command without root's right to ignore file permissions.
pub const WITHOUT_DAC: [&str; 3] = [
    "setpriv",
    "--bounding-set=-dac_override,-dac_read_search",
    "--inh-caps=-dac_override,-dac_read_search",
];

/// What nginx cannot open then, because it belongs to `www-data`.
pub const NGINX_LOGS: [&str; 2] = ["/var/log/nginx/access.log", "/var/log/nginx/error.log"];

/// Runs a command without the right to change owners.
pub const WITHOUT_CHOWN: [&str; 3] = ["setpriv", "--bounding-set=-chown", "--inh-caps=-chown"];

/// Runs a command that cannot write files of more than 512 bytes.
pub const FILES_OF_512_BYTES: [&str; 4] =
    ["sh", "-c", r#"trap '' XFSZ; ulimit -f 1; exec "$@""#, "sh"];

/// [`FILES_OF_512_BYTES`] with 1536 bytes: room for the HTTP block only.
pub const FILES_OF_1536_BYTES: [&str; 4] =
    ["sh", "-c", r#"trap '' XFSZ; ulimit -f 3; exec "$@""#, "sh"];

/// Runs a command as the README tells callers of `--json` to: the files they
/// make are private.
pub const UMASK_077: [&str; 4] = ["sh", "-c", r#"umask 077; exec "$@""#, "sh"];

/// The MySQL server's socket.
pub const DB_SOCKET: &str = "/var/run/mysqld/mysqld.sock";

/// Shell command that makes every new MySQL connection fail in the same way on
/// MariaDB and MySQL; [`DbSocket`] undoes it.
pub const BREAK_DB: &str = "mv /var/run/mysqld/mysqld.sock /var/run/mysqld/mysqld.sock.golden-away \
    && : > /var/run/mysqld/mysqld.sock";

/// Puts the MySQL socket back on drop, if [`BREAK_DB`] ran. Declare it after
/// the [`Site`], whose cleanup needs the server.
pub struct DbSocket;

impl Drop for DbSocket {
    /// Restores the socket; nothing to do if it was never moved.
    fn drop(&mut self) {
        let away = MovedAway::away(DB_SOCKET);
        if Path::new(&away).exists() {
            std::fs::rename(away, DB_SOCKET).unwrap();
        }
    }
}

/// The empty directory of all SSL directories, removed (part of the image, it
/// cannot be renamed); made again on drop.
pub struct NoSslParent;

impl NoSslParent {
    /// Where it is.
    pub const PATH: &str = "/etc/nginx/ssl";

    /// Removes it. Panics if a site has files there.
    pub fn remove() -> Self {
        std::fs::remove_dir(Self::PATH).unwrap();
        Self
    }
}

impl Drop for NoSslParent {
    /// Makes it again.
    fn drop(&mut self) {
        std::fs::create_dir(Self::PATH).unwrap();
    }
}

/// Scripts that replace programs for one run.
pub struct Stubs(pub tempfile::TempDir);

impl Stubs {
    /// No script yet.
    pub fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    /// [`Stubs::new`] at a fixed path, for output that names a script.
    pub fn at_fixed_path() -> Self {
        let mut directory = tempfile::Builder::new();
        let directory = directory.prefix("golden-stubs").rand_bytes(0).tempdir();
        Self(directory.unwrap())
    }

    /// Adds the shell `script` as the program `name`. `$dir` is a directory for
    /// its files.
    pub fn with(self, name: &str, script: &str) -> Self {
        let dir = self.0.path().display();
        let script = format!("#!/bin/sh\ndir='{dir}'\n{script}\n");
        write_executable(&self.0.path().join(name), script.as_bytes(), 0o755);
        self
    }

    /// nginx that runs the shell command `action` instead of its `run`-th run
    /// with the arguments `args`. If that succeeds, the real nginx runs as well.
    pub fn nginx(args: &str, run: u32, action: &str) -> Self {
        Self::new().with_nginx(args, run, action)
    }

    /// Adds the nginx of [`Stubs::nginx`].
    pub fn with_nginx(self, args: &str, run: u32, action: &str) -> Self {
        self.with(
            "nginx",
            &format!(
                "if [ \"$*\" = '{args}' ]; then\n\
                 echo run >> \"$dir/runs\"\n\
                 if [ \"$(wc -l < \"$dir/runs\")\" -eq {run} ]; then {action} || exit 1; fi\n\
                 fi\n\
                 exec /usr/sbin/nginx \"$@\""
            ),
        )
    }

    /// nginx whose reload hangs without reaching the running nginx, as if it was
    /// about to; the file `$dir/hangs` tells ([`interrupt_when`]).
    pub fn hanging_reload() -> Self {
        Self::new().with(
            "nginx",
            "[ \"$1\" != -s ] || { : > \"$dir/hangs\"; exec sleep 600; }\n\
             exec /usr/sbin/nginx \"$@\"",
        )
    }

    /// curl that runs the shell command `before` and then delivers a tiny
    /// "WordPress": `files` (paths; a trailing `/` makes a directory). The fake
    /// acme.sh, which never uses `--output`, gets the real curl. Everybody may
    /// write to the files, so that [`WITHOUT_DAC`] root can.
    pub fn wordpress(self, files: &[&str], before: &str) -> Self {
        let tree = self.0.path().join("tree/wordpress");
        std::fs::create_dir_all(&tree).unwrap();
        for file in files {
            match file.strip_suffix('/') {
                Some(directory) => std::fs::create_dir_all(tree.join(directory)).unwrap(),
                None => std::fs::write(tree.join(file), "<?php\n").unwrap(),
            }
        }
        self.with(
            "curl",
            &format!(
                "case \" $* \" in *' --output '*) ;; *) exec /usr/bin/curl \"$@\" ;; esac\n\
                 {before}\n\
                 while [ \"$1\" != --output ]; do shift; done\n\
                 exec tar -czf \"$2\" --mode=0777 -C \"$dir/tree\" wordpress"
            ),
        )
    }

    /// The archive `wordpress.org` answers with is damaged.
    pub fn damaged_wordpress(self) -> Self {
        let script = "while [ \"$1\" != --output ]; do shift; done\necho '<html>' >\"$2\"";
        self.with("curl", script)
    }

    /// [`Self::damaged_wordpress`]; every other use of curl works.
    pub fn damaged_wordpress_only(self) -> Self {
        let script = "case \" $* \" in *' --output '*' https://'*) ;; *) exec /usr/bin/curl \"$@\" ;; esac\n\
                      while [ \"$1\" != --output ]; do shift; done\necho '<html>' >\"$2\"";
        self.with("curl", script)
    }

    /// The archive does not fit on the disk: the real curl finds it full.
    pub fn full_download_disk(self) -> Self {
        let script = "exec /usr/bin/curl -sS --output /dev/full file:///etc/passwd";
        self.with("curl", script)
    }

    /// Runs `e2sp <args>`, whose `--setup` is that of [`SimulatedWpCli`], with these
    /// scripts, and asserts that it works and starts none of the programs that can
    /// take their time while `site` has WordPress, but nobody has installed it.
    /// Meanwhile anybody could, and would be the administrator.
    pub fn e2sp_with_nothing_slow_before_setup(&self, site: &Site, args: &[&str]) {
        let installed = format!("{}/installed", SimulatedWpCli::STATE);
        let index = format!("/var/www/html/{}/index.php", site.0);
        let mut watch = Self::new();
        for name in ["nginx", "acme.sh", "curl", "openssl"] {
            let script = format!(
                "echo \"{name} $1\" >>\"$dir/all\"\n\
                 [ ! -e {index} ] || [ -e {installed} ] || echo \"{name} $*\" >>\"$dir/open\"\n\
                 PATH='{}' exec {name} \"$@\"",
                self.path()
            );
            watch = watch.with(name, &script);
        }
        let out = watch.e2sp(args);
        assert!(out.status.success(), "{out:?}");
        assert!(Path::new(&installed).exists());
        let calls = |file| std::fs::read_to_string(watch.0.path().join(file));
        let all = calls("all").unwrap();
        for call in ["nginx -T", "nginx -s", "acme.sh --issue", "curl "] {
            assert!(all.contains(call), "the scripts do not see {call}: {all}");
        }
        let open = calls("open").unwrap_or_default();
        assert_eq!(open, "", "ran while anybody could install WordPress");
    }

    /// `PATH` that finds the scripts first.
    pub fn path(&self) -> String {
        let path = std::env::var("PATH").unwrap();
        format!("{}:{path}", self.0.path().display())
    }

    /// Runs `e2sp <args>` with the scripts.
    pub fn e2sp(&self, args: &[&str]) -> Output {
        e2sp_with(args, &[("PATH", &self.path())])
    }
}

/// Files of a "WordPress" that `spawn` accepts.
pub const WORDPRESS_FILES: [&str; 3] = ["index.php", "wp-config-sample.php", "wp-content/"];

/// nginx failing in a way its real version would not word.
pub const NGINX_FAILS: &str = "{ echo 'nginx: injected' >&2; false; }";

/// [`NGINX_FAILS`] for this and every later command of the stub.
pub const NGINX_BREAKS: &str =
    "{ printf '#!/bin/sh\\necho nginx: injected >&2; exit 1\\n' >\"$0\"; exec \"$0\"; }";

/// Panics if anything of `site` is left but what `acme.sh --remove` keeps.
pub fn assert_unregistered(site: &Site) {
    let acme = Site::acme_dir(site.0);
    let conf = format!("{acme}/{}.conf", site.0);
    assert!(!Path::new(&conf).exists(), "{conf} is still registered");
    std::fs::remove_dir_all(acme).unwrap();
    Site::assert_absent(site.0);
}

/// Creates `site` with everything a site can have, offline: a certificate, a
/// tiny WordPress and its database. Needs the fake acme.sh.
pub fn spawn_complete(site: &Site) {
    let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
    let out = stubs.e2sp(&["spawn", site.0, "--ssl"]);
    assert!(out.status.success(), "{out:?}");
}

/// Creates the static `site`.
pub fn spawn_static(site: &Site) {
    let out = e2sp(&["spawn", site.0, "--no-wp"]);
    assert!(out.status.success(), "{out:?}");
}

/// Deletes `site` and what acme.sh keeps of it, then creates it again, static.
pub fn respawn_static(site: &Site) {
    drop(Site(site.0));
    Site::assert_absent(site.0);
    spawn_static(site);
}

/// The config that e2sp 0.1.x wrote for the static `site`, with PHP-FPM `php`.
pub fn legacy_config_of(site: &Site, php: &str) -> String {
    include_str!("legacy/http.conf.template")
        .replace("!{{site_name}}!", site.0)
        .replace("!{{site_path}}!", &format!("/var/www/html/{}", site.0))
        .replace(
            "!{{php_fpm_socket}}!",
            &format!("/var/run/php/php{php}-fpm.sock"),
        )
}

/// [`respawn_static`] with the config of e2sp 0.1.x and PHP 8.5, which nginx has
/// loaded. Returns the config.
pub fn respawn_legacy(site: &Site) -> String {
    respawn_static(site);
    let config = legacy_config_of(site, "8.5");
    load_config(site, &config);
    config
}

/// Gives `site` this config and waits until nginx runs it.
pub fn load_config(site: &Site, config: &str) {
    reload_completely(|| {
        std::fs::write(config_of(site), config).unwrap();
        reload_nginx();
    });
}

/// [`respawn_static`] with a WordPress, which is not installed yet.
pub fn respawn_wordpress(site: &Site) {
    drop(Site(site.0));
    Site::assert_absent(site.0);
    let stubs = Stubs::new().wordpress(&WORDPRESS_FILES, "");
    let out = stubs.e2sp(&["spawn", site.0]);
    assert!(out.status.success(), "{out:?}");
}

/// The nginx config of `site`.
pub fn config_of(site: &Site) -> String {
    format!("{CONF_D}/{}.conf", site.0)
}

/// Runs `e2sp <args>` with `stubs` and without root's right to ignore file
/// modes, for scripts that make a directory read-only. The modes are restored.
pub fn e2sp_with_modes(stubs: &Stubs, args: &[&str]) -> Output {
    let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
    let _modes = [CONF_D, NoSslParent::PATH].map(|path| TestMode::set(path, 0o755));
    e2sp_limited(&WITHOUT_DAC, args, &[("PATH", &stubs.path())])
}

/// nginx whose `run`-th `-t` fails and makes `conf.d` read-only, so that no
/// config can be restored.
pub fn nginx_blocking_restore(run: u32) -> Stubs {
    let action = format!("{{ chmod 0555 {CONF_D}; echo 'nginx: injected' >&2; false; }}");
    Stubs::nginx("-t", run, &action)
}

/// Restores on drop what [`e2sp_whose_rollback_fails`] changes on the host.
pub struct ParentModes {
    _socket: DbSocket,
    _modes: Vec<TestMode>,
}

impl ParentModes {
    /// The directories in which a rollback removes something.
    const ALL: [&str; 3] = ["/var/www/html", "/etc/nginx/ssl", CONF_D];

    /// Notes the modes. Declare it after the [`Site`].
    pub fn keep() -> Self {
        let modes = Self::ALL.map(|path| (path, 0o755));
        let logs = NGINX_LOGS.map(|path| (path, 0o666));
        let all = modes.into_iter().chain(logs);
        Self {
            _socket: DbSocket,
            _modes: all
                .chain([("/var/run/mysqld", 0o777)])
                .map(|(path, mode)| TestMode::set(path, mode))
                .collect(),
        }
    }
}

/// Sockets of the PHP-FPM versions that the e2e image can have.
const PHP_SOCKETS: [&str; 3] = [
    "/run/php/php8.1-fpm.sock",
    "/run/php/php8.3-fpm.sock",
    "/run/php/php8.5-fpm.sock",
];

/// Runs `e2sp <args>`, a `spawn --ssl --setup`, whose last step, the setup, fails and
/// then every step of the rollback: acme.sh cannot unregister the domain, and while
/// the setup waits, MySQL goes away and the [`ParentModes`] become read-only.
pub fn e2sp_whose_rollback_fails(stubs: Stubs, args: &[&str]) -> Output {
    // Made by this run or not: root needs its right to ignore file modes to look into
    // an existing one.
    let _ = std::fs::remove_dir_all("/var/cache/e2sp/wp-cli");
    // The default server on `[::]:80`: whose that address is can only be told by a file
    // in the site directory, which root cannot write there without that right.
    let _no_default = NoDefaultServer::hide();
    // Only the web server's user may connect to PHP otherwise.
    let _php = PHP_SOCKETS
        .into_iter()
        .filter(|path| Path::new(path).exists())
        .map(|path| TestMode::set(path, 0o666))
        .collect::<Vec<_>>();
    let wp_cli = SimulatedWpCli::install();
    wp_cli.set("waits", "core install");
    wp_cli.set("fails", "core install");
    let refuse = "[ \"$1\" != --remove ] || { echo 'acme.sh: injected' >&2; exit 1; }\n\
                  exec /usr/local/bin/acme.sh \"$@\"";
    let stubs = stubs
        .with("acme.sh", refuse)
        .wordpress(&WORDPRESS_FILES, "");
    let path = stubs.path();
    std::thread::scope(|scope| {
        let run = scope.spawn(|| e2sp_limited(&WITHOUT_DAC, args, &[("PATH", &path)]));
        SimulatedWpCli::wait_until_waiting();
        let read_only = format!("{BREAK_DB} && chmod 0555 {}", ParentModes::ALL.join(" "));
        let broken = Command::new("sh").args(["-c", &read_only]).status();
        SimulatedWpCli::go_on();
        assert!(broken.unwrap().success());
        run.join().unwrap()
    })
}

/// Runs the real `nginx -s reload`, for a test that leaves nginx with an old
/// configuration.
pub fn reload_nginx() {
    let run = Command::new("nginx").args(["-s", "reload"]).output();
    let run = run.unwrap();
    assert!(run.status.success(), "{run:?}");
}

/// Directories in which each step of `delete` (by its code) removes something.
const PARENTS: [(&str, &str); 3] = [
    ("site_directory", "/var/www/html"),
    ("nginx_config", CONF_D),
    ("ssl_directory", NoSslParent::PATH),
];

/// Runs `e2sp <args>`, a `delete`, with `stubs` in a way that exactly the
/// removal steps `failing` (their codes) fail. Everything is as before after it.
pub fn e2sp_failing(failing: &[&str], stubs: Stubs, args: &[&str]) -> Output {
    let _socket = DbSocket;
    let _logs = NGINX_LOGS.map(|path| TestMode::set(path, 0o666));
    let read_only = PARENTS.iter().filter(|(step, _)| failing.contains(step));
    let _modes: Vec<TestMode> = read_only
        .map(|(_, path)| TestMode::set(path, 0o555))
        .collect();
    if failing.contains(&"database") {
        let broken = Command::new("sh").args(["-c", BREAK_DB]).status();
        assert!(broken.unwrap().success());
    }
    let stubs = if failing.contains(&"acme_registration") {
        stubs.with("acme.sh", ACME_KEEPS)
    } else {
        stubs
    };
    e2sp_limited(&WITHOUT_DAC, args, &[("PATH", &stubs.path())])
}

/// acme.sh that cannot unregister a domain.
const ACME_KEEPS: &str = "[ \"$1\" != --remove ] || { echo 'acme.sh: injected' >&2; exit 1; }\n\
     exec /usr/local/bin/acme.sh \"$@\"";

/// `PATH` without the fake acme.sh.
pub const PATH_WITHOUT_ACME: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Where e2sp looks for an acme.sh that is not on `PATH`.
pub const ACME_FALLBACK: &str = "/root/.acme.sh/acme.sh";

/// An acme.sh that e2sp refuses to run, as anybody could change it. Use it with
/// [`PATH_WITHOUT_ACME`].
pub fn untrusted_acme() -> TestFile {
    use std::os::unix::fs::PermissionsExt;
    let file = TestFile::create(ACME_FALLBACK, "#!/bin/sh\n");
    std::fs::set_permissions(&file.0, PermissionsExt::from_mode(0o777)).unwrap();
    file
}

/// Runs `e2sp <args>` with an nginx that disappears after its `-T`, so that the
/// `nginx -t` at the end of a `delete` cannot be started. acme.sh is not found.
pub fn e2sp_losing_nginx(args: &[&str]) -> Output {
    let script = "PATH=/usr/sbin:/usr/bin:/bin\n\
                  [ \"$1\" != -T ] || rm \"$0\"\n\
                  exec /usr/sbin/nginx \"$@\"";
    let stubs = Stubs::new().with("nginx", script);
    let only = stubs.0.path().to_str().unwrap().to_string();
    e2sp_with(args, &[("PATH", &only)])
}

// ===== Registrations in acme.sh, and other configs =====

/// acme.sh's record of `site`, if it tracks the site.
pub fn registration_of(site: &Site) -> Option<String> {
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    std::fs::read_to_string(conf).ok()
}

/// Where acme.sh puts the challenge files of `site`, if it tracks the site.
pub fn webroot_of(site: &Site) -> Option<String> {
    let conf = registration_of(site)?;
    let line = conf.lines().find_map(|l| l.strip_prefix("Le_Webroot="))?;
    Some(line.trim_matches('\'').to_string())
}

/// Issues a certificate for `site` as an older e2sp did, with the site directory;
/// `env` can make it fail, which leaves the registration.
pub fn register_with_site_directory(site: &Site, env: &[(&str, &str)]) {
    let root = format!("/var/www/html/{}", site.0);
    let issue = ["--issue", "-d", site.0, "--webroot", &root];
    let mut acme = Command::new("acme.sh");
    acme.args(issue).args(["--server", "letsencrypt"]);
    acme.envs(env.iter().copied()).output().unwrap();
    assert_eq!(webroot_of(site), Some(root));
}

/// A host on which acme.sh's cron writes the old record of the moved `site` back while
/// `migrate-acme` checks a later one: a renewal that began before the run ends then.
/// Once only. The later site must be one with a registration.
pub fn cron_writes_back(site: &Site) -> Stubs {
    let conf = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    let stubs = Stubs::new();
    let before = registration_of(site).unwrap();
    std::fs::write(stubs.0.path().join("before"), before).unwrap();
    let outside = crate::support::CHALLENGE_ROOT;
    stubs.with(
        "nginx",
        &format!(
            "[ \"$1\" != -T ] || ! grep -q '{outside}' {conf} || [ -e \"$dir/done\" ] || {{ cp \"$dir/before\" {conf}; : >\"$dir/done\"; }}\nexec /usr/sbin/nginx \"$@\""
        ),
    )
}

/// A registration in acme.sh for a domain that is no site, with a webroot below
/// `/var/www`; gone on drop.
pub struct ForeignRegistration(pub &'static str);

impl ForeignRegistration {
    /// Registers `domain`, which must not be there.
    pub fn create(domain: &'static str) -> Self {
        let foreign = Self(domain);
        let text = format!("Le_Domain='{domain}'\nLe_Webroot='/var/www/html/{domain}'\n");
        std::fs::create_dir(Site::acme_dir(domain)).unwrap();
        std::fs::write(foreign.conf(), text).unwrap();
        foreign
    }

    /// Its domain conf.
    pub fn conf(&self) -> String {
        format!("{}/{}.conf", Site::acme_dir(self.0), self.0)
    }
}

impl Drop for ForeignRegistration {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(Site::acme_dir(self.0));
    }
}

/// Another config of the host, which nginx has loaded; gone on drop.
pub struct OtherConfig(Option<TestFile>);

impl OtherConfig {
    /// Loads it.
    pub fn load(text: &str) -> Self {
        let path = format!("{CONF_D}/e2sp-test-other.conf");
        let mut file = None;
        reload_completely(|| {
            file = Some(TestFile::create(path, text));
            reload_nginx();
        });
        Self(file)
    }
}

impl Drop for OtherConfig {
    /// Has nginx forget it.
    fn drop(&mut self) {
        self.0.take();
        reload_nginx();
    }
}

/// Gives the registration of `site` another line for the webroot.
pub fn set_webroot_line(site: &Site, line: &str) {
    let now = format!("Le_Webroot='{}'", webroot_of(site).unwrap());
    let conf = registration_of(site).unwrap();
    let path = format!("{}/{}.conf", Site::acme_dir(site.0), site.0);
    std::fs::write(path, conf.replace(&now, line)).unwrap();
}

/// The config that e2sp 0.1.x wrote for `site` with HTTPS and PHP 8.5.
pub fn legacy_https_config_of(site: &Site) -> String {
    let https = include_str!("legacy/https.conf.template")
        .replace("!{{site_name}}!", site.0)
        .replace("!{{site_path}}!", &format!("/var/www/html/{}", site.0))
        .replace(
            "!{{ssl_path}}!",
            &format!("{}/{}", NoSslParent::PATH, site.0),
        )
        .replace("!{{php_fpm_socket}}!", "/var/run/php/php8.5-fpm.sock");
    format!("{}\n{https}", legacy_config_of(site, "8.5"))
}

/// Makes the static `site` one that e2sp 0.1.x gave HTTPS: config and registration
/// look into the site directory. Returns the config that this version writes. Needs
/// the fake acme.sh.
pub fn respawn_legacy_https(site: &Site) -> String {
    drop(Site(site.0));
    Site::assert_absent(site.0);
    let out = e2sp(&["spawn", site.0, "--no-wp", "--ssl"]);
    assert!(out.status.success(), "{out:?}");
    let new = std::fs::read_to_string(config_of(site)).unwrap();
    make_legacy_https(site);
    new
}

/// Gives a site with HTTPS the config and the webroot of e2sp 0.1.x again.
pub fn make_legacy_https(site: &Site) {
    set_webroot_line(site, &format!("Le_Webroot='/var/www/html/{}'", site.0));
    load_config(site, &legacy_https_config_of(site));
}
