//! Database utility module for managing MySQL/MariaDB databases.
//!
//! This module provides functions for creating databases and managing
//! user privileges in MySQL/MariaDB installations.
//!
//! # Features
//!
//! - Automatic database creation with UTF8MB4 support
//! - WordPress user privilege management
//! - Automatic retry with numeric suffixes for duplicate names
//! - Comprehensive error handling with specific error types
//! - Database existence checking
//! - Safe database name validation
//!
//! # Examples
//!
//! ```ignore
//! use crate::utils::db;
//!
//! // Create a WordPress database
//! match db::create_wordpress_database("my_blog", true) {
//!     Ok(name) => println!("Database created: {}", name),
//!     Err(e) => eprintln!("Failed: {}", e),
//! }
//!
//! // Generate a database name from site name
//! let db_name = db::create_db_name("example.com");
//! assert_eq!(db_name, "wp_example_com");
//! ```

use crate::cli::outcome::WarningCode;
use crate::constants::{
    DB_CHARSET, DB_COLLATION, DB_CONNECT_TIMEOUT, DB_HOST, DB_IO_TIMEOUT,
    DB_LOCK_WAIT_TIMEOUT_SECS, DB_ROOT_USER, DB_USER,
};
use crate::utils::diag;
use crate::utils::term::{err, out};
use mysql::prelude::*;
use mysql::*;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Custom error type for database operations.
///
/// Provides specific error variants for different failure scenarios
/// in database operations, enabling better error handling and recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbError {
    /// Connection to the database server failed
    ConnectionError(String),
    /// MySQL/MariaDB returned an error during query execution
    MySqlError(String),
    /// Attempted to create a database that already exists
    DatabaseExists(String),
    /// Insufficient privileges to perform the operation
    PermissionDenied(String),
    /// The provided database name violates naming rules
    InvalidDatabaseName(String),
    /// The server gave up a lock wait (error 1205): another session holds a
    /// lock; the statement was not applied. Usually e2sp's own
    /// `lock_wait_timeout` (`limit_secs`), but on MySQL an InnoDB row-lock
    /// wait (`innodb_lock_wait_timeout`) returns 1205 too.
    LockWaitTimeout {
        /// The `lock_wait_timeout` e2sp set for the session, in seconds.
        limit_secs: u32,
    },
    /// No answer to a statement within `limit_secs` (client read/write
    /// timeout): server hung, overloaded, or a wait `lock_wait_timeout` does
    /// not bound. e2sp kills the session ([`run_bounded`]), but the statement
    /// may already have taken effect; `hint` says what to do about that.
    IoTimeout {
        /// The client read/write timeout, in seconds.
        limit_secs: u64,
        /// Follow-up for the statement that timed out.
        hint: TimeoutHint,
    },
}

/// What the user should do after a statement timed out
/// ([`DbError::IoTimeout`]) or, for a `CREATE DATABASE`, lost its connection
/// ([`unanswered_create`]). Depends on the statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeoutHint {
    /// Nothing: read-only, or e2sp cleans up itself (a failed `GRANT` is
    /// undone, a failed `REVOKE` is reported with the statement to run).
    None,
    /// A `CREATE DATABASE`: the database may exist; `delete --force` drops it.
    LeftoverDatabase,
    /// A `DROP DATABASE` of `db_name`: it may be gone, its grant not revoked.
    MaybeDropped {
        /// The database.
        db_name: String,
    },
}

impl std::fmt::Display for TimeoutHint {
    /// The hint as a sentence tail (empty for [`TimeoutHint::None`]).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimeoutHint::None => Ok(()),
            TimeoutHint::LeftoverDatabase => write!(
                f,
                "; the CREATE may still have taken effect: \
                 `e2sp delete <site> --force` removes a leftover database"
            ),
            TimeoutHint::MaybeDropped { db_name } => write!(
                f,
                "; the DROP may still have taken effect: if '{db_name}' is gone, \
                 run as MySQL root: {}",
                revoke_statement(db_name)
            ),
        }
    }
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::ConnectionError(msg) => write!(f, "Connection failed: {}", msg),
            DbError::MySqlError(msg) => write!(f, "MySQL error: {}", msg),
            DbError::DatabaseExists(db) => write!(f, "Database '{}' already exists", db),
            DbError::PermissionDenied(msg) => write!(f, "Permission denied: {}", msg),
            DbError::InvalidDatabaseName(msg) => write!(f, "Invalid database name: {}", msg),
            DbError::LockWaitTimeout { limit_secs } => write!(
                f,
                "Lock wait timeout (error 1205; e2sp sets lock_wait_timeout = {limit_secs} s): \
                 another session holds a lock (e.g. an open transaction); the statement was not \
                 applied, retry once the lock is released"
            ),
            DbError::IoTimeout { limit_secs, hint } => write!(
                f,
                "No answer from the MySQL server within {limit_secs} s (hung, overloaded or \
                 waiting for a lock); e2sp ended its session{hint}"
            ),
        }
    }
}

impl std::error::Error for DbError {}

impl From<mysql::Error> for DbError {
    /// Converts a MySQL error with the production limits
    /// ([`DbLimits::PRODUCTION`]); see [`DbLimits::classify`].
    fn from(err: mysql::Error) -> Self {
        DbLimits::PRODUCTION.classify(err)
    }
}

/// Time limits of one e2sp MySQL session: every connection gets them
/// ([`bounded_opts`]), so no statement can block e2sp forever.
///
/// Production code uses [`DbLimits::PRODUCTION`] only; tests build short
/// limits directly (the fields are private, there is no runtime override).
#[derive(Debug, Clone, Copy)]
struct DbLimits {
    /// Server-side `lock_wait_timeout`, in seconds (≥ 1).
    lock_wait_secs: u32,
    /// Client read/write timeout per I/O call (non-zero); also the limit of
    /// connecting as a whole ([`connect_within`]).
    io: Duration,
    /// TCP connect timeout (non-zero; TCP fallback only).
    connect: Duration,
}

impl DbLimits {
    /// The limits from `constants` ([`DB_LOCK_WAIT_TIMEOUT_SECS`],
    /// [`DB_IO_TIMEOUT`], [`DB_CONNECT_TIMEOUT`]).
    const PRODUCTION: DbLimits = DbLimits {
        lock_wait_secs: DB_LOCK_WAIT_TIMEOUT_SECS,
        io: DB_IO_TIMEOUT,
        connect: DB_CONNECT_TIMEOUT,
    };

    /// The statement that applies [`DbLimits::lock_wait_secs`] to the session.
    fn lock_wait_statement(&self) -> String {
        format!("SET SESSION lock_wait_timeout = {}", self.lock_wait_secs)
    }

    /// Maps a MySQL error to a [`DbError`], naming these limits on timeouts.
    ///
    /// - 1205 (`ER_LOCK_WAIT_TIMEOUT`): [`DbError::LockWaitTimeout`]
    /// - client read/write timeout ([`is_io_timeout`]): [`DbError::IoTimeout`]
    /// - 1007: [`DbError::DatabaseExists`]; 1044, 1045:
    ///   [`DbError::PermissionDenied`]
    /// - anything else: [`DbError::MySqlError`]
    fn classify(&self, err: mysql::Error) -> DbError {
        if is_io_timeout(&err) {
            return DbError::IoTimeout {
                limit_secs: self.io.as_secs(),
                hint: TimeoutHint::None,
            };
        }
        match err {
            mysql::Error::MySqlError(ref e) => match e.code {
                1205 => DbError::LockWaitTimeout {
                    limit_secs: self.lock_wait_secs,
                },
                1007 => DbError::DatabaseExists(e.message.clone()),
                1044 | 1045 => DbError::PermissionDenied(e.message.clone()),
                _ => DbError::MySqlError(e.message.clone()),
            },
            _ => DbError::MySqlError(err.to_string()),
        }
    }
}

/// Whether `err` is an expired client read/write timeout.
///
/// Linux reports `SO_RCVTIMEO`/`SO_SNDTIMEO` expiry as EAGAIN (`WouldBlock`).
/// mysql 26 does every packet read and write through mysql_common's
/// `MySyncFramed`, which wraps it in `CodecError` (the `io::Error` is only
/// reachable through `source()`). Not a limit of ours, so not matched:
/// `ETIMEDOUT` (`TimedOut`: TCP retransmission/keepalive gave up, a dead
/// connection) and a TCP connect timeout (`DriverError::ConnectTimeout`).
fn is_io_timeout(err: &mysql::Error) -> bool {
    use std::error::Error as _;
    let mysql::Error::CodecError(codec) = err else {
        return false;
    };
    codec
        .source()
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
}

/// [`run_statement`] whose error gets `hint` if the statement timed out.
///
/// # Arguments
///
/// * `conn` - The connection.
/// * `limits` - Its session's limits.
/// * `hint` - Follow-up if the statement times out.
/// * `statement` - The statement to run on `conn`.
///
/// # Errors
///
/// The mapped error of `statement`.
fn run_bounded<T>(
    conn: &mut Conn,
    limits: &DbLimits,
    hint: TimeoutHint,
    statement: impl FnOnce(&mut Conn) -> mysql::Result<T>,
) -> Result<T, DbError> {
    run_statement(conn, limits, statement).map_err(|failure| with_hint(failure.cause, hint))
}

/// Why a statement failed ([`run_statement`]).
#[derive(Debug)]
struct StatementFailure {
    /// The mapped error, without a hint.
    cause: DbError,
    /// It got no answer and its session could not be ended: it may take effect
    /// at any time.
    pending: bool,
}

/// Runs `statement` on `conn`, mapping its error with `limits`
/// ([`DbLimits::classify`]). On a client timeout the server may still be
/// running the abandoned statement (and would apply it later), so its session
/// is killed ([`kill_session`]).
///
/// # Arguments
///
/// * `conn` - The connection.
/// * `limits` - Its session's limits.
/// * `statement` - The statement to run on `conn`.
///
/// # Errors
///
/// The mapped error of `statement`, and whether it may still take effect.
fn run_statement<T>(
    conn: &mut Conn,
    limits: &DbLimits,
    statement: impl FnOnce(&mut Conn) -> mysql::Result<T>,
) -> Result<T, StatementFailure> {
    let id = conn.connection_id();
    statement(conn).map_err(|e| {
        let cause = limits.classify(e);
        let abandoned = matches!(cause, DbError::IoTimeout { .. });
        StatementFailure {
            pending: abandoned && !kill_session(id, limits),
            cause,
        }
    })
}

/// Sets `hint` on a [`DbError::IoTimeout`]; other errors are returned as is.
///
/// # Arguments
///
/// * `err` - The mapped error.
/// * `hint` - The follow-up for the statement that failed.
fn with_hint(err: DbError, hint: TimeoutHint) -> DbError {
    match err {
        DbError::IoTimeout { limit_secs, .. } => DbError::IoTimeout { limit_secs, hint },
        other => other,
    }
}

/// Ends server session `id` ([`end_session`]), so that a statement e2sp gave
/// up on does not wait for its lock any longer. Best effort: a failure is only
/// a warning. No guarantee either way: the server ends the session shortly
/// after it has answered, and a statement whose lock is released in between is
/// still applied (seen on MariaDB under load).
///
/// # Arguments
///
/// * `id` - The server's connection id of the abandoned session.
/// * `limits` - Limits of the killing session.
///
/// # Returns
///
/// Whether the server ends the session, or had done so already.
fn kill_session(id: u32, limits: &DbLimits) -> bool {
    warn_unless_ended(id, end_session(id, limits))
}

/// Runs `KILL CONNECTION`, which also aborts a lock wait, from a new
/// connection.
///
/// # Arguments
///
/// See [`kill_session`].
///
/// # Errors
///
/// No connection, or the server refused. A session that is already gone is
/// fine.
fn end_session(id: u32, limits: &DbLimits) -> Result<(), DbError> {
    let mut conn = create_connection_with(&DbConfig::default(), limits)?;
    let killed = conn.query_drop(format!("KILL CONNECTION {id}"));
    ok_if_server_error(killed, ER_NO_SUCH_THREAD).map_err(|e| limits.classify(e))
}

/// Whether `ended` ([`end_session`] of session `id`) worked; warns if not.
fn warn_unless_ended(id: u32, ended: Result<(), DbError>) -> bool {
    ended.inspect_err(|e| warn_session_not_ended(id, e)).is_ok()
}

/// Warns that server session `id` could not be ended because of `error`.
fn warn_session_not_ended(id: u32, error: &DbError) {
    let text = format!(
        "✗ Could not end the timed-out MySQL session {id}: {error}. Its statement may still take effect."
    );
    diag::warn(WarningCode::MysqlSessionNotEnded, None, &text);
}

/// `KILL` of a session that already ended.
const ER_NO_SUCH_THREAD: u16 = 1094;

/// `REVOKE` of a grant that does not exist.
const ER_NONEXISTING_GRANT: u16 = 1141;

/// Treats server error `code` as success: the statement's goal already holds
/// (e.g. [`ER_NO_SUCH_THREAD`], [`ER_NONEXISTING_GRANT`]).
///
/// # Arguments
///
/// * `result` - The statement's result.
/// * `code` - The server error code that means "already done".
fn ok_if_server_error(result: mysql::Result<()>, code: u16) -> mysql::Result<()> {
    match result {
        Err(mysql::Error::MySqlError(ref e)) if e.code == code => Ok(()),
        other => other,
    }
}

/// Applies `limits` to connection options: client read/write and TCP connect
/// timeouts, and the session's `lock_wait_timeout` (run on connect by the
/// mysql crate, so a connection never exists without it).
///
/// # Arguments
///
/// * `opts` - Options naming the server and user.
/// * `limits` - The limits to apply.
fn bounded_opts(opts: OptsBuilder, limits: &DbLimits) -> OptsBuilder {
    opts.read_timeout(Some(limits.io))
        .write_timeout(Some(limits.io))
        .tcp_connect_timeout(Some(limits.connect))
        .init(vec![limits.lock_wait_statement()])
}

/// Configuration for database connection.
///
/// Holds the necessary parameters for establishing a connection
/// to a MySQL/MariaDB server.
///
/// # Fields
///
/// * `host` - Hostname or IP address of the database server
/// * `port` - Port number for the database connection (default: 3306)
/// * `user` - Username for authentication
/// * `password` - Optional password for authentication
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::DbConfig;
///
/// let config = DbConfig::default(); // Uses root@localhost:3306 with no password
/// ```
pub struct DbConfig {
    host: String,
    port: u16,
    user: String,
    password: Option<String>,
}

impl Default for DbConfig {
    /// Creates a default database configuration.
    ///
    /// Uses values from constants:
    /// - Host: DB_HOST (typically "localhost")
    /// - Port: 3306 (MySQL/MariaDB default)
    /// - User: DB_ROOT_USER (typically "root")
    /// - Password: None (for local development)
    ///
    /// # Security Note
    ///
    /// This configuration assumes a local development environment
    /// where root has no password. For production, always use
    /// proper authentication.
    fn default() -> Self {
        DbConfig {
            host: DB_HOST.to_string(),
            port: 3306,
            user: DB_ROOT_USER.to_string(),
            password: None, // No password for local root
        }
    }
}

/// Creates a new MySQL/MariaDB database with UTF8MB4 encoding and grants privileges to WordPress user.
///
/// This function performs a complete database setup for WordPress:
/// 1. Creates a database with UTF8MB4 character set for full Unicode support
/// 2. Sets utf8mb4_general_ci collation for case-insensitive comparisons
/// 3. Grants all privileges on the database to the WordPress user
/// 4. Automatically retries with numeric suffixes if the database exists
///
/// # Arguments
///
/// * `db_name` - The desired name for the database
/// * `should_retry` - If true, automatically appends numeric suffixes (_1, _2, etc.) when name is taken
///
/// # Returns
///
/// * `Ok(String)` - The actual database name created (may include suffix if retries were needed)
/// * `Err(DbError)` - If creation failed or all retry attempts exhausted
///
/// # Retry Behavior
///
/// When `should_retry` is true and the database exists:
/// - Tries `db_name_1`, `db_name_2`, ... up to `db_name_20`
/// - Returns the first available name
/// - Fails if all 20 variations exist
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::create_wordpress_database;
///
/// // Create with automatic retry
/// match create_wordpress_database("wp_blog", true) {
///     Ok(name) => {
///         if name != "wp_blog" {
///             println!("Created with suffix: {}", name);
///         }
///     }
///     Err(e) => eprintln!("Failed: {}", e),
/// }
///
/// // Create without retry (fails if exists)
/// match create_wordpress_database("wp_blog", false) {
///     Ok(name) => println!("Created: {}", name),
///     Err(DbError::DatabaseExists(_)) => println!("Database already exists"),
///     Err(e) => eprintln!("Other error: {}", e),
/// }
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Database name is invalid (see [`validate_db_name`])
/// - Connection to MySQL fails
/// - User lacks CREATE privileges
/// - Database exists and `should_retry` is false
/// - All retry attempts (up to _20) are exhausted
/// - A statement exceeds a session limit ([`DbError::LockWaitTimeout`],
///   [`DbError::IoTimeout`]); if the database was created but its grant
///   failed, it is dropped again (see [`create_database_with`])
///
/// # Security
///
/// The function grants all privileges to the WordPress user specified
/// in DB_USER constant. Ensure this user is properly configured with
/// limited host access (typically 'localhost' only).
pub fn create_wordpress_database(db_name: &str, should_retry: bool) -> Result<String, DbError> {
    create_wordpress_database_with(db_name, should_retry, &DbLimits::PRODUCTION)
}

/// [`create_wordpress_database`] without retries that also tells what a
/// failure may have left behind.
///
/// # Arguments
///
/// * `db_name` - The name of the database.
///
/// # Errors
///
/// See [`create_wordpress_database`].
pub fn create_site_database(db_name: &str) -> Result<String, CreateFailure> {
    try_create_database(db_name, false, &DbLimits::PRODUCTION)
}

/// Why no usable database was created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFailure {
    /// The error to report.
    pub cause: DbError,
    /// What may be left; `None` if it is certain that nothing is.
    pub left: Option<LeftByCreate>,
}

impl From<DbError> for CreateFailure {
    /// A failure before `CREATE DATABASE`: nothing is left.
    fn from(cause: DbError) -> Self {
        Self { cause, left: None }
    }
}

/// What a failed database creation may have left ([`CreateFailure::left`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftByCreate {
    /// e2sp created the database and could not drop it again.
    Database,
    /// The database is dropped again; the grant on it may remain, or still be
    /// applied.
    Grant,
    /// The server never answered the `CREATE DATABASE`: a database of that
    /// name may exist, and nothing proves that it is e2sp's.
    Unknown,
}

/// [`create_wordpress_database`] with explicit session `limits` (short ones
/// in tests).
///
/// # Arguments
///
/// * `db_name` - The desired name for the database.
/// * `should_retry` - Try `_1`..`_20` suffixes when the name is taken.
/// * `limits` - Time limits of the session.
fn create_wordpress_database_with(
    db_name: &str,
    should_retry: bool,
    limits: &DbLimits,
) -> Result<String, DbError> {
    try_create_database(db_name, should_retry, limits).map_err(|failure| failure.cause)
}

/// Does the work of [`create_wordpress_database_with`].
///
/// # Arguments
///
/// See [`create_wordpress_database_with`].
///
/// # Errors
///
/// See [`create_wordpress_database`], with what may be left behind.
fn try_create_database(
    db_name: &str,
    should_retry: bool,
    limits: &DbLimits,
) -> Result<String, CreateFailure> {
    validate_db_name(db_name)?;
    let mut conn = create_connection_with(&DbConfig::default(), limits)?;

    let mut suffix: u32 = 0;
    let max_retries: u32 = 20;

    loop {
        // Generate the database name with suffix if needed
        let current_db_name = if suffix == 0 {
            db_name.to_string()
        } else {
            let new_name = format!("{}_{}", db_name, suffix);
            out!(
                "Database '{}' exists, trying with suffix: {}",
                db_name,
                suffix
            );
            new_name
        };

        validate_db_name(&current_db_name)?;

        if !schema_exists(&mut conn, &current_db_name, limits)? {
            create_database_with(&mut conn, &current_db_name, limits)?;
            if suffix > 0 {
                out!(
                    "  Note: Original name '{}' was taken, used suffix _{}",
                    db_name,
                    suffix
                );
            }

            return Ok(current_db_name);
        } else {
            if !should_retry {
                return Err(DbError::DatabaseExists(current_db_name).into());
            }
        }

        // Database exists, check if we've exceeded max retries
        if suffix >= max_retries {
            return Err(DbError::DatabaseExists(format!(
                "'{}' and 20 variations (up to _{}) all exist",
                db_name, max_retries
            ))
            .into());
        }

        // Try next suffix
        suffix += 1;
    }
}

/// MySQL/MariaDB Unix sockets, in lookup order: Debian/Ubuntu, macOS,
/// CentOS/RHEL, alternative.
const SOCKET_PATHS: [&str; 4] = [
    "/var/run/mysqld/mysqld.sock",
    "/tmp/mysql.sock",
    "/var/lib/mysql/mysql.sock",
    "/var/run/mysql/mysql.sock",
];

/// [`create_connection_with`] the production limits
/// ([`DbLimits::PRODUCTION`]).
///
/// # Arguments
///
/// * `config` - Server and user.
///
/// # Errors
///
/// See [`create_connection_with`].
fn create_connection(config: &DbConfig) -> Result<Conn, DbError> {
    create_connection_with(config, &DbLimits::PRODUCTION)
}

/// Creates a connection to the MySQL/MariaDB server, bounded by `limits`:
/// connecting as a whole by `limits.io` ([`connect_within`]), the session by
/// [`bounded_opts`].
///
/// Root uses Unix-socket authentication (no password; the process must run
/// as system root, i.e. via sudo) on the first existing [`SOCKET_PATHS`]
/// entry, else falls back to TCP (which then likely fails, with a hint).
/// Other users connect over TCP with their password.
///
/// # Arguments
///
/// * `config` - Server and user.
/// * `limits` - Time limits of the session.
///
/// # Errors
///
/// [`DbError::ConnectionError`], also when the server does not answer in time
/// ([`no_answer`]) or the session limit cannot be set.
fn create_connection_with(config: &DbConfig, limits: &DbLimits) -> Result<Conn, DbError> {
    let socket = SOCKET_PATHS
        .into_iter()
        .find(|path| std::path::Path::new(path).exists());
    connect_within(connection_opts(config, socket, limits), limits.io)
        .ok_or_else(|| no_answer(limits))?
        .map_err(|e| connection_error(config, socket, limits, e))
}

/// Name of the thread [`connect_within`] connects on (Linux keeps 15 bytes).
const CONNECT_THREAD: &str = "mysql-connect";

/// `Conn::new(opts)`, waiting at most `limit` for connect, handshake and
/// `init` statements together.
///
/// Why a thread: `connect()` on a Unix socket blocks without limit while the
/// server's accept backlog is full (frozen server), and mysql 26 neither
/// limits it nor lets the caller supply the socket. A probe before it cannot
/// help: it may itself take the last free backlog slot.
///
/// On expiry the thread is abandoned. That is safe only because it changes
/// nothing on the server (log in, session variables): never run a statement
/// with an effect in it. If the server recovers, the late connection is
/// closed; else the thread ends with the process.
///
/// # Arguments
///
/// * `opts` - Connection options.
/// * `limit` - Wall-clock limit.
///
/// # Returns
///
/// The result of `Conn::new` (also an error if the thread could not run), or
/// `None` if there was none within `limit`.
fn connect_within(opts: OptsBuilder, limit: Duration) -> Option<mysql::Result<Conn>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    let connecting = thread::Builder::new()
        .name(CONNECT_THREAD.into())
        .spawn(move || {
            // Fails when nobody waits any more: drops, so closes, the connection.
            let _ = sender.send(Conn::new(opts));
        });
    if let Err(e) = connecting {
        return Some(Err(thread_start_error(&e)));
    }
    match receiver.recv_timeout(limit) {
        Ok(result) => Some(result),
        Err(mpsc::RecvTimeoutError::Timeout) => None,
        // Only a panic in the mysql crate drops the sender unused.
        Err(mpsc::RecvTimeoutError::Disconnected) => Some(Err(std::io::Error::other(
            "the connecting thread ended without a result",
        )
        .into())),
    }
}

/// The error when the connecting thread cannot start: names that local cause,
/// else the bare OS error would read as MySQL's.
fn thread_start_error(err: &std::io::Error) -> mysql::Error {
    let message = format!("cannot start the connecting thread: {err}");
    std::io::Error::new(err.kind(), message).into()
}

/// The error for a server that did not complete a connection within
/// `limits.io`. Not [`DbError::IoTimeout`]: no statement was sent yet, so
/// nothing can have taken effect.
fn no_answer(limits: &DbLimits) -> DbError {
    DbError::ConnectionError(format!(
        "no answer from the MySQL server within {} s (hung or overloaded)",
        limits.io.as_secs()
    ))
}

/// Connection options for `config`: the Unix `socket` for root when one
/// exists, else TCP; always bounded by `limits` ([`bounded_opts`]).
///
/// # Arguments
///
/// * `config` - Server and user.
/// * `socket` - The MySQL Unix socket found, if any.
/// * `limits` - Time limits of the session.
fn connection_opts(config: &DbConfig, socket: Option<&str>, limits: &DbLimits) -> OptsBuilder {
    let opts = OptsBuilder::new().user(Some(&config.user));
    let opts = match (config.user == DB_ROOT_USER, socket) {
        // Socket auth: no password, no default database.
        (true, Some(socket)) => opts.socket(Some(socket)).db_name(None::<String>),
        (true, None) => opts
            .ip_or_hostname(Some(&config.host))
            .tcp_port(config.port)
            .pass(config.password.as_deref()),
        (false, _) => opts
            .ip_or_hostname(Some(&config.host))
            .tcp_port(config.port)
            .pass(config.password.as_deref())
            .prefer_socket(false),
    };
    bounded_opts(opts, limits)
}

/// Maps a failed connect to a [`DbError`] with a hint for root.
///
/// # Arguments
///
/// * `config` - Server and user.
/// * `socket` - The Unix socket used, if any.
/// * `limits` - The session's limits (the handshake's read timeout).
/// * `err` - The connect error.
fn connection_error(
    config: &DbConfig,
    socket: Option<&str>,
    limits: &DbLimits,
    err: mysql::Error,
) -> DbError {
    if is_io_timeout(&err) {
        return no_answer(limits);
    }
    let message = match (config.user == DB_ROOT_USER, socket) {
        (true, Some(_)) if err.to_string().contains("Access denied") => format!(
            "Access denied for root@localhost. Make sure you're running with 'sudo'. Error: {err}"
        ),
        (true, None) => format!(
            "Failed to connect as root. Unix socket not found and TCP connection failed. \
             Make sure you're running with 'sudo' and MySQL is running. Error: {err}"
        ),
        _ => err.to_string(),
    };
    DbError::ConnectionError(message)
}

/// [`create_database_with`] the production limits ([`DbLimits::PRODUCTION`]);
/// tests only (production goes through [`create_wordpress_database`]).
///
/// # Arguments
///
/// * `conn` - Connection with CREATE privileges.
/// * `db_name` - Name of the database to create.
///
/// # Errors
///
/// See [`create_database_with`].
#[cfg(test)]
fn create_database(conn: &mut Conn, db_name: &str) -> Result<(), DbError> {
    create_database_with(conn, db_name, &DbLimits::PRODUCTION).map_err(|failure| failure.cause)
}

/// Creates a database and grants the WordPress user all privileges on it:
///
/// ```sql
/// CREATE DATABASE `db_name` CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
/// GRANT ALL PRIVILEGES ON `db_name`.* TO 'wordpress'@'localhost';
/// FLUSH PRIVILEGES;
/// ```
///
/// When `GRANT`/`FLUSH PRIVILEGES` fails after the database was created, it is
/// dropped again ([`drop_created`]), since callers record only successes
/// (spawn's rollback). A `CREATE` without an answer (timeout, lost connection)
/// is not undone: e2sp cannot prove it created the database (it may be
/// another's), so it may remain; the error names `delete --force`.
///
/// # Arguments
///
/// * `conn` - Connection with CREATE privileges.
/// * `db_name` - Name of the database to create.
/// * `limits` - The session's limits (for error mapping and the cleanup).
///
/// # Errors
///
/// Any failed statement, e.g. 1007 (exists), a missing WordPress user, or a
/// timeout ([`DbError::LockWaitTimeout`], [`DbError::IoTimeout`]), with what
/// may be left behind.
fn create_database_with(
    conn: &mut Conn,
    db_name: &str,
    limits: &DbLimits,
) -> Result<(), CreateFailure> {
    let create_query =
        format!("CREATE DATABASE `{db_name}` CHARACTER SET {DB_CHARSET} COLLATE {DB_COLLATION}");
    let mut refused = false;
    run_bounded(conn, limits, TimeoutHint::LeftoverDatabase, |c| {
        let created = c.exec_drop(&create_query, ());
        created.inspect_err(|e| refused = is_answer(e))
    })
    .map_err(|cause| {
        if refused {
            cause.into()
        } else {
            unanswered_create(cause)
        }
    })?;
    grant_privileges(conn, db_name, limits).map_err(|failure| CreateFailure {
        cause: failure.cause,
        left: left_after_grant(drop_created(db_name, limits), failure.pending),
    })
}

/// What a failed grant leaves (pure).
///
/// # Arguments
///
/// * `dropped` - From [`drop_created`].
/// * `pending` - The `GRANT` may still take effect
///   ([`StatementFailure::pending`]), even if there is none now.
fn left_after_grant(dropped: Option<LeftByCreate>, pending: bool) -> Option<LeftByCreate> {
    dropped.or(pending.then_some(LeftByCreate::Grant))
}

/// The failure of a `CREATE DATABASE` that got no answer: whatever `cause` is,
/// the error says that a database may be left and how to remove it.
///
/// # Arguments
///
/// * `cause` - The mapped error; a timeout already has the hint
///   ([`run_bounded`]), a lost connection gets it here.
fn unanswered_create(cause: DbError) -> CreateFailure {
    let hint = TimeoutHint::LeftoverDatabase;
    let cause = match cause {
        DbError::MySqlError(message) => DbError::MySqlError(format!("{message}{hint}")),
        other => other,
    };
    CreateFailure {
        cause,
        left: Some(LeftByCreate::Unknown),
    }
}

/// Whether `err` is the server's answer to a statement, i.e. the statement was
/// refused. Any other error (timeout, lost connection) leaves open whether it
/// took effect.
fn is_answer(err: &mysql::Error) -> bool {
    matches!(err, mysql::Error::MySqlError(_))
}

/// Grants the WordPress user ([`DB_USER`]@[`DB_HOST`]) all privileges on
/// `db_name` and flushes privileges.
///
/// # Arguments
///
/// * `conn` - Connection with GRANT privileges.
/// * `db_name` - The database.
/// * `limits` - The session's limits (for error mapping).
///
/// # Errors
///
/// The first failed statement.
fn grant_privileges(
    conn: &mut Conn,
    db_name: &str,
    limits: &DbLimits,
) -> Result<(), StatementFailure> {
    let grant_query = format!("GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{DB_USER}'@'{DB_HOST}'");
    // A failure is undone by the caller ([`drop_created`]): no hint.
    run_statement(conn, limits, |c| c.exec_drop(&grant_query, ()))?;
    run_statement(conn, limits, |c| c.exec_drop("FLUSH PRIVILEGES", ()))
}

/// Drops `db_name`, just created, after setting up its privileges
/// (`GRANT`/`FLUSH PRIVILEGES`) failed, on a fresh connection (the failure
/// may have broken the current one); [`drop_database_with`] also
/// revokes a grant that was applied. A failed drop is reported on stderr (the
/// database must be dropped manually).
///
/// # Arguments
///
/// * `db_name` - The database [`create_database_with`] created.
/// * `limits` - The session's limits.
///
/// # Returns
///
/// What is left; `None` if nothing is.
fn drop_created(db_name: &str, limits: &DbLimits) -> Option<LeftByCreate> {
    match drop_database_with(db_name, limits) {
        Ok(DropOutcome::Clean) => None,
        Ok(DropOutcome::GrantLeft) => Some(LeftByCreate::Grant),
        Err(drop_err) => {
            err!(
                "✗ Database '{db_name}' was created but setting up its privileges failed, and dropping it failed: {drop_err}. Drop it manually."
            );
            Some(LeftByCreate::Database)
        }
    }
}

/// [`drop_created`] that hands the original error `err` on; tests only.
#[cfg(test)]
fn undo_create(db_name: &str, limits: &DbLimits, err: DbError) -> DbError {
    let left = drop_created(db_name, limits);
    assert_eq!(left, None, "{db_name}");
    err
}

/// Validates that a database name contains only valid characters.
///
/// Ensures the database name complies with MySQL/MariaDB naming rules:
/// - Not empty
/// - Maximum 64 characters
/// - Contains only alphanumeric characters and underscores
/// - Doesn't start with a number
///
/// # Arguments
///
/// * `name` - The database name to validate
///
/// # Returns
///
/// * `Ok(())` - If the name is valid
/// * `Err(DbError::InvalidDatabaseName)` - If validation fails with specific reason
///
/// # Validation Rules
///
/// 1. **Length**: 1-64 characters
/// 2. **Characters**: Only `[a-zA-Z0-9_]`
/// 3. **First character**: Must be alphabetic or underscore
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::validate_db_name;
///
/// assert!(validate_db_name("wp_blog").is_ok());
/// assert!(validate_db_name("test_123").is_ok());
/// assert!(validate_db_name("_underscore_start").is_ok());
///
/// assert!(validate_db_name("").is_err()); // Empty
/// assert!(validate_db_name("123_start").is_err()); // Starts with number
/// assert!(validate_db_name("has-dash").is_err()); // Invalid character
/// assert!(validate_db_name(&"x".repeat(65)).is_err()); // Too long
/// ```
///
/// # MySQL Reference
///
/// Based on MySQL identifier rules:
/// <https://dev.mysql.com/doc/refman/8.0/en/identifiers.html>
pub fn validate_db_name(name: &str) -> Result<(), DbError> {
    if name.is_empty() {
        return Err(DbError::InvalidDatabaseName(
            "Database name cannot be empty".to_string(),
        ));
    }

    if name.len() > 64 {
        return Err(DbError::InvalidDatabaseName(
            "Database name too long (max 64 characters)".to_string(),
        ));
    }

    if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(DbError::InvalidDatabaseName(
            "Database name can only contain alphanumeric characters and underscores".to_string(),
        ));
    }

    if name.chars().next().unwrap().is_numeric() {
        return Err(DbError::InvalidDatabaseName(
            "Database name cannot start with a number".to_string(),
        ));
    }

    Ok(())
}

/// Drops a MySQL/MariaDB database.
///
/// Permanently deletes a database and all its contents. This operation
/// cannot be undone.
///
/// # Arguments
///
/// * `db_name` - The name of the database to drop
///
/// # Returns
///
/// * `Ok(DropOutcome)` - The database was dropped or didn't exist; whether its
///   grant is gone too
/// * `Err(DbError)` - If the operation failed
///
/// # SQL Operation
///
/// Executes `DROP DATABASE IF EXISTS db_name`, then revokes the WordPress
/// user's grant on it ([`revoke_wordpress_grant`]). Both are idempotent, so
/// the call is too. A failed revoke does not fail the drop: it is reported on
/// stderr with the `REVOKE` to run.
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::drop_database;
///
/// match drop_database("old_wp_site") {
///     Ok(_) => println!("Database removed"),
///     Err(e) => eprintln!("Failed to drop database: {}", e),
/// }
/// ```
///
/// # Errors
///
/// Returns an error if:
/// - Database name is invalid
/// - Connection to MySQL fails
/// - User lacks DROP privilege
/// - Another session holds a lock on the database past
///   [`DB_LOCK_WAIT_TIMEOUT_SECS`] ([`DbError::LockWaitTimeout`]; nothing is
///   dropped), or the server does not answer within [`DB_IO_TIMEOUT`]
///   ([`DbError::IoTimeout`])
///
/// # Warning
///
/// This operation is **destructive** and **permanent**. All tables,
/// data, and stored procedures in the database will be lost.
pub fn drop_database(db_name: &str) -> Result<DropOutcome, DbError> {
    drop_database_with(db_name, &DbLimits::PRODUCTION)
}

/// [`drop_database`] for `delete`, which tells its user whether there was one.
/// A grant that stays is only a warning, already recorded.
///
/// # Arguments
///
/// * `db_name` - The database to drop.
///
/// # Returns
///
/// What was there. Asked before the drop: the note that `IF EXISTS` gives depends
/// on server settings (`sql_notes`, `max_error_count`).
///
/// # Errors
///
/// See [`drop_database`]. If the server cannot say whether the database exists,
/// nothing is dropped.
pub fn drop_database_if_present(db_name: &str) -> Result<DroppedDatabase, DbError> {
    drop_if_present_with(db_name, &DbLimits::PRODUCTION, schema_exists)
}

/// What [`drop_database_if_present`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DroppedDatabase {
    /// It was there and is gone.
    Dropped,
    /// It was not there.
    Absent {
        /// A grant on its name was, and is revoked: left by a run that ended
        /// between the drop and the revoke.
        grant_revoked: bool,
    },
}

/// [`drop_database_if_present`] with the check as an argument.
///
/// # Arguments
///
/// * `db_name` - The database to drop.
/// * `limits` - Time limits of the session.
/// * `exists` - [`schema_exists`]; tests make it fail.
///
/// # Errors
///
/// See [`drop_database_if_present`].
fn drop_if_present_with(
    db_name: &str,
    limits: &DbLimits,
    exists: impl FnOnce(&mut Conn, &str, &DbLimits) -> Result<bool, DbError>,
) -> Result<DroppedDatabase, DbError> {
    validate_db_name(db_name)?;
    let mut conn = create_connection_with(&DbConfig::default(), limits)?;
    let existed = exists(&mut conn, db_name, limits)?;
    // Also without a database: a grant on its name may be left.
    let grant = drop_and_revoke(&mut conn, db_name, limits)?;
    Ok(if existed {
        DroppedDatabase::Dropped
    } else {
        DroppedDatabase::Absent {
            grant_revoked: grant == GrantRevoke::Revoked,
        }
    })
}

/// Revokes the WordPress user's grant on `db_name` if there is no such database:
/// what a run leaves that is killed between its drop and its revoke. The caller
/// must know that no other site uses the name. A failure is only a warning, which
/// has the statement to run.
///
/// # Arguments
///
/// * `db_name` - The database (validated).
///
/// # Returns
///
/// Whether there was such a grant, and it is gone.
pub fn revoke_orphaned_grant(db_name: &str) -> bool {
    let limits = &DbLimits::PRODUCTION;
    let revoked = create_connection_with(&DbConfig::default(), limits).and_then(|mut conn| {
        Ok(!schema_exists(&mut conn, db_name, limits)?
            && revoke_wordpress_grant(&mut conn, db_name, limits)?)
    });
    revoked.unwrap_or_else(|e| {
        let text = format!(
            "⚠ A grant on the missing database '{db_name}' may be left: it could not be revoked ({e}). As MySQL root, run: {}",
            revoke_statement(db_name)
        );
        diag::warn(WarningCode::GrantNotRevoked, None, &text);
        false
    })
}

/// What [`drop_database`] did to the grant of a dropped database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropOutcome {
    /// The WordPress user has no grant on the name any more.
    Clean,
    /// Revoking the grant failed (reported on stderr with the statement to
    /// run): a new database of that name would inherit it.
    GrantLeft,
}

/// [`drop_database`] with explicit session `limits` (short ones in tests).
///
/// # Arguments
///
/// * `db_name` - The database to drop.
/// * `limits` - Time limits of the session.
///
/// # Errors
///
/// See [`drop_database`].
fn drop_database_with(db_name: &str, limits: &DbLimits) -> Result<DropOutcome, DbError> {
    validate_db_name(db_name)?;
    let mut conn = create_connection_with(&DbConfig::default(), limits)?;
    Ok(match drop_and_revoke(&mut conn, db_name, limits)? {
        GrantRevoke::Revoked | GrantRevoke::NoGrant => DropOutcome::Clean,
        GrantRevoke::Failed => DropOutcome::GrantLeft,
    })
}

/// How the revoke after a drop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantRevoke {
    /// There was a grant and it is gone.
    Revoked,
    /// There was none.
    NoGrant,
    /// It may still be there; the warning is recorded.
    Failed,
}

/// Does what [`drop_database`] describes.
///
/// # Arguments
///
/// * `conn` - A connection of MySQL root.
/// * `db_name` - The database to drop (validated).
/// * `limits` - The session's limits.
///
/// # Errors
///
/// See [`drop_database`].
fn drop_and_revoke(
    conn: &mut Conn,
    db_name: &str,
    limits: &DbLimits,
) -> Result<GrantRevoke, DbError> {
    let drop_query = drop_statement(db_name);
    let hint = TimeoutHint::MaybeDropped {
        db_name: db_name.to_string(),
    };
    run_bounded(conn, limits, hint, |c| c.exec_drop(&drop_query, ()))?;
    Ok(match revoke_wordpress_grant(conn, db_name, limits) {
        Ok(true) => GrantRevoke::Revoked,
        Ok(false) => GrantRevoke::NoGrant,
        Err(e) => {
            let text = format!(
                "⚠ Database '{db_name}' was dropped, but revoking its grant failed ({e}). As MySQL root, run: {}",
                revoke_statement(db_name)
            );
            diag::warn(WarningCode::GrantNotRevoked, None, &text);
            GrantRevoke::Failed
        }
    })
}

/// SQL that drops the database `db_name`, whether it exists or not.
///
/// # Arguments
///
/// * `db_name` - The database (validated).
pub fn drop_statement(db_name: &str) -> String {
    format!("DROP DATABASE IF EXISTS `{db_name}`")
}

/// SQL that runs [`revoke_statement`] only if there is such a grant. Neither
/// server has a form of `REVOKE` for that which the other one knows, and
/// without a grant it fails with [`ER_NONEXISTING_GRANT`].
///
/// # Arguments
///
/// * `db_name` - The database (validated).
pub fn manual_revoke_sql(db_name: &str) -> String {
    let revoke = revoke_statement(db_name).replace('\'', "''");
    format!(
        "SET @revoke = IF(EXISTS(SELECT 1 FROM mysql.db WHERE Db = '{db_name}' \
         AND User = '{DB_USER}' AND Host = '{DB_HOST}'), '{revoke}', 'DO 0'); \
         PREPARE statement FROM @revoke; EXECUTE statement"
    )
}

/// `REVOKE` of the WordPress user's ([`DB_USER`]@[`DB_HOST`]) grant on
/// `db_name` (the one [`grant_privileges`] gives).
///
/// # Arguments
///
/// * `db_name` - The database (validated).
fn revoke_statement(db_name: &str) -> String {
    format!("REVOKE ALL PRIVILEGES ON `{db_name}`.* FROM '{DB_USER}'@'{DB_HOST}'")
}

/// Revokes the WordPress user's grant on `db_name`; no such grant
/// ([`ER_NONEXISTING_GRANT`]) is success.
///
/// `DROP DATABASE` keeps grants (`mysql.db` rows), so without this a later
/// database of the same name would silently inherit them. Run after the
/// drop: if the drop fails, the still-existing database keeps working.
///
/// # Arguments
///
/// * `conn` - Connection with GRANT privileges.
/// * `db_name` - The database (validated).
/// * `limits` - The session's limits.
///
/// # Returns
///
/// Whether there was such a grant.
///
/// # Errors
///
/// The failed `REVOKE` (e.g. a timeout).
fn revoke_wordpress_grant(
    conn: &mut Conn,
    db_name: &str,
    limits: &DbLimits,
) -> Result<bool, DbError> {
    let revoke = revoke_statement(db_name);
    // A failure is reported with the REVOKE to run: no hint.
    run_bounded(conn, limits, TimeoutHint::None, |c| {
        let result = c.query_drop(&revoke);
        let revoked = result.is_ok();
        ok_if_server_error(result, ER_NONEXISTING_GRANT).map(|()| revoked)
    })
}

/// Checks if a database exists.
///
/// Queries the information schema to determine if a database exists
/// without attempting to use or modify it.
///
/// # Arguments
///
/// * `db_name` - The name of the database to check
/// * `conn` - Optional existing database connection to reuse
///
/// # Returns
///
/// * `Ok(true)` - If the database exists
/// * `Ok(false)` - If the database doesn't exist
/// * `Err(DbError)` - If the check failed
///
/// # Connection Reuse
///
/// If a connection is provided, it will be reused. Otherwise, a new
/// connection is created and closed after the check. Reusing connections
/// is more efficient for multiple checks.
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::database_exists;
///
/// // Check without existing connection
/// match database_exists("wp_mysite", None) {
///     Ok(true) => println!("Database exists"),
///     Ok(false) => println!("Database doesn't exist"),
///     Err(e) => eprintln!("Check failed: {}", e),
/// }
///
/// // Reuse existing connection for multiple checks
/// let config = DbConfig::default();
/// let mut conn = create_connection(&config)?;
///
/// for db in &["wp_site1", "wp_site2", "wp_site3"] {
///     if database_exists(db, Some(&mut conn))? {
///         println!("{} exists", db);
///     }
/// }
/// ```
///
/// # Implementation
///
/// Queries `INFORMATION_SCHEMA.SCHEMATA` which contains metadata
/// about all databases the user has access to see.
///
/// # Errors
///
/// Returns an error if:
/// - Database name is invalid
/// - Connection fails (when no connection provided)
/// - Query execution fails
/// - User lacks privilege to query information schema
pub fn database_exists(db_name: &str, conn: Option<&mut Conn>) -> Result<bool, DbError> {
    validate_db_name(db_name)?;
    let limits = &DbLimits::PRODUCTION;
    match conn {
        Some(conn) => schema_exists(conn, db_name, limits),
        None => schema_exists(
            &mut create_connection(&DbConfig::default())?,
            db_name,
            limits,
        ),
    }
}

/// Whether the database `db_name` holds nothing: no table, view, routine or event (a
/// trigger needs a table). A missing database counts as empty.
///
/// # Arguments
///
/// * `db_name` - The database name.
///
/// # Errors
///
/// See [`database_exists`].
pub fn database_is_empty(db_name: &str) -> Result<bool, DbError> {
    validate_db_name(db_name)?;
    let query = "SELECT (SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ?) \
         + (SELECT COUNT(*) FROM INFORMATION_SCHEMA.ROUTINES WHERE ROUTINE_SCHEMA = ?) \
         + (SELECT COUNT(*) FROM INFORMATION_SCHEMA.EVENTS WHERE EVENT_SCHEMA = ?)";
    let mut conn = create_connection(&DbConfig::default())?;
    let found: Option<u64> =
        run_bounded(&mut conn, &DbLimits::PRODUCTION, TimeoutHint::None, |c| {
            c.exec_first(query, (db_name, db_name, db_name))
        })?;
    Ok(found == Some(0))
}

/// Whether `INFORMATION_SCHEMA.SCHEMATA` lists `db_name` (no validation).
///
/// # Arguments
///
/// * `conn` - Connection to query on.
/// * `db_name` - The database name.
/// * `limits` - The session's limits (for error mapping).
///
/// # Errors
///
/// The failed query.
fn schema_exists(conn: &mut Conn, db_name: &str, limits: &DbLimits) -> Result<bool, DbError> {
    let query = "SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?";
    let rows: Vec<String> = run_bounded(conn, limits, TimeoutHint::None, |c| {
        c.exec(query, (db_name,))
    })?;
    Ok(!rows.is_empty())
}

/// Creates a database name from a site name.
///
/// Converts a site domain name into a valid database name by:
/// 1. Prepending "wp_" prefix
/// 2. Replacing dots with underscores
/// 3. Replacing hyphens with underscores
///
/// This ensures the resulting name is valid for MySQL/MariaDB.
///
/// # Arguments
///
/// * `site_name` - The site domain name to convert
///
/// # Returns
///
/// A string containing the formatted database name.
///
/// # Examples
///
/// ```ignore
/// use crate::utils::db::create_db_name;
///
/// assert_eq!(create_db_name("example.com"), "wp_example_com");
/// assert_eq!(create_db_name("my-blog.example.com"), "wp_my_blog_example_com");
/// assert_eq!(create_db_name("test-site"), "wp_test_site");
/// assert_eq!(create_db_name("simple"), "wp_simple");
/// ```
///
/// # Note
///
/// The resulting name may still need validation with [`validate_db_name`]
/// as this function doesn't check length limits or starting characters
/// after transformation.
pub fn create_db_name(site_name: &str) -> String {
    format!("wp_{}", site_name.replace(['.', '-'], "_"))
}

/// A frozen MySQL server as `connect()` sees it, without a server: tests here
/// and in [`crate::utils::bounded_process`].
#[cfg(test)]
pub(super) mod full_backlog {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    /// A listening Unix socket whose accept backlog is full, so the next
    /// `connect()` blocks.
    pub(in crate::utils) struct FullBacklog {
        /// Holds the socket file.
        dir: tempfile::TempDir,
        /// Accepts nothing until [`FullBacklog::accept_blocked`].
        listener: UnixListener,
        /// The connection filling the backlog.
        _filler: UnixStream,
    }

    impl FullBacklog {
        /// Listens with backlog 0 (Linux then queues one) and fills it.
        pub(in crate::utils) fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("s");
            let listener = UnixListener::bind(&path).unwrap();
            // SAFETY: a second `listen` on our own socket only sets its backlog.
            assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
            let filler = UnixStream::connect(&path).unwrap();
            Self {
                dir,
                listener,
                _filler: filler,
            }
        }

        /// Path of the socket.
        pub(in crate::utils) fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("s")
        }

        /// Options to connect to it, with a read timeout no test waits for.
        pub(in crate::utils) fn opts(&self) -> OptsBuilder {
            OptsBuilder::new()
                .socket(self.dir.path().join("s").to_str())
                .read_timeout(Some(Duration::from_secs(60)))
        }

        /// Accepts the filler, which lets a blocked `connect()` through, and
        /// returns that connection.
        pub(in crate::utils) fn accept_blocked(&self) -> UnixStream {
            drop(self.listener.accept().unwrap());
            self.listener.accept().unwrap().0
        }
    }

    /// Abandons a [`connect_within`] whose thread stays blocked in
    /// `connect()` for as long as the returned server lives.
    ///
    /// # Returns
    ///
    /// The server and the id of the blocked thread.
    pub(in crate::utils) fn abandon_connect() -> (FullBacklog, libc::pid_t) {
        let backlog = FullBacklog::new();
        assert!(connect_within(backlog.opts(), Duration::from_millis(100)).is_none());
        let tid = connect_thread().expect("the connecting thread is still there");
        (backlog, tid)
    }

    /// Id of this process's [`CONNECT_THREAD`], if one is running.
    pub(in crate::utils) fn connect_thread() -> Option<libc::pid_t> {
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .flatten()
            .find(|task| {
                std::fs::read_to_string(task.path().join("comm"))
                    .is_ok_and(|name| name.trim() == CONNECT_THREAD)
            })
            .and_then(|task| task.file_name().to_str()?.parse().ok())
    }
}

#[cfg(test)]
mod tests {
    use super::full_backlog::FullBacklog;
    use super::*;

    // ===== Database Name Validation Tests =====

    #[test]
    fn test_valid_db_names() {
        assert!(validate_db_name("wordpress_db").is_ok());
        assert!(validate_db_name("wp_site_123").is_ok());
        assert!(validate_db_name("test_database").is_ok());
        assert!(validate_db_name("a").is_ok());
        assert!(validate_db_name("_underscore_start").is_ok());

        // Additional valid cases
        assert!(validate_db_name("UPPERCASE").is_ok());
        assert!(validate_db_name("MixedCase_123").is_ok());
        assert!(validate_db_name(&"a".repeat(64)).is_ok()); // Max length
    }

    #[test]
    fn test_invalid_db_names() {
        // Empty name
        assert!(validate_db_name("").is_err());

        // Starts with number
        assert!(validate_db_name("123_starts_with_number").is_err());
        assert!(validate_db_name("9test").is_err());

        // Invalid characters
        assert!(validate_db_name("has-dashes").is_err());
        assert!(validate_db_name("has spaces").is_err());
        assert!(validate_db_name("has.dots").is_err());
        assert!(validate_db_name("special@char").is_err());
        assert!(validate_db_name("emoji😀").is_err());
        assert!(validate_db_name("tab\ttab").is_err());
        assert!(validate_db_name("newline\n").is_err());

        // Too long (>64 chars)
        assert!(validate_db_name(&"a".repeat(65)).is_err());
        assert!(validate_db_name(&"x".repeat(100)).is_err());
    }

    #[test]
    fn test_validate_db_name_error_messages() {
        // Test specific error messages
        match validate_db_name("") {
            Err(DbError::InvalidDatabaseName(msg)) => {
                assert!(msg.contains("empty"));
            }
            _ => panic!("Expected InvalidDatabaseName error for empty string"),
        }

        match validate_db_name("123abc") {
            Err(DbError::InvalidDatabaseName(msg)) => {
                assert!(msg.contains("start with a number"));
            }
            _ => panic!("Expected InvalidDatabaseName error for number start"),
        }

        match validate_db_name(&"a".repeat(65)) {
            Err(DbError::InvalidDatabaseName(msg)) => {
                assert!(msg.contains("too long"));
                assert!(msg.contains("64"));
            }
            _ => panic!("Expected InvalidDatabaseName error for too long"),
        }

        match validate_db_name("test-db") {
            Err(DbError::InvalidDatabaseName(msg)) => {
                assert!(msg.contains("alphanumeric"));
                assert!(msg.contains("underscores"));
            }
            _ => panic!("Expected InvalidDatabaseName error for invalid chars"),
        }
    }

    // ===== Database Name Creation Tests =====

    #[test]
    fn test_create_db_name() {
        assert_eq!(create_db_name("example.com"), "wp_example_com");
        assert_eq!(create_db_name("sub.example.com"), "wp_sub_example_com");
        assert_eq!(create_db_name("my-site"), "wp_my_site");
        assert_eq!(
            create_db_name("test-blog.example.com"),
            "wp_test_blog_example_com"
        );

        // Edge cases
        assert_eq!(create_db_name(""), "wp_");
        assert_eq!(create_db_name("..."), "wp____"); // Fixed: wp_ + ___ = wp____
        assert_eq!(create_db_name("---"), "wp____"); // Fixed: wp_ + ___ = wp____
        assert_eq!(create_db_name("site"), "wp_site");
        assert_eq!(create_db_name("UPPERCASE.COM"), "wp_UPPERCASE_COM");

        // Additional edge cases to clarify the pattern
        assert_eq!(create_db_name("."), "wp__"); // wp_ + _ = wp__
        assert_eq!(create_db_name(".."), "wp___"); // wp_ + __ = wp___
        assert_eq!(create_db_name("-"), "wp__"); // wp_ + _ = wp__
        assert_eq!(create_db_name("--"), "wp___"); // wp_ + __ = wp___
        assert_eq!(create_db_name(".-"), "wp___"); // wp_ + __ = wp___
    }

    #[test]
    fn test_create_db_name_produces_valid_names() {
        // Ensure created names are valid
        let test_sites = vec![
            "example.com",
            "my-site.org",
            "sub.domain.example.com",
            "test-123.local",
        ];

        for site in test_sites {
            let db_name = create_db_name(site);
            assert!(
                validate_db_name(&db_name).is_ok(),
                "Generated name '{}' from '{}' should be valid",
                db_name,
                site
            );
        }
    }

    // ===== Error Type Tests =====

    #[test]
    fn test_db_error_display() {
        let err = DbError::ConnectionError("timeout".to_string());
        assert_eq!(err.to_string(), "Connection failed: timeout");

        let err = DbError::DatabaseExists("wp_test".to_string());
        assert_eq!(err.to_string(), "Database 'wp_test' already exists");

        let err = DbError::InvalidDatabaseName("bad name".to_string());
        assert_eq!(err.to_string(), "Invalid database name: bad name");

        let err = DbError::MySqlError("syntax error".to_string());
        assert_eq!(err.to_string(), "MySQL error: syntax error");

        let err = DbError::PermissionDenied("access denied".to_string());
        assert_eq!(err.to_string(), "Permission denied: access denied");
    }

    #[test]
    fn test_db_error_from_mysql_error() {
        // Test error code mapping

        // Database exists (1007)
        let mysql_err = mysql::Error::MySqlError(mysql::MySqlError {
            state: "HY000".to_string(),
            code: 1007,
            message: "Can't create database 'test'; database exists".to_string(),
        });

        match DbError::from(mysql_err) {
            DbError::DatabaseExists(msg) => {
                assert!(msg.contains("database exists"));
            }
            _ => panic!("Expected DatabaseExists error"),
        }

        // Access denied (1044)
        let mysql_err = mysql::Error::MySqlError(mysql::MySqlError {
            state: "42000".to_string(),
            code: 1044,
            message: "Access denied for user".to_string(),
        });

        match DbError::from(mysql_err) {
            DbError::PermissionDenied(msg) => {
                assert!(msg.contains("Access denied"));
            }
            _ => panic!("Expected PermissionDenied error"),
        }

        // Generic MySQL error
        let mysql_err = mysql::Error::MySqlError(mysql::MySqlError {
            state: "42000".to_string(),
            code: 1064,
            message: "You have an error in your SQL syntax".to_string(),
        });

        match DbError::from(mysql_err) {
            DbError::MySqlError(msg) => {
                assert!(msg.contains("SQL syntax"));
            }
            _ => panic!("Expected MySqlError"),
        }
    }

    // ===== Session limits (pure) =====

    /// Short limits for tests (2 s lock wait, 5 s I/O, 3 s connect).
    const SHORT: DbLimits = DbLimits {
        lock_wait_secs: 2,
        io: Duration::from_secs(5),
        connect: Duration::from_secs(3),
    };

    /// [`SHORT`], but 10 s for an answer: for a run that also really drops a
    /// database, which takes as long as the disk needs. Not more, as MariaDB
    /// waits that long for a locked `mysql.db`.
    const SHORT_LOCK: DbLimits = DbLimits {
        io: Duration::from_secs(10),
        ..SHORT
    };

    /// A server error with `code`.
    fn server_error(code: u16) -> mysql::Error {
        mysql::Error::MySqlError(mysql::MySqlError {
            state: "HY000".to_string(),
            code,
            message: format!("server message {code}"),
        })
    }

    #[test]
    fn test_production_limits_come_from_constants() {
        let p = DbLimits::PRODUCTION;
        assert_eq!(p.lock_wait_secs, DB_LOCK_WAIT_TIMEOUT_SECS);
        assert_eq!(p.io, DB_IO_TIMEOUT);
        assert_eq!(p.connect, DB_CONNECT_TIMEOUT);
    }

    #[test]
    fn test_lock_wait_statement() {
        assert_eq!(
            SHORT.lock_wait_statement(),
            "SET SESSION lock_wait_timeout = 2"
        );
    }

    /// Asserts `opts` carries every limit of `limits`.
    fn assert_bounded(opts: &Opts, limits: &DbLimits) {
        assert_eq!(opts.get_read_timeout(), Some(&limits.io));
        assert_eq!(opts.get_write_timeout(), Some(&limits.io));
        assert_eq!(opts.get_tcp_connect_timeout(), Some(limits.connect));
        assert_eq!(opts.get_init(), vec![limits.lock_wait_statement()]);
    }

    #[test]
    fn test_bounded_opts_sets_every_limit_and_keeps_the_rest() {
        let opts = Opts::from(bounded_opts(
            OptsBuilder::new().user(Some("u")).socket(Some("/s")),
            &SHORT,
        ));
        assert_bounded(&opts, &SHORT);
        assert_eq!(opts.get_user(), Some("u"));
        assert_eq!(opts.get_socket(), Some("/s"));
    }

    #[test]
    fn test_connection_opts_root_with_socket() {
        let opts = Opts::from(connection_opts(
            &DbConfig::default(),
            Some("/run/mysqld/mysqld.sock"),
            &SHORT,
        ));
        assert_eq!(opts.get_socket(), Some("/run/mysqld/mysqld.sock"));
        assert_eq!(opts.get_user(), Some(DB_ROOT_USER));
        assert_eq!(opts.get_pass(), None);
        assert_eq!(opts.get_db_name(), None);
        assert_bounded(&opts, &SHORT);
    }

    #[test]
    fn test_connection_opts_root_without_socket_uses_tcp() {
        let opts = Opts::from(connection_opts(&DbConfig::default(), None, &SHORT));
        assert_eq!(opts.get_socket(), None);
        assert_eq!(opts.get_ip_or_hostname(), DB_HOST);
        assert_eq!(opts.get_tcp_port(), 3306);
        assert_eq!(opts.get_user(), Some(DB_ROOT_USER));
        assert_bounded(&opts, &SHORT);
    }

    #[test]
    fn test_connection_opts_non_root_uses_tcp_even_with_socket() {
        let config = DbConfig {
            host: "db.test".to_string(),
            port: 3307,
            user: "app".to_string(),
            password: Some("pw".to_string()),
        };
        let opts = Opts::from(connection_opts(&config, Some("/s"), &SHORT));
        assert_eq!(opts.get_socket(), None);
        assert_eq!(opts.get_ip_or_hostname(), "db.test");
        assert_eq!(opts.get_tcp_port(), 3307);
        assert_eq!(opts.get_user(), Some("app"));
        assert_eq!(opts.get_pass(), Some("pw"));
        assert!(!opts.get_prefer_socket());
        assert_bounded(&opts, &SHORT);
    }

    /// A packet read/write failing with `kind`, as mysql 26 reports it.
    fn codec_error(kind: std::io::ErrorKind) -> mysql::Error {
        mysql::Error::CodecError(std::io::Error::from(kind).into())
    }

    #[test]
    fn test_is_io_timeout() {
        use std::io::{Error as IoError, ErrorKind};
        // Packet reads and writes both time out as `CodecError(WouldBlock)`.
        assert!(is_io_timeout(&codec_error(ErrorKind::WouldBlock)));
        // ETIMEDOUT is a dead TCP connection, not our limit; `IoError` is
        // never a packet read/write.
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::UnexpectedEof,
        ] {
            assert!(!is_io_timeout(&codec_error(kind)), "{kind:?}");
        }
        assert!(!is_io_timeout(&mysql::Error::IoError(IoError::from(
            ErrorKind::WouldBlock
        ))));
        assert!(!is_io_timeout(&mysql::Error::DriverError(
            mysql::DriverError::ConnectTimeout
        )));
        assert!(!is_io_timeout(&server_error(1205)));
    }

    #[test]
    fn test_classify_names_the_limit_of_each_timeout() {
        assert!(matches!(
            SHORT.classify(server_error(1205)),
            DbError::LockWaitTimeout { limit_secs: 2 }
        ));
        assert!(matches!(
            SHORT.classify(codec_error(std::io::ErrorKind::WouldBlock)),
            DbError::IoTimeout {
                limit_secs: 5,
                hint: TimeoutHint::None
            }
        ));
        // `From` uses the production limits.
        assert!(matches!(
            DbError::from(server_error(1205)),
            DbError::LockWaitTimeout { limit_secs } if limit_secs == DB_LOCK_WAIT_TIMEOUT_SECS
        ));
    }

    #[test]
    fn test_classify_keeps_the_other_mappings() {
        assert!(matches!(
            SHORT.classify(server_error(1007)),
            DbError::DatabaseExists(_)
        ));
        assert!(matches!(
            SHORT.classify(server_error(1045)),
            DbError::PermissionDenied(_)
        ));
        match SHORT.classify(server_error(1213)) {
            DbError::MySqlError(msg) => assert_eq!(msg, "server message 1213"),
            other => panic!("expected MySqlError, got {other:?}"),
        }
        let reset =
            mysql::Error::IoError(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        assert!(matches!(SHORT.classify(reset), DbError::MySqlError(_)));
    }

    /// Only the server's own error proves that a statement had no effect.
    #[test]
    fn test_is_answer() {
        assert!(is_answer(&server_error(1007)));
        assert!(is_answer(&server_error(1205)));
        assert!(!is_answer(&codec_error(std::io::ErrorKind::WouldBlock)));
        assert!(!is_answer(&codec_error(std::io::ErrorKind::UnexpectedEof)));
        assert!(!is_answer(&std::io::Error::other("gone").into()));
    }

    /// Both kinds name the way out, once.
    #[test]
    fn test_unanswered_create_has_the_hint() {
        let hint = TimeoutHint::LeftoverDatabase;
        let timeout = DbError::IoTimeout {
            limit_secs: 5,
            hint: hint.clone(),
        };
        let lost = DbError::MySqlError("server disconnected".into());
        let lost_text = format!("MySQL error: server disconnected{hint}");
        for (cause, text) in [(timeout.clone(), timeout.to_string()), (lost, lost_text)] {
            let failure = unanswered_create(cause);
            assert_eq!(failure.cause.to_string(), text);
            assert_eq!(failure.left, Some(LeftByCreate::Unknown));
        }
    }

    #[test]
    fn test_failure_before_the_create_leaves_nothing() {
        let failure = create_site_database("1bad").unwrap_err();
        assert!(matches!(failure.cause, DbError::InvalidDatabaseName(_)));
        assert_eq!(failure.left, None);
    }

    #[test]
    fn test_manual_sql() {
        assert_eq!(drop_statement("wp_a"), "DROP DATABASE IF EXISTS `wp_a`");
        assert_eq!(
            manual_revoke_sql("wp_a"),
            "SET @revoke = IF(EXISTS(SELECT 1 FROM mysql.db WHERE Db = 'wp_a' \
             AND User = 'wordpress' AND Host = 'localhost'), \
             'REVOKE ALL PRIVILEGES ON `wp_a`.* FROM ''wordpress''@''localhost''', 'DO 0'); \
             PREPARE statement FROM @revoke; EXECUTE statement"
        );
    }

    #[test]
    fn test_ok_if_server_error() {
        for code in [ER_NO_SUCH_THREAD, ER_NONEXISTING_GRANT] {
            assert!(ok_if_server_error(Ok(()), code).is_ok());
            assert!(ok_if_server_error(Err(server_error(code)), code).is_ok());
            // Another server error, or a client error, still fails.
            assert!(matches!(
                ok_if_server_error(Err(server_error(1095)), code),
                Err(mysql::Error::MySqlError(e)) if e.code == 1095
            ));
            assert!(
                ok_if_server_error(Err(codec_error(std::io::ErrorKind::WouldBlock)), code).is_err()
            );
        }
        assert_eq!((ER_NO_SUCH_THREAD, ER_NONEXISTING_GRANT), (1094, 1141));
    }

    #[test]
    fn test_with_hint_sets_it_on_io_timeouts_only() {
        let hint = TimeoutHint::LeftoverDatabase;
        let io = DbError::IoTimeout {
            limit_secs: 5,
            hint: TimeoutHint::None,
        };
        assert!(matches!(
            with_hint(io, hint.clone()),
            DbError::IoTimeout { limit_secs: 5, hint: h } if h == hint
        ));
        assert!(matches!(
            with_hint(DbError::LockWaitTimeout { limit_secs: 2 }, hint.clone()),
            DbError::LockWaitTimeout { limit_secs: 2 }
        ));
        assert!(matches!(
            with_hint(DbError::MySqlError("x".into()), hint),
            DbError::MySqlError(m) if m == "x"
        ));
    }

    #[test]
    fn test_a_session_that_could_not_be_ended_is_a_warning() {
        warn_session_not_ended(7, &DbError::ConnectionError("down".into()));
        let warnings = serde_json::to_value(diag::take()).unwrap();
        assert_eq!(warnings.as_array().unwrap().len(), 1);
        assert_eq!(warnings[0]["code"], "mysql_session_not_ended");
        let message = warnings[0]["message"].as_str().unwrap();
        assert!(message.starts_with("Could not end the timed-out MySQL session 7: "));
    }

    /// Both ways a session can end, and what the caller learns.
    #[test]
    fn test_only_a_session_that_was_not_ended_is_a_warning() {
        assert!(warn_unless_ended(7, Ok(())));
        assert_eq!(diag::take(), []);
        let down = DbError::ConnectionError("down".into());
        assert!(!warn_unless_ended(7, Err(down)));
        assert_eq!(diag::take().len(), 1);
    }

    /// Even after a clean drop a pending `GRANT` counts; a worse leftover wins.
    #[test]
    fn test_left_after_grant() {
        use LeftByCreate::{Database, Grant};
        for (dropped, pending, left) in [
            (None, false, None),
            (None, true, Some(Grant)),
            (Some(Grant), false, Some(Grant)),
            (Some(Database), true, Some(Database)),
        ] {
            assert_eq!(left_after_grant(dropped, pending), left);
        }
    }

    #[test]
    fn test_revoke_statement() {
        assert_eq!(
            revoke_statement("wp_a_b"),
            "REVOKE ALL PRIVILEGES ON `wp_a_b`.* FROM 'wordpress'@'localhost'"
        );
    }

    #[test]
    fn test_timeout_errors_display_the_limit_and_cause() {
        let lock = DbError::LockWaitTimeout { limit_secs: 60 }.to_string();
        // Names e2sp's limit without claiming it was the one that expired.
        assert!(lock.contains("lock_wait_timeout = 60 s"), "{lock}");
        assert!(!lock.contains("after"), "{lock}");
        assert!(lock.contains("not applied"), "{lock}");
    }

    /// [`DbError::IoTimeout`]'s text with `hint`.
    fn io_timeout_text(hint: TimeoutHint) -> String {
        DbError::IoTimeout {
            limit_secs: 120,
            hint,
        }
        .to_string()
    }

    #[test]
    fn test_io_timeout_hint_fits_the_statement() {
        let base = "No answer from the MySQL server within 120 s (hung, overloaded or \
                    waiting for a lock); e2sp ended its session";
        // Read-only / self-cleaned: no follow-up.
        assert_eq!(io_timeout_text(TimeoutHint::None), base);
        // CREATE: a leftover database, which `delete --force` drops.
        let create = io_timeout_text(TimeoutHint::LeftoverDatabase);
        assert!(create.starts_with(base), "{create}");
        assert!(
            create.contains("CREATE may still have taken effect"),
            "{create}"
        );
        assert!(create.contains("e2sp delete <site> --force"), "{create}");
        assert!(!create.contains("REVOKE"), "{create}");
        // DROP: the database may be gone with its grant left.
        let drop = io_timeout_text(TimeoutHint::MaybeDropped {
            db_name: "wp_a".into(),
        });
        assert!(drop.starts_with(base), "{drop}");
        assert!(drop.contains("DROP may still have taken effect"), "{drop}");
        assert!(drop.contains("if 'wp_a' is gone"), "{drop}");
        assert!(drop.ends_with(&revoke_statement("wp_a")), "{drop}");
        assert!(!drop.contains("--force"), "{drop}");
    }

    #[test]
    fn test_connection_error_hints() {
        let root = DbConfig::default();
        // A handshake timeout: no statement was sent, so no "took effect" hint.
        let msg = connection_error(
            &root,
            Some("/s"),
            &SHORT,
            codec_error(std::io::ErrorKind::WouldBlock),
        );
        assert!(
            matches!(&msg, DbError::ConnectionError(m) if m.contains("within 5 s") && !m.contains("effect")),
            "{msg:?}"
        );
        let denied = connection_error(&root, Some("/s"), &SHORT, server_error(1698)).to_string();
        assert!(!denied.contains("sudo"), "{denied}"); // not an "Access denied" message
        let denied = mysql::Error::MySqlError(mysql::MySqlError {
            state: "28000".to_string(),
            code: 1698,
            message: "Access denied for user 'root'@'localhost'".to_string(),
        });
        let msg = connection_error(&root, Some("/s"), &SHORT, denied).to_string();
        assert!(msg.contains("running with 'sudo'"), "{msg}");
        let refused =
            || mysql::Error::IoError(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        let msg = connection_error(&root, None, &SHORT, refused()).to_string();
        assert!(msg.contains("Unix socket not found"), "{msg}");
        let app = DbConfig {
            user: "app".to_string(),
            ..DbConfig::default()
        };
        let msg = connection_error(&app, None, &SHORT, refused()).to_string();
        assert!(msg.starts_with("Connection failed: "), "{msg}");
        assert!(!msg.contains("sudo"), "{msg}");
    }

    // ===== Connect limit =====

    #[test]
    fn test_no_answer_names_the_limit_and_no_effect() {
        assert_eq!(
            no_answer(&DbLimits::PRODUCTION).to_string(),
            "Connection failed: no answer from the MySQL server within 120 s (hung or overloaded)"
        );
    }

    #[test]
    fn test_thread_start_error_names_the_local_cause() {
        // EAGAIN, as when the process limit is reached: it must not be taken
        // for an expired read timeout either.
        let os = std::io::Error::from_raw_os_error(libc::EAGAIN);
        let err = thread_start_error(&os);
        let msg = connection_error(&DbConfig::default(), Some("/s"), &SHORT, err).to_string();
        assert!(
            msg.contains("cannot start the connecting thread: "),
            "{msg}"
        );
        assert!(msg.contains(&os.to_string()), "{msg}");
        assert!(!msg.contains("no answer"), "{msg}");
    }

    #[test]
    fn test_connect_within_gives_up_on_a_full_backlog_and_closes_a_late_connection() {
        let backlog = FullBacklog::new();
        let limit = Duration::from_millis(300);
        let started = std::time::Instant::now();
        assert!(connect_within(backlog.opts(), limit).is_none());
        let elapsed = started.elapsed();
        assert!(elapsed >= limit, "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");

        // The server recovers: the abandoned connect gets through; it must
        // not stay open. (The mysql crate says COM_QUIT, then closes.)
        let mut late = backlog.accept_blocked();
        late.shutdown(std::net::Shutdown::Write).unwrap();
        late.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        std::io::Read::read_to_end(&mut late, &mut Vec::new()).expect("closed by e2sp");
    }

    #[test]
    fn test_connect_within_covers_a_silent_handshake() {
        // Accepted into the backlog, never greeted: `limit` ends it although
        // the read timeout of the options is far longer.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("s");
        let _silent = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let opts = OptsBuilder::new()
            .socket(path.to_str())
            .read_timeout(Some(Duration::from_secs(60)));
        assert!(connect_within(opts, Duration::from_millis(300)).is_none());
    }

    #[test]
    fn test_connect_within_reports_a_connect_error_at_once() {
        let opts = OptsBuilder::new().socket(Some("/nonexistent/e2sp.sock"));
        let started = std::time::Instant::now();
        let result = connect_within(opts, Duration::from_secs(60));
        let err = result.expect("a result").expect_err("no server");
        assert!(err.to_string().contains("/nonexistent/e2sp.sock"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    // ===== Configuration Tests =====

    #[test]
    fn test_db_config_default() {
        let config = DbConfig::default();
        assert_eq!(config.host, DB_HOST);
        assert_eq!(config.port, 3306);
        assert_eq!(config.user, DB_ROOT_USER);
        assert_eq!(config.password, None);
    }

    // ===== Integration Tests (require MySQL) =====
    // Root + a live MariaDB/MySQL (e2e image or a disposable QA VM). Each test
    // holds the root-test lock, uses names no other run can share
    // ([`unique_test_db_name`]) and drops what it created via [`DropDbs`],
    // also after a failed assertion. A MySQL error fails the test: it never
    // passes by skipping.

    use crate::test_support::root_test_lock;

    /// `<prefix>_<pid>_<unix nanos>_<n>`: unique across processes and runs
    /// (pid + time) and within this process even on a coarse clock (`n`, a
    /// per-process counter); a valid DB name (≤ 48 chars incl. a `_20`
    /// retry suffix for the prefixes used here).
    fn unique_test_db_name(prefix: &str) -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("{prefix}_{}_{nanos}_{n}", std::process::id())
    }

    /// Drops every listed database on drop (best effort, reported), so a
    /// failing test leaves nothing behind. Only names the test created.
    struct DropDbs(Vec<String>);

    impl Drop for DropDbs {
        /// Drops the databases (`DROP DATABASE IF EXISTS`).
        fn drop(&mut self) {
            for name in &self.0 {
                if let Err(e) = drop_database(name) {
                    eprintln!("cleanup failed: drop database {name} manually: {e}");
                }
            }
        }
    }

    #[test]
    fn test_unique_test_db_name_is_valid_and_unique() {
        // Longest prefix used here; back-to-back calls differ via the counter.
        let a = unique_test_db_name("wp_test_absent");
        let b = unique_test_db_name("wp_test_absent");
        assert_ne!(a, b);
        assert!(a.starts_with(&format!("wp_test_absent_{}_", std::process::id())));
        validate_db_name(&format!("{a}_20")).unwrap();
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_database_connection() {
        let _root = root_test_lock();
        create_connection(&DbConfig::default()).unwrap();
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_create_wordpress_database_without_retry() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test");
        let _cleanup = DropDbs(vec![db_name.clone()]);

        assert_eq!(create_wordpress_database(&db_name, false).unwrap(), db_name);
        assert!(database_exists(&db_name, None).unwrap());
        // Without retry an existing name is an error, never a suffix.
        let again = create_wordpress_database(&db_name, false);
        assert!(
            matches!(&again, Err(DbError::DatabaseExists(name)) if *name == db_name),
            "{again:?}"
        );
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_create_wordpress_database_with_retry() {
        let _root = root_test_lock();
        let base_name = unique_test_db_name("wp_test");
        let suffixed = format!("{base_name}_1");
        let _cleanup = DropDbs(vec![base_name.clone(), suffixed.clone()]);

        assert_eq!(
            create_wordpress_database(&base_name, false).unwrap(),
            base_name
        );
        // The name is taken: retry adds the first free suffix.
        assert_eq!(
            create_wordpress_database(&base_name, true).unwrap(),
            suffixed
        );
        assert!(database_exists(&suffixed, None).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_database_exists() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_exists");
        let _cleanup = DropDbs(vec![db_name.clone()]);

        assert!(!database_exists(&db_name, None).unwrap());
        create_wordpress_database(&db_name, false).unwrap();
        assert!(database_exists(&db_name, None).unwrap());
        drop_database(&db_name).unwrap();
        assert!(!database_exists(&db_name, None).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_database_exists_with_connection_reuse() {
        let _root = root_test_lock();
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        // System schemas every MySQL/MariaDB server has.
        for db_name in ["information_schema", "mysql"] {
            assert!(
                database_exists(db_name, Some(&mut conn)).unwrap(),
                "{db_name}"
            );
        }
        let absent = unique_test_db_name("wp_test_absent");
        assert!(!database_exists(&absent, Some(&mut conn)).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_drop");
        let _cleanup = DropDbs(vec![db_name.clone()]);

        create_wordpress_database(&db_name, false).unwrap();
        assert!(database_exists(&db_name, None).unwrap());
        drop_database(&db_name).unwrap();
        assert!(!database_exists(&db_name, None).unwrap());
        // `DROP DATABASE IF EXISTS`: dropping again succeeds.
        drop_database(&db_name).unwrap();
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_create_database_max_retries() {
        let _root = root_test_lock();
        let base_name = unique_test_db_name("wp_test_max");
        // The base name and every suffix `_1`..`_20` retry may use.
        let mut taken = vec![base_name.clone()];
        taken.extend((1..=20).map(|i| format!("{base_name}_{i}")));
        let _cleanup = DropDbs(taken.clone());

        let mut conn = create_connection(&DbConfig::default()).unwrap();
        for name in &taken {
            create_database(&mut conn, name).unwrap();
        }

        match create_wordpress_database(&base_name, true) {
            Err(DbError::DatabaseExists(msg)) => {
                assert!(msg.contains("20"), "{msg}");
                assert!(msg.contains("variations"), "{msg}");
            }
            other => panic!("expected DatabaseExists after 20 retries, got {other:?}"),
        }
    }

    // ===== Session limits under real locks (require MySQL) =====
    // Short limits ([`SHORT`]) through the `_with` helpers: production code
    // has no override, and the 60 s production limit is too slow for a test.
    // A second connection holds the lock; it is declared after the
    // [`DropDbs`] guard, so it is dropped (lock released) before cleanup.

    /// Runs `f`, returning its result and how long it took.
    fn timed<T>(f: impl FnOnce() -> T) -> (T, std::time::Duration) {
        let start = std::time::Instant::now();
        let out = f();
        (out, start.elapsed())
    }

    /// Asserts `elapsed` waited for `limit` (minus timer slack) but ended well
    /// before [`SHORT`]'s I/O limit could add up.
    fn assert_waited(elapsed: Duration, limit: Duration) {
        assert!(elapsed >= limit - Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < limit + Duration::from_secs(3), "{elapsed:?}");
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_lock_wait_times_out() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_lockdrop");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder
            .query_drop(format!("CREATE TABLE `{db_name}`.t (i INT) ENGINE=InnoDB"))
            .unwrap();
        // An open transaction that read the table holds its metadata lock.
        holder.query_drop("START TRANSACTION").unwrap();
        holder
            .query_drop(format!("SELECT * FROM `{db_name}`.t"))
            .unwrap();

        let (result, elapsed) = timed(|| drop_database_with(&db_name, &SHORT));
        assert!(
            matches!(result, Err(DbError::LockWaitTimeout { limit_secs: 2 })),
            "{result:?}"
        );
        assert_waited(elapsed, Duration::from_secs(2));
        // Nothing was dropped; once the lock is released the drop works. With
        // the production limits: how long the drop itself takes is up to the disk.
        assert!(database_exists(&db_name, None).unwrap());
        drop(holder);
        drop_database(&db_name).unwrap();
        assert!(!database_exists(&db_name, None).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server; briefly takes the global read lock
    fn test_create_database_lock_wait_times_out() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_lockcreate");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("FLUSH TABLES WITH READ LOCK").unwrap();

        let (result, elapsed) = timed(|| create_wordpress_database_with(&db_name, false, &SHORT));
        assert!(
            matches!(result, Err(DbError::LockWaitTimeout { limit_secs: 2 })),
            "{result:?}"
        );
        assert_waited(elapsed, Duration::from_secs(2));
        drop(holder);
        assert!(!database_exists(&db_name, None).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server; briefly write-locks mysql.db
    fn test_create_database_drops_it_when_the_grant_times_out() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_lockgrant");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        // GRANT writes mysql.db. MariaDB waits for it beyond
        // `lock_wait_timeout`, so the client I/O limit ends the wait; MySQL
        // 8.4 answers 1205.
        holder.query_drop("LOCK TABLES mysql.db WRITE").unwrap();

        let limits = &SHORT_LOCK;
        let (result, elapsed) = timed(|| create_wordpress_database_with(&db_name, false, limits));
        // The limit applies twice: to the GRANT, then to the undo's REVOKE
        // (also blocked by the locked mysql.db; it only warns).
        let waits = match result {
            // The GRANT's undo handles the database: no follow-up hint.
            Err(DbError::IoTimeout {
                limit_secs: 10,
                hint: TimeoutHint::None,
            }) => limits.io * 2,
            Err(DbError::LockWaitTimeout { limit_secs: 2 }) => Duration::from_secs(2) * 2,
            other => panic!("expected a timeout, got {other:?}"),
        };
        // The undo's DROP between the two may take up to the I/O limit.
        assert!(elapsed >= waits - Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < waits + limits.io, "{elapsed:?}");
        // The created database was dropped again, while the lock is held.
        assert!(!database_exists(&db_name, None).unwrap());
        holder.query_drop("UNLOCK TABLES").unwrap();
        // The abandoned GRANT was killed: it did not run on unlock (a
        // still-queued one would within milliseconds).
        std::thread::sleep(Duration::from_secs(1));
        let grants: Vec<String> = holder
            .exec("SELECT Db FROM mysql.db WHERE Db = ?", (&db_name,))
            .unwrap();
        assert!(grants.is_empty(), "{grants:?}");
    }

    /// Whether server session `id` still exists.
    fn session_exists(conn: &mut Conn, id: u32) -> bool {
        let ids: Vec<u64> = conn
            .exec(
                "SELECT ID FROM INFORMATION_SCHEMA.PROCESSLIST WHERE ID = ?",
                (id,),
            )
            .unwrap();
        !ids.is_empty()
    }

    /// Polls until server session `id` is gone; `false` if it still exists
    /// after `limit`.
    fn session_ends_within(conn: &mut Conn, id: u32, limit: Duration) -> bool {
        poll_within(limit, || !session_exists(conn, id))
    }

    /// Waits until every session root opened after `holder`'s has ended, which
    /// a killed one must do although `holder` still has its lock. Call it
    /// before releasing the lock: the client gets its error before the server
    /// has ended the session, and a statement that gets its lock in between
    /// is still applied (seen on MariaDB under load).
    fn assert_later_sessions_end(holder: &mut Conn) {
        let later = format!(
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.PROCESSLIST \
             WHERE USER = '{DB_ROOT_USER}' AND ID > CONNECTION_ID()"
        );
        assert!(
            poll_within(Duration::from_secs(10), || {
                holder.query_first(&later).unwrap() == Some(0u64)
            }),
            "a session is still there 10 s after its statement was abandoned"
        );
    }

    /// The server cannot be reached to end the session of an abandoned
    /// statement: it is pending, with a warning. With the server it is not.
    #[test]
    #[ignore] // Requires root + the e2e image; briefly write-locks mysql.db
    fn test_a_statement_whose_session_cannot_be_ended_is_pending() {
        let _root = root_test_lock();
        let test = "test_a_statement_whose_session_cannot_be_ended_is_pending";
        if !crate::test_support::e2e_image_or_skip(test, "hides the MySQL socket") {
            return;
        }
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("LOCK TABLES mysql.db WRITE").unwrap();
        for reachable in [true, false] {
            let mut conn = create_connection_with(&DbConfig::default(), &SHORT).unwrap();
            let hidden = (!reachable).then(NoSocket::hide);
            // Waits longer than the client on both servers, unlike `GRANT`.
            let flushed = run_statement(&mut conn, &SHORT, |c| c.query_drop("FLUSH PRIVILEGES"));
            drop(hidden);
            let failure = flushed.unwrap_err();
            assert!(
                matches!(failure.cause, DbError::IoTimeout { limit_secs: 5, .. }),
                "{failure:?}"
            );
            assert_eq!(failure.pending, !reachable);
            assert_eq!(diag::take().len(), usize::from(!reachable));
        }
    }

    #[test]
    #[ignore] // Requires root + MySQL server; briefly write-locks mysql.db
    fn test_io_limit_ends_a_wait_lock_wait_timeout_does_not_bound() {
        let _root = root_test_lock();
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("LOCK TABLES mysql.db WRITE").unwrap();
        let mut conn = create_connection_with(&DbConfig::default(), &SHORT).unwrap();
        let id = conn.connection_id();

        // Both MariaDB and MySQL reload the grant tables without the 2 s
        // `lock_wait_timeout`: only the 5 s client limit ends this.
        let (result, elapsed) = timed(|| {
            run_bounded(&mut conn, &SHORT, TimeoutHint::None, |c| {
                c.query_drop("FLUSH PRIVILEGES")
            })
        });
        assert!(
            matches!(result, Err(DbError::IoTimeout { limit_secs: 5, .. })),
            "{result:?}"
        );
        assert_waited(elapsed, SHORT.io);
        // The abandoned session ends although the lock is still held.
        assert!(session_ends_within(
            &mut holder,
            id,
            Duration::from_secs(10)
        ));
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_timed_out_drop_is_killed_and_never_applied() {
        let _root = root_test_lock();
        // The client gives up long before the server's lock wait would.
        let limits = DbLimits {
            lock_wait_secs: 60,
            io: Duration::from_secs(2),
            ..SHORT
        };
        let db_name = unique_test_db_name("wp_test_killdrop");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder
            .query_drop(format!("CREATE TABLE `{db_name}`.t (i INT) ENGINE=InnoDB"))
            .unwrap();
        holder.query_drop("START TRANSACTION").unwrap();
        holder
            .query_drop(format!("SELECT * FROM `{db_name}`.t"))
            .unwrap();

        let result = drop_database_with(&db_name, &limits);
        assert!(
            matches!(
                &result,
                Err(DbError::IoTimeout { limit_secs: 2, hint: TimeoutHint::MaybeDropped { db_name: d } })
                    if *d == db_name
            ),
            "{result:?}"
        );
        assert_later_sessions_end(&mut holder);
        // Unlocked, a DROP still queued on the server would run within
        // milliseconds; the killed one never does. "Never" has no event to
        // poll for, hence a fixed observation window.
        drop(holder);
        std::thread::sleep(Duration::from_secs(1));
        assert!(database_exists(&db_name, None).unwrap());
    }

    // ===== Frozen server (requires MySQL, e2e image only) =====

    /// The database server stopped (`SIGSTOP`) with a full accept backlog, so
    /// that `connect()` blocks. Dropping it always resumes the server and
    /// waits until it is usable again.
    struct FrozenDb {
        /// The server's socket.
        socket: &'static str,
        /// The server's process id.
        pid: libc::pid_t,
    }

    impl FrozenDb {
        /// More than any backlog here (measured: 81 on MariaDB, 152 on MySQL).
        const MAX_FILLERS: usize = 5000;

        /// Stops the server and fills its backlog. Only in the image.
        fn freeze() -> Self {
            let socket = SOCKET_PATHS
                .into_iter()
                .find(|path| std::path::Path::new(path).exists())
                .expect("a MySQL socket");
            // The guard exists before the signal: a failure below resumes it.
            let frozen = Self {
                socket,
                pid: Self::server_pid(socket),
            };
            frozen.signal(libc::SIGSTOP);
            assert!(frozen.stops_within(Duration::from_secs(5)));
            // A closed connection keeps its slot until the server accepts it.
            let filled = (0..Self::MAX_FILLERS).any(|_| !frozen.takes_connection());
            assert!(filled, "the backlog never filled up");
            frozen
        }

        /// The server's pid: the peer of its socket is who called `listen()`.
        fn server_pid(socket: &str) -> libc::pid_t {
            use std::os::fd::AsRawFd;
            let stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
            let mut peer = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut len = size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: `peer` and `len` are valid and match `SO_PEERCRED`.
            let result = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&raw mut peer).cast(),
                    &mut len,
                )
            };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
            assert!(peer.pid > 1, "pid {}", peer.pid);
            peer.pid
        }

        /// Polls until the server is in the stopped state (`T`).
        fn stops_within(&self, limit: Duration) -> bool {
            let stat = format!("/proc/{}/stat", self.pid);
            poll_within(limit, || {
                std::fs::read_to_string(&stat).is_ok_and(|s| s.contains(") T "))
            })
        }

        /// Whether the backlog takes one more connection, without waiting;
        /// if so that slot stays used. Any error but "full" panics.
        fn takes_connection(&self) -> bool {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            // SAFETY: a new socket, owned at once.
            let client = unsafe {
                let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
                let fd = libc::socket(libc::AF_UNIX, kind, 0);
                assert!(fd >= 0, "{}", std::io::Error::last_os_error());
                OwnedFd::from_raw_fd(fd)
            };
            // SAFETY: all-zero `sockaddr_un` is valid; the short path leaves
            // its NUL in place.
            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in addr.sun_path.iter_mut().zip(self.socket.bytes()) {
                *to = from as libc::c_char;
            }
            let len = size_of::<libc::sockaddr_un>() as libc::socklen_t;
            // SAFETY: `addr` is an initialised `sockaddr_un` of `len` bytes.
            if unsafe { libc::connect(client.as_raw_fd(), (&raw const addr).cast(), len) } == 0 {
                return true;
            }
            let err = std::io::Error::last_os_error();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");
            false
        }

        /// Sends `sig` to the server.
        fn signal(&self, sig: libc::c_int) {
            // SAFETY: plain `kill` of the image's own database server.
            if unsafe { libc::kill(self.pid, sig) } != 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("signal {sig} to database server {}: {err}", self.pid);
            }
        }

        /// Whether the server answers and has worked off the backlog: on MySQL
        /// it is as large as the connection limit, so until then a login may
        /// fail with "Too many connections" (1040).
        fn is_drained() -> bool {
            let threads = create_connection(&DbConfig::default())
                .ok()
                .and_then(|mut conn| {
                    conn.query_first("SHOW GLOBAL STATUS LIKE 'Threads_connected'")
                        .ok()?
                });
            threads.is_some_and(|(_, connected): (String, u32)| connected < 20)
        }
    }

    impl Drop for FrozenDb {
        /// Resumes the server and waits for it, so that later statements
        /// (cleanup guards included) work.
        fn drop(&mut self) {
            self.signal(libc::SIGCONT);
            if !poll_within(Duration::from_secs(30), Self::is_drained) {
                eprintln!("the database server is not usable 30 s after SIGCONT");
            }
        }
    }

    /// Polls `done` every 50 ms; `false` if it does not hold within `limit`.
    fn poll_within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
        let deadline = std::time::Instant::now() + limit;
        while !done() {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(50));
        }
        true
    }

    /// Runs `operation` on a thread of its own and asserts that it ends at
    /// `limits.io` with [`no_answer`]. A regression (it blocks) fails the test
    /// instead of hanging the run.
    fn assert_no_answer<T: Send + 'static>(
        limits: DbLimits,
        operation: impl FnOnce(&DbLimits) -> Result<T, DbError> + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || sender.send(timed(|| operation(&limits).map(drop))));
        let (result, elapsed) = receiver
            .recv_timeout(Duration::from_secs(20))
            .expect("still blocked after 20 s");
        let err = result.expect_err("the server is frozen");
        assert!(matches!(err, DbError::ConnectionError(_)), "{err:?}");
        assert_eq!(err.to_string(), no_answer(&limits).to_string());
        assert_waited(elapsed, limits.io);
    }

    #[test]
    #[ignore] // Requires root + MySQL server; stops the server for a moment
    fn test_frozen_server_ends_create_and_drop_at_the_limit() {
        let _root = root_test_lock();
        let test = "test_frozen_server_ends_create_and_drop_at_the_limit";
        if !crate::test_support::e2e_image_or_skip(test, "stops the MySQL server") {
            return;
        }
        let limits = DbLimits {
            io: Duration::from_secs(1),
            ..SHORT
        };
        let (existing, new) = (
            unique_test_db_name("wp_test_frozen"),
            unique_test_db_name("wp_test_frozen"),
        );
        let _cleanup = DropDbs(vec![existing.clone(), new.clone()]);
        create_wordpress_database(&existing, false).unwrap();

        let frozen = FrozenDb::freeze();
        let name = new.clone();
        assert_no_answer(limits, move |l| {
            create_wordpress_database_with(&name, false, l)
        });
        let name = existing.clone();
        assert_no_answer(limits, move |l| drop_database_with(&name, l));
        // Both abandoned connects are still blocked, not merely refused.
        assert!(!frozen.takes_connection(), "the backlog did not stay full");
        drop(frozen);

        // They got through meanwhile and changed nothing.
        assert!(database_exists(&existing, None).unwrap());
        assert!(wordpress_grant_exists(&existing));
        assert!(!database_exists(&new, None).unwrap());
    }

    // ===== Grant cleanup (require MySQL) =====

    /// Whether `mysql.db` holds the WordPress user's grant on `db_name`.
    fn wordpress_grant_exists(db_name: &str) -> bool {
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        let rows: Vec<String> = conn
            .exec(
                "SELECT Db FROM mysql.db WHERE Db = ? AND User = ? AND Host = ?",
                (db_name, DB_USER, DB_HOST),
            )
            .unwrap();
        !rows.is_empty()
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_revokes_the_wordpress_grant() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_revoke");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        assert!(!wordpress_grant_exists(&db_name));

        create_wordpress_database(&db_name, false).unwrap();
        assert!(wordpress_grant_exists(&db_name));
        drop_database(&db_name).unwrap();
        assert!(!database_exists(&db_name, None).unwrap());
        // DROP DATABASE alone keeps the grant: a new database of the same
        // name would inherit it.
        assert!(!wordpress_grant_exists(&db_name));
        // Neither database nor grant left (1141 on REVOKE): still success.
        drop_database(&db_name).unwrap();
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_without_a_grant() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_nogrant");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        conn.query_drop(format!("CREATE DATABASE `{db_name}`"))
            .unwrap();
        assert!(!wordpress_grant_exists(&db_name));

        drop_database(&db_name).unwrap();
        assert!(!database_exists(&db_name, None).unwrap());
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_revoke_wordpress_grant_without_a_grant_is_ok() {
        let _root = root_test_lock();
        // 1141 (no such grant) must be success, else every grant-less drop
        // would print a false "revoking its grant failed" warning.
        let db_name = unique_test_db_name("wp_test_norevoke");
        assert!(!wordpress_grant_exists(&db_name));
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        revoke_wordpress_grant(&mut conn, &db_name, &SHORT).unwrap();
        // The connection stays usable: the error was not left half-read.
        revoke_wordpress_grant(&mut conn, &db_name, &SHORT).unwrap();
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_revoke_wordpress_grant_matches_the_exact_name_only() {
        let _root = root_test_lock();
        // `_` in a grant's database name is a wildcard: the grant on `a_b`
        // also covers `aXb`. REVOKE must still only remove `a_b`'s own row.
        let db_name = unique_test_db_name("wp_test_exact");
        let other = db_name.replacen("wp_", "wpX", 1);
        let _cleanup = DropDbs(vec![db_name.clone(), other.clone()]);
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        for name in [&db_name, &other] {
            grant_privileges(&mut conn, name, &SHORT).unwrap();
        }

        revoke_wordpress_grant(&mut conn, &db_name, &SHORT).unwrap();
        assert!(!wordpress_grant_exists(&db_name));
        assert!(wordpress_grant_exists(&other));
        // Without its own row, `a_b` is "no such grant", and `aXb` stays.
        revoke_wordpress_grant(&mut conn, &db_name, &SHORT).unwrap();
        assert!(wordpress_grant_exists(&other));
    }

    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_undo_create_drops_the_database_and_its_grant() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_undo");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        // As after a GRANT that applied and a FLUSH PRIVILEGES that failed.
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        create_database(&mut conn, &db_name).unwrap();
        assert!(wordpress_grant_exists(&db_name));

        let err = undo_create(
            &db_name,
            &DbLimits::PRODUCTION,
            DbError::MySqlError("flush failed".into()),
        );
        assert!(
            matches!(&err, DbError::MySqlError(m) if m == "flush failed"),
            "{err:?}"
        );
        assert!(!database_exists(&db_name, None).unwrap());
        assert!(!wordpress_grant_exists(&db_name));
    }

    /// With `mysql.db` locked the drop works and the revoke does not: the
    /// caller is told that the grant stays.
    #[test]
    #[ignore] // Requires root + MySQL server; briefly write-locks mysql.db
    fn test_drop_database_reports_a_grant_that_stays() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_grantleft");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("LOCK TABLES mysql.db WRITE").unwrap();
        let dropped = drop_database_with(&db_name, &SHORT_LOCK);
        assert_later_sessions_end(&mut holder);
        holder.query_drop("UNLOCK TABLES").unwrap();
        assert_eq!(dropped, Ok(DropOutcome::GrantLeft));
        let warnings = serde_json::to_value(diag::take()).unwrap();
        assert_eq!(warnings.as_array().unwrap().len(), 1, "{warnings}");
        assert_eq!(warnings[0]["code"], "grant_not_revoked");
        assert!(!database_exists(&db_name, None).unwrap());
        assert!(wordpress_grant_exists(&db_name));
        assert_eq!(drop_database(&db_name), Ok(DropOutcome::Clean));
        assert!(!wordpress_grant_exists(&db_name));
    }

    /// Moves the MySQL socket away until dropped. Only in the e2e image.
    struct NoSocket;

    impl NoSocket {
        const AWAY: &str = "/var/run/mysqld/mysqld.sock.db-away";

        /// Hides it.
        fn hide() -> Self {
            std::fs::rename(SOCKET_PATHS[0], Self::AWAY).unwrap();
            Self
        }
    }

    impl Drop for NoSocket {
        /// Puts it back.
        fn drop(&mut self) {
            std::fs::rename(Self::AWAY, SOCKET_PATHS[0]).unwrap();
        }
    }

    /// Global settings that hide the note of `DROP DATABASE IF EXISTS`; the old
    /// values come back on drop.
    struct NoNotes(Conn, (u64, u64));

    impl NoNotes {
        /// Applies them to every new session.
        fn set() -> Self {
            let mut conn = create_connection(&DbConfig::default()).unwrap();
            let query = "SELECT @@GLOBAL.sql_notes, @@GLOBAL.max_error_count";
            let old = conn.query_first(query).unwrap().unwrap();
            let mut guard = Self(conn, old);
            guard.apply((0, 0));
            guard
        }

        /// Sets both.
        fn apply(&mut self, (notes, errors): (u64, u64)) {
            let set = format!("SET GLOBAL sql_notes = {notes}, GLOBAL max_error_count = {errors}");
            self.0.query_drop(set).unwrap();
        }
    }

    impl Drop for NoNotes {
        /// Restores the old values.
        fn drop(&mut self) {
            self.apply(self.1);
        }
    }

    /// Whatever the server's settings for notes are.
    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_if_present_tells_whether_there_was_one() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_present");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let assert_told_apart = || {
            create_wordpress_database(&db_name, false).unwrap();
            assert_eq!(
                drop_database_if_present(&db_name),
                Ok(DroppedDatabase::Dropped)
            );
            assert!(!database_exists(&db_name, None).unwrap());
            assert!(!wordpress_grant_exists(&db_name));
            let absent = DroppedDatabase::Absent {
                grant_revoked: false,
            };
            assert_eq!(drop_database_if_present(&db_name), Ok(absent));
        };
        assert_told_apart();
        let _no_notes = NoNotes::set();
        assert_told_apart();
    }

    /// A grant left on the name of a database that is gone is revoked too.
    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_if_present_revokes_a_grant_without_a_database() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_onlygrant");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        conn.query_drop(drop_statement(&db_name)).unwrap();
        assert!(wordpress_grant_exists(&db_name));
        let revoked = DroppedDatabase::Absent {
            grant_revoked: true,
        };
        assert_eq!(drop_database_if_present(&db_name), Ok(revoked));
        assert!(!wordpress_grant_exists(&db_name));
    }

    /// If the server cannot say whether the database exists, it stays, with its
    /// grant.
    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_drop_database_if_present_drops_nothing_it_cannot_check() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_unchecked");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        let unknown = DbError::MySqlError("unknown".into());
        let result = drop_if_present_with(&db_name, &SHORT, |_, _, _| Err(unknown.clone()));
        assert_eq!(result, Err(unknown));
        assert!(database_exists(&db_name, None).unwrap());
        assert!(wordpress_grant_exists(&db_name));
    }

    /// Only the grant of a missing database is revoked, and once.
    #[test]
    #[ignore] // Requires root + MySQL server
    fn test_revoke_orphaned_grant_spares_an_existing_database() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_orphan");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        create_wordpress_database(&db_name, false).unwrap();
        assert!(!revoke_orphaned_grant(&db_name));
        assert!(wordpress_grant_exists(&db_name));
        let mut conn = create_connection(&DbConfig::default()).unwrap();
        conn.query_drop(drop_statement(&db_name)).unwrap();
        assert!(revoke_orphaned_grant(&db_name));
        assert!(!wordpress_grant_exists(&db_name));
        assert!(!revoke_orphaned_grant(&db_name));
    }

    /// A grant that cannot be revoked is a warning with the statement to run.
    #[test]
    #[ignore] // Requires root + the e2e image; moves the MySQL socket away for a moment
    fn test_revoke_orphaned_grant_warns_if_it_fails() {
        let _root = root_test_lock();
        let test = "test_revoke_orphaned_grant_warns_if_it_fails";
        if !crate::test_support::e2e_image_or_skip(test, "hides the MySQL socket") {
            return;
        }
        let _hidden = NoSocket::hide();
        assert!(!revoke_orphaned_grant("wp_test_nosocket"));
        let warnings = serde_json::to_value(diag::take()).unwrap();
        assert_eq!(warnings[0]["code"], "grant_not_revoked", "{warnings}");
        let text = warnings[0]["message"].as_str().unwrap();
        assert!(
            text.ends_with(&revoke_statement("wp_test_nosocket")),
            "{text}"
        );
    }

    /// What a failed creation may leave: a grant that could not be revoked, or
    /// anything if the `CREATE` got no answer.
    #[test]
    #[ignore] // Requires root + MySQL server; briefly locks mysql.db and all tables
    fn test_failed_create_tells_what_may_be_left() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_createleft");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("LOCK TABLES mysql.db WRITE").unwrap();
        let left = |limits| try_create_database(&db_name, false, limits).map_err(|f| f.left);
        let blocked_grant = left(&SHORT_LOCK); // Drops the new database.
        holder.query_drop("UNLOCK TABLES").unwrap();
        assert_eq!(blocked_grant, Err(Some(LeftByCreate::Grant)));

        holder.query_drop("FLUSH TABLES WITH READ LOCK").unwrap();
        // The server answers "lock wait timeout": nothing was created.
        assert_eq!(left(&SHORT), Err(None));
        let impatient = DbLimits {
            lock_wait_secs: 60,
            io: Duration::from_secs(1),
            ..SHORT
        };
        assert_eq!(left(&impatient), Err(Some(LeftByCreate::Unknown)));
        assert_later_sessions_end(&mut holder);
        drop(holder);
        assert!(!database_exists(&db_name, None).unwrap());
    }

    /// The server ends the session while the `CREATE` waits: no answer, so a
    /// database may be left, and the error says so.
    #[test]
    #[ignore] // Requires root + MySQL server; briefly takes the global read lock
    fn test_connection_lost_during_create_names_the_way_out() {
        let _root = root_test_lock();
        let db_name = unique_test_db_name("wp_test_createlost");
        let _cleanup = DropDbs(vec![db_name.clone()]);
        let mut holder = create_connection(&DbConfig::default()).unwrap();
        holder.query_drop("FLUSH TABLES WITH READ LOCK").unwrap();
        let limits = DbLimits {
            lock_wait_secs: 60,
            io: Duration::from_secs(30),
            ..SHORT
        };
        let failure = thread::scope(|scope| {
            let create = scope.spawn(|| try_create_database(&db_name, false, &limits));
            let waiting = format!(
                "SELECT ID FROM INFORMATION_SCHEMA.PROCESSLIST \
                 WHERE INFO LIKE 'CREATE DATABASE%{db_name}%'"
            );
            let mut session: Option<u32> = None;
            poll_within(Duration::from_secs(10), || {
                session = holder.query_first(&waiting).unwrap();
                session.is_some()
            });
            if let Some(id) = session {
                holder.query_drop(format!("KILL CONNECTION {id}")).unwrap();
                // Unlocked any sooner, the CREATE may still run (seen on
                // MariaDB) although the client has lost its connection.
                assert!(session_ends_within(
                    &mut holder,
                    id,
                    Duration::from_secs(10)
                ));
            }
            create.join().unwrap().unwrap_err()
        });
        assert_eq!(failure.left, Some(LeftByCreate::Unknown), "{failure:?}");
        let text = failure.cause.to_string();
        assert!(text.starts_with("MySQL error: "), "{text}");
        assert!(text.contains("e2sp delete <site> --force"), "{text}");
    }

    // ===== Unit Tests for Private Functions (via public interface) =====

    #[test]
    fn test_create_db_name_length_validation() {
        // Create a site name that would result in a database name > 64 chars
        let long_site = "a".repeat(62); // "wp_" + 62 chars = 65 chars
        let db_name = create_db_name(&long_site);

        // The created name will be too long
        assert_eq!(db_name.len(), 65);
        assert!(validate_db_name(&db_name).is_err());
    }

    #[test]
    fn test_error_trait_implementation() {
        // Verify Error trait is properly implemented
        let err = DbError::ConnectionError("test".to_string());

        // Should be usable as std::error::Error
        let _: &dyn std::error::Error = &err;

        // Display trait should work
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn test_db_config_custom() {
        // Test that we can create custom configs (even though not exposed publicly)
        let config = DbConfig {
            host: "custom.host".to_string(),
            port: 3307,
            user: "custom_user".to_string(),
            password: Some("password123".to_string()),
        };

        assert_eq!(config.host, "custom.host");
        assert_eq!(config.port, 3307);
        assert_eq!(config.user, "custom_user");
        assert_eq!(config.password, Some("password123".to_string()));
    }
}
