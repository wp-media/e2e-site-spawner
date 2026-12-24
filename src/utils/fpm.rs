//! Asks PHP-FPM to run one script, as Nginx does (FastCGI over its Unix socket), and
//! returns what it answers.
//!
//! Straight to PHP, not through Nginx: every PHP version can be asked, whichever one
//! the site uses, and no redirect, `listen` address or access rule is in between.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// `FCGI_VERSION_1`.
const VERSION: u8 = 1;

/// Number of the only request on a connection.
const REQUEST_ID: u16 = 1;

/// Largest content of one record.
const MAX_CONTENT: usize = u16::MAX as usize;

/// Not more of an answer is read: a page of a site can be endless.
const MAX_ANSWER: usize = 64 * 1024;

/// Name of the thread that asks (Linux keeps 15 bytes).
const THREAD: &str = "ask-php-fpm";

/// Type of a record (FastCGI specification, section 8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Record {
    /// Begins the request.
    Begin = 1,
    /// PHP is done.
    End = 3,
    /// Variables of the request.
    Params = 4,
    /// Body of the request.
    Stdin = 5,
    /// Headers and body of the answer.
    Stdout = 6,
}

/// What a script has answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    /// HTTP status.
    pub(crate) status: u16,
    /// The body, cut after [`MAX_ANSWER`] bytes (headers included).
    pub(crate) body: Vec<u8>,
}

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FpmError {
    /// Nobody listens on the socket: this PHP-FPM does not run.
    NotRunning,
    /// Nothing complete within this time.
    TimedOut(Duration),
    /// Anything else.
    Failed(String),
}

impl fmt::Display for FpmError {
    /// What PHP-FPM did, to follow its name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning => f.write_str("does not run"),
            Self::TimedOut(limit) => write!(f, "did not answer within {} s", limit.as_secs()),
            Self::Failed(why) => write!(f, "gave no answer: {why}"),
        }
    }
}

impl FpmError {
    /// What an error on the socket means (pure).
    ///
    /// # Arguments
    ///
    /// * `error` - The error.
    /// * `limit` - Time limit of the read or write.
    fn of(error: &io::Error, limit: Duration) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Self::NotRunning,
            // Linux says `WouldBlock` when the limit of a socket is over.
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Self::TimedOut(limit),
            _ => Self::Failed(error.to_string()),
        }
    }
}

/// Has the PHP-FPM behind `socket` run `script`, like a visitor's `GET /<file name>`.
///
/// # Arguments
///
/// * `socket` - Its Unix socket.
/// * `host` - Name of the site.
/// * `script` - Absolute path of the PHP file, in the root directory of the site.
/// * `limit` - Limit of everything.
///
/// # Errors
///
/// See [`FpmError`].
pub(crate) fn run_script(
    socket: &Path,
    host: &str,
    script: &Path,
    limit: Duration,
) -> Result<Answer, FpmError> {
    let (sender, receiver) = mpsc::channel();
    let (socket, request) = (socket.to_path_buf(), request(host, script));
    // In a thread, as `connect(2)` waits without a limit while too many others wait
    // already. If it is late, it ends on its own, and nobody listens.
    let asking = move || {
        let _ = sender.send(exchange(&socket, &request, limit));
    };
    thread::Builder::new()
        .name(THREAD.into())
        .spawn(asking)
        .map_err(|e| FpmError::Failed(format!("cannot start a thread: {e}")))?;
    receiver
        .recv_timeout(limit)
        .unwrap_or(Err(FpmError::TimedOut(limit)))
}

/// Sends `request` and reads the answer.
///
/// # Arguments
///
/// * `limit` - Of each single read and write.
///
/// # Errors
///
/// See [`FpmError`].
fn exchange(socket: &Path, request: &[u8], limit: Duration) -> Result<Answer, FpmError> {
    let output = transfer(socket, request, limit).map_err(|e| FpmError::of(&e, limit))?;
    parse_answer(&output).ok_or_else(|| FpmError::Failed("it is not one of PHP".to_string()))
}

/// The I/O of [`exchange`]; returns the output of the script ([`read_output`]).
fn transfer(socket: &Path, request: &[u8], limit: Duration) -> io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(limit))?;
    stream.set_write_timeout(Some(limit))?;
    stream.write_all(request)?;
    read_output(&mut stream)
}

/// A complete request for `script` (pure).
fn request(host: &str, script: &Path) -> Vec<u8> {
    let path = script.to_string_lossy();
    let (root, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let uri = format!("/{name}");
    let params: Vec<u8> = [
        ("SCRIPT_FILENAME", &*path),
        ("SCRIPT_NAME", &uri),
        ("DOCUMENT_URI", &uri),
        ("REQUEST_URI", &uri),
        ("DOCUMENT_ROOT", root),
        ("QUERY_STRING", ""),
        ("REQUEST_METHOD", "GET"),
        ("GATEWAY_INTERFACE", "CGI/1.1"),
        ("SERVER_PROTOCOL", "HTTP/1.1"),
        ("SERVER_SOFTWARE", "e2sp"),
        ("SERVER_NAME", host),
        ("SERVER_PORT", "80"),
        ("REMOTE_ADDR", "127.0.0.1"),
        ("HTTP_HOST", host),
    ]
    .into_iter()
    .flat_map(|(name, value)| param(name, value))
    .collect();
    // Role 1, a responder, that closes the connection at the end.
    let begin = [0, 1, 0, 0, 0, 0, 0, 0];
    [
        record(Record::Begin, &begin),
        record(Record::Params, &params),
        record(Record::Params, &[]),
        record(Record::Stdin, &[]),
    ]
    .concat()
}

/// One variable: both lengths, name, value (pure).
fn param(name: &str, value: &str) -> Vec<u8> {
    let length = |text: &str| match u8::try_from(text.len()) {
        Ok(short) if short < 0x80 => vec![short],
        // Four bytes, marked by the first bit. No path is that long.
        _ => (text.len() as u32 | 1 << 31).to_be_bytes().to_vec(),
    };
    [
        length(name),
        length(value),
        name.as_bytes().to_vec(),
        value.as_bytes().to_vec(),
    ]
    .concat()
}

/// One record without padding (pure). `content` is far below [`MAX_CONTENT`]: names
/// of sites and paths are short.
fn record(kind: Record, content: &[u8]) -> Vec<u8> {
    debug_assert!(content.len() <= MAX_CONTENT);
    let [id_high, id_low] = REQUEST_ID.to_be_bytes();
    let [high, low] = (content.len() as u16).to_be_bytes();
    let header = [VERSION, kind as u8, id_high, id_low, high, low, 0, 0];
    [&header, content].concat()
}

/// Reads records up to the end of the request, or until [`MAX_ANSWER`] is reached.
///
/// # Returns
///
/// What the script has printed, headers included. Its error log is left out.
///
/// # Errors
///
/// The connection ends too early, or stops.
fn read_output(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    while output.len() < MAX_ANSWER {
        let mut header = [0; 8];
        stream.read_exact(&mut header)?;
        let [_, kind, _, _, high, low, padding, _] = header;
        let length = usize::from(u16::from_be_bytes([high, low]));
        let mut content = vec![0; length + usize::from(padding)];
        stream.read_exact(&mut content)?;
        if kind == Record::End as u8 {
            break;
        }
        if kind == Record::Stdout as u8 {
            output.extend_from_slice(&content[..length]);
        }
    }
    output.truncate(MAX_ANSWER);
    Ok(output)
}

/// Splits what a script has printed into status and body (pure).
///
/// # Returns
///
/// `None` if there are no headers, which PHP always sends.
fn parse_answer(output: &[u8]) -> Option<Answer> {
    let end = output.windows(4).position(|bytes| bytes == b"\r\n\r\n")?;
    let headers = String::from_utf8_lossy(&output[..end]);
    let mut lines = headers.lines();
    let status = lines.find_map(|line| line.strip_prefix("Status: "));
    Some(Answer {
        // PHP leaves out 200.
        status: status.map_or(Some(200), |status| status.get(..3)?.parse().ok())?,
        body: output[end + 4..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::db::full_backlog::FullBacklog;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Limit for what must answer.
    const LIMIT: Duration = Duration::from_secs(10);

    /// A PHP-FPM that answers one request with `answer`, and returns the request.
    fn fpm(answer: Vec<u8>) -> (TempDir, PathBuf, thread::JoinHandle<Vec<u8>>) {
        let tmp = TempDir::new().unwrap();
        let socket = tmp.path().join("fpm.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let served = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let end = record(Record::Stdin, &[]);
            let mut request = Vec::new();
            while !request.ends_with(&end) {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let _ = stream.write_all(&answer);
            request
        });
        (tmp, socket, served)
    }

    /// Asks `socket` for `/var/www/html/a.test/wp-config.php`.
    fn ask(socket: &Path, limit: Duration) -> Result<Answer, FpmError> {
        let script = Path::new("/var/www/html/a.test/wp-config.php");
        run_script(socket, "a.test", script, limit)
    }

    /// What PHP sends for `printed`, in two records, the first one padded, with a line
    /// for the error log in between.
    fn answer(printed: &str) -> Vec<u8> {
        let (first, second) = printed.as_bytes().split_at(printed.len() / 2);
        let mut padded = record(Record::Stdout, first);
        padded[6] = 3;
        padded.extend([0; 3]);
        let mut log = record(Record::Stdout, b"PHP message: x");
        log[1] = 7;
        [
            padded,
            log,
            record(Record::Stdout, second),
            record(Record::End, &[0; 8]),
        ]
        .concat()
    }

    #[test]
    fn a_script_is_asked_for_like_by_nginx() {
        let printed = "Status: 503 Service Unavailable\r\nRetry-After: 30\r\n\r\nno\r\n\r\nno\n";
        let (_tmp, socket, served) = fpm(answer(printed));
        let got = ask(&socket, LIMIT).unwrap();
        assert_eq!(got.status, 503);
        assert_eq!(got.body, b"no\r\n\r\nno\n");
        let request = served.join().unwrap();
        let has = |bytes: &[u8]| request.windows(bytes.len()).any(|part| part == bytes);
        assert_eq!(
            request[..16],
            [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        );
        assert!(has(
            b"\x0f\x22SCRIPT_FILENAME/var/www/html/a.test/wp-config.php"
        ));
        assert!(has(b"\x0d\x14DOCUMENT_ROOT/var/www/html/a.test"));
        assert!(has(b"\x09\x06HTTP_HOSTa.test") && has(b"\x0e\x03REQUEST_METHODGET"));
    }

    #[test]
    fn long_values_have_a_length_of_four_bytes() {
        assert_eq!(param("A", &"b".repeat(127))[..3], [1, 127, b'A']);
        assert_eq!(param("A", &"b".repeat(300))[..6], [1, 0x80, 0, 1, 44, b'A']);
    }

    /// PHP leaves the status out if it is 200; an endless page is cut.
    #[test]
    fn a_page_is_cut_and_has_status_200() {
        let page = format!("Content-type: text/html\r\n\r\n{}", "x".repeat(40_000));
        let endless = record(Record::Stdout, page.as_bytes()).repeat(3);
        let (_tmp, socket, _) = fpm(endless);
        let got = ask(&socket, LIMIT).unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(
            got.body.len(),
            MAX_ANSWER - "Content-type: text/html\r\n\r\n".len()
        );
    }

    #[test]
    fn every_kind_of_silence_has_its_error() {
        let tmp = TempDir::new().unwrap();
        let socket = tmp.path().join("fpm.sock");
        assert_eq!(ask(&socket, LIMIT), Err(FpmError::NotRunning));
        drop(UnixListener::bind(&socket).unwrap());
        assert_eq!(ask(&socket, LIMIT), Err(FpmError::NotRunning));

        for (sent, says) in [
            (Vec::new(), "failed to fill whole buffer"),
            (vec![1, 6, 0, 1, 0, 9, 0, 0, b'x'], "failed to fill"),
            (answer("no headers"), "it is not one of PHP"),
            (answer("Status: x\r\n\r\n"), "it is not one of PHP"),
        ] {
            let (_tmp, socket, _) = fpm(sent);
            let error = ask(&socket, LIMIT).unwrap_err().to_string();
            assert!(error.starts_with("gave no answer: "), "{error}");
            assert!(error.contains(says), "{error}");
        }

        let short = Duration::from_millis(100);
        let listener = UnixListener::bind(tmp.path().join("silent")).unwrap();
        assert_eq!(
            ask(&tmp.path().join("silent"), short),
            Err(FpmError::TimedOut(short))
        );
        drop(listener);
    }

    /// The limit of the socket can be over before that of the caller, who must not be
    /// told anything else then.
    #[test]
    fn a_limit_of_the_socket_is_a_timeout() {
        let tmp = TempDir::new().unwrap();
        let socket = tmp.path().join("silent");
        let _listener = UnixListener::bind(&socket).unwrap();
        let short = Duration::from_millis(20);
        let result = exchange(&socket, b"x", short);
        assert_eq!(result, Err(FpmError::TimedOut(short)));
    }

    /// `connect(2)` itself waits, without any limit of its own.
    #[test]
    fn a_full_backlog_does_not_hang() {
        let backlog = FullBacklog::new();
        let short = Duration::from_millis(100);
        assert_eq!(ask(&backlog.path(), short), Err(FpmError::TimedOut(short)));
    }
}
