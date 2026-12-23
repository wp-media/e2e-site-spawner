//! For a command that finds nothing to change on the disk: the running nginx may
//! still use an older configuration, e.g. after a run that was killed before its
//! reload, or whose reload failed. Such a command reloads nginx before it says
//! that all is as wanted.

use crate::cli::outcome::ErrorCode;
use crate::cli::recovery::RELOAD_NGINX;
use crate::nginx::ReloadError;
use crate::nginx::config::ConfigCheckError;
use crate::utils::term::err;

/// nginx may not run what is on the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotCaughtUp {
    /// `nginx_config_failed` or `nginx_reload_failed`.
    pub code: ErrorCode,
    /// The text for the document, with nginx's output; already printed.
    pub text: String,
    /// The commands that finish the job; none if a person must repair the
    /// configuration first.
    pub recovery: Vec<String>,
}

/// Has nginx load the configuration as it is. Prints nothing if that works.
///
/// The check before the reload is needed even right after another one: only it
/// notices some faults, and acme.sh may have been asked for minutes since.
///
/// # Arguments
///
/// * `problem` - What it means if that fails, as a sentence.
/// * `check`, `reload` - Run `nginx -t` and `nginx -s reload`; the latter prints
///   nginx's output if it fails.
///
/// # Errors
///
/// [`NotCaughtUp`], printed.
pub fn catch_up(
    problem: &str,
    (check, reload): (
        impl FnOnce() -> Result<(), ConfigCheckError>,
        impl FnOnce() -> Result<(), ReloadError>,
    ),
) -> Result<(), NotCaughtUp> {
    if let Err(e) = check() {
        let text = text(problem, &e.to_string());
        err!("{text}");
        return Err(NotCaughtUp {
            code: ErrorCode::NginxConfigFailed,
            text,
            recovery: Vec::new(),
        });
    }
    reload().map_err(|e| {
        // nginx's own output is already printed.
        err!("{}", text(problem, &e.to_string()));
        NotCaughtUp {
            code: ErrorCode::NginxReloadFailed,
            text: text(problem, &e.with_output()),
            recovery: vec![RELOAD_NGINX.to_string()],
        }
    })
}

/// The message (pure).
///
/// # Arguments
///
/// * `problem` - See [`catch_up`].
/// * `cause` - Why nginx was not reloaded.
pub(super) fn text(problem: &str, cause: &str) -> String {
    format!(
        "✗ {problem}\nNginx error: \n{cause}\n  \
         Fix the cause, then run: sudo nginx -t && sudo systemctl reload nginx"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_needs_the_check_and_the_reload() {
        assert_eq!(catch_up("x", (|| Ok(()), || Ok(()))), Ok(()));
    }

    #[test]
    fn a_failed_check_prevents_the_reload() {
        for error in [ConfigCheckError::Invalid, ConfigCheckError::NotChecked] {
            let check = || Err(error("why".into()));
            let failed = catch_up("Bad.", (check, || panic!("reloaded"))).unwrap_err();
            assert_eq!(failed.code, ErrorCode::NginxConfigFailed);
            assert_eq!(failed.recovery, [""; 0]);
            assert_eq!(
                failed.text,
                "✗ Bad.\nNginx error: \nwhy\n  \
                 Fix the cause, then run: sudo nginx -t && sudo systemctl reload nginx"
            );
        }
    }

    #[test]
    fn a_failed_reload_can_be_repeated_and_has_the_output() {
        let reload = || {
            Err(ReloadError::Refused {
                message: "status 1".into(),
                output: "\n    | why".into(),
            })
        };
        let failed = catch_up("Bad.", (|| Ok(()), reload)).unwrap_err();
        assert_eq!(failed.code, ErrorCode::NginxReloadFailed);
        assert_eq!(failed.recovery, [RELOAD_NGINX]);
        assert!(
            failed.text.contains("\nstatus 1\n    | why\n"),
            "{failed:?}"
        );
    }
}
