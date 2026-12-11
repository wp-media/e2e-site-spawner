//! Kills the active bounded run's process group when e2sp gets a fatal
//! terminal signal (`SIGINT`, `SIGTERM`, `SIGHUP`), then lets e2sp die of
//! that signal as it would have anyway.
//!
//! Why: the child leads its own process group, so Ctrl-C (and a hangup)
//! reaches only e2sp. The parent-death `SIGTERM` stops the direct child
//! only; a shell script such as acme.sh dies of it and leaves its foreground
//! child (e.g. a `curl` without a time limit) running. The handler kills the
//! whole group with `SIGKILL` first.
//!
//! - Only signals whose prior disposition is the default are taken over: one
//!   ignored at start (e.g. `SIGHUP` under `nohup`) stays ignored, and a
//!   custom handler (e2sp installs none) is left alone.
//! - The dispositions are installed for the run and restored after it
//!   (reference-counted, so overlapping runs, which only tests make, are
//!   safe). One group is tracked at a time: e2sp runs commands one after the
//!   other on its main thread; a run started while another is tracked is
//!   not forwarded (it still has the parent-death signal).
//! - The group id is cleared before the child is reaped (see [`release`]):
//!   until then the unreaped child keeps its pid, and so the group id,
//!   reserved, so the handler can never signal a reused id.
//! - A signal in the instant between spawning and [`Forwarding::track`]
//!   only gets the parent-death behaviour.

use std::process::Child;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// Signals that end e2sp by default and are forwarded to the run's group.
pub(super) const FORWARDED: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Process group of the tracked run, `0` when none. Read by the handler.
static ACTIVE_PGID: AtomicI32 = AtomicI32::new(0);

/// Handlers currently between reading [`ACTIVE_PGID`] and finishing their
/// `killpg` (see [`release`]).
static IN_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Handler installation shared by overlapping runs.
struct Installed {
    /// Live [`Forwarding`] guards.
    users: usize,
    /// Signals taken over, with the disposition to restore.
    saved: Vec<(libc::c_int, libc::sigaction)>,
}

/// Guarded by a mutex; never touched from the handler.
static INSTALLED: Mutex<Installed> = Mutex::new(Installed {
    users: 0,
    saved: Vec::new(),
});

/// Installs the forwarding handlers for one run; dropping it releases the
/// tracked group (if still tracked) and restores the dispositions once the
/// last guard is gone.
pub(super) struct Forwarding {
    /// Pid (= group id) this guard tracks, if any.
    tracked: Option<i32>,
}

impl Forwarding {
    /// Takes over every [`FORWARDED`] signal still at its default
    /// disposition (first guard only; later ones share it).
    pub(super) fn install() -> Self {
        let mut state = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
        if state.users == 0 {
            state.saved = FORWARDED.iter().filter_map(|&sig| take_over(sig)).collect();
        }
        state.users += 1;
        Self { tracked: None }
    }

    /// Makes `child`'s group the one the handler kills, unless another run
    /// is already tracked (see the module docs).
    pub(super) fn track(&mut self, child: &Child) {
        let Ok(pid) = i32::try_from(child.id()) else {
            return;
        };
        if ACTIVE_PGID
            .compare_exchange(0, pid, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.tracked = Some(pid);
        }
    }
}

impl Drop for Forwarding {
    /// Releases the tracked group, then restores the saved dispositions if
    /// this was the last guard.
    fn drop(&mut self) {
        if let Some(pid) = self.tracked {
            release_pid(pid);
        }
        let mut state = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
        state.users = state.users.saturating_sub(1);
        if state.users == 0 {
            for (sig, old) in state.saved.drain(..) {
                // SAFETY: restores a disposition previously read by
                // `sigaction`; a null `oldact` is allowed.
                unsafe {
                    libc::sigaction(sig, &old, std::ptr::null_mut());
                }
            }
        }
    }
}

/// Installs [`kill_group_then_die`] for `sig` if its current disposition is
/// the default.
///
/// # Returns
///
/// The prior disposition to restore, or `None` when `sig` was left as is
/// (ignored, custom handler, or the query/installation failed).
fn take_over(sig: libc::c_int) -> Option<(libc::c_int, libc::sigaction)> {
    // SAFETY: `sigaction` is plain data for which all-zero bytes are valid;
    // a null `act` only queries the disposition into `old`.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) } != 0 {
        return None;
    }
    if old.sa_sigaction != libc::SIG_DFL {
        return None;
    }
    // SAFETY: as above; the handler only makes async-signal-safe calls.
    let mut new: libc::sigaction = unsafe { std::mem::zeroed() };
    new.sa_sigaction = kill_group_then_die as extern "C" fn(libc::c_int) as libc::sighandler_t;
    new.sa_flags = libc::SA_RESTART;
    // SAFETY: `new.sa_mask` is a valid, exclusively borrowed `sigset_t`.
    unsafe { libc::sigemptyset(&mut new.sa_mask) };
    // SAFETY: installs a fully initialised action; `old` stays untouched.
    if unsafe { libc::sigaction(sig, &new, std::ptr::null_mut()) } != 0 {
        return None;
    }
    Some((sig, old))
}

/// The handler: `SIGKILL`s the tracked group (if any), restores the default
/// disposition and re-raises `sig`, so e2sp dies of it (exit status
/// "killed by signal", as without the handler).
///
/// Async-signal-safe: lock-free atomics, `killpg`, `signal`, `raise`; no
/// allocation, lock or output. `sig` stays blocked while the handler runs,
/// so the re-raised signal is delivered (and kills e2sp) on return.
extern "C" fn kill_group_then_die(sig: libc::c_int) {
    IN_HANDLER.fetch_add(1, Ordering::SeqCst);
    let pgid = ACTIVE_PGID.load(Ordering::SeqCst);
    if pgid > 0 {
        // SAFETY: async-signal-safe syscall; `pgid` is an unreaped child's
        // group (see `release`).
        unsafe {
            libc::killpg(pgid, libc::SIGKILL);
        }
    }
    IN_HANDLER.fetch_sub(1, Ordering::SeqCst);
    // SAFETY: both are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Stops tracking `child`'s group; call it **before** reaping `child`.
pub(super) fn release(child: &Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        release_pid(pid);
    }
}

/// Clears [`ACTIVE_PGID`] if it holds `pid`, then waits until no handler is
/// between reading it and its `killpg` (a handler on another thread), so no
/// signal can follow the reap and hit a reused group id.
fn release_pid(pid: i32) {
    let _ = ACTIVE_PGID.compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
    while IN_HANDLER.load(Ordering::SeqCst) != 0 {
        std::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_clears_only_its_own_pid() {
        // A pid no test child can have (pids are positive and < 2^22).
        let pid = i32::MAX - 7;
        if ACTIVE_PGID
            .compare_exchange(0, pid, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return; // Another test's run is tracked: nothing to check safely.
        }
        release_pid(pid - 1);
        assert_eq!(ACTIVE_PGID.load(Ordering::SeqCst), pid);
        release_pid(pid);
        assert_ne!(ACTIVE_PGID.load(Ordering::SeqCst), pid);
    }
}
