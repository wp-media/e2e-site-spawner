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
//! - Spawn window: between spawning the child and [`Forwarding::track`] the
//!   group id is not known yet. The spawning thread blocks the forwarded
//!   signals for that window ([`SpawnWindow`]; the child gets the prior mask
//!   back before exec), so a signal aimed at it stays pending and is handled
//!   once the group is tracked. A handler running meanwhile on another
//!   thread (the pipe threads of an earlier run, test harness threads) waits
//!   until the window closes, then reads the group id again
//!   ([`tracked_pgid`]). The pipe threads of a run are started after the
//!   window, unblocked: any thread may run the handler.
//! - [`reset_sigchld`]: an inherited ignored `SIGCHLD` would make the kernel
//!   reap children by itself (no zombie keeps the group id reserved, and
//!   every `wait` fails); e2sp resets it at start.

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

/// Open [`SpawnWindow`]s: a handler that finds no tracked group waits while
/// this is non-zero.
static SPAWNING: AtomicUsize = AtomicUsize::new(0);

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
    let pgid = tracked_pgid();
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

/// The forwarded signals blocked in the spawning thread from spawn to
/// [`Forwarding::track`] (see the module docs). Create it after the
/// [`Forwarding`] guard, so it is dropped (unblocking) first.
pub(super) struct SpawnWindow {
    /// The thread's mask before blocking; `None` if blocking failed (then
    /// the window is not announced either: a handler on this thread must
    /// never wait for it).
    prior: Option<libc::sigset_t>,
}

impl SpawnWindow {
    /// Blocks [`FORWARDED`] in the calling thread and announces the window.
    pub(super) fn open() -> Self {
        // SAFETY: all-zero `sigset_t` is valid; both sets are exclusively
        // borrowed for the calls.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        let mut prior: libc::sigset_t = unsafe { std::mem::zeroed() };
        let blocked = unsafe {
            libc::sigemptyset(&mut set);
            for sig in FORWARDED {
                libc::sigaddset(&mut set, sig);
            }
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut prior) == 0
        };
        if !blocked {
            return Self { prior: None };
        }
        SPAWNING.fetch_add(1, Ordering::SeqCst);
        Self { prior: Some(prior) }
    }

    /// The mask the child must get back before exec (`None`: leave it).
    pub(super) fn child_mask(&self) -> Option<libc::sigset_t> {
        self.prior
    }
}

impl Drop for SpawnWindow {
    /// Closes the window, then restores the thread's mask: a signal that
    /// arrived meanwhile is handled now, with the group tracked.
    fn drop(&mut self) {
        if let Some(prior) = self.prior {
            SPAWNING.fetch_sub(1, Ordering::SeqCst);
            // SAFETY: restores the mask read by `pthread_sigmask` in `open`.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &prior, std::ptr::null_mut());
            }
        }
    }
}

/// Sets `SIGCHLD` back to its default if e2sp inherited it ignored.
///
/// Ignored, the kernel reaps children by itself: `wait` fails with `ECHILD`
/// for every command e2sp runs and the group id of a bounded run is freed
/// while still tracked. The default disposition (discard the signal, keep
/// zombies until reaped) is what every child of e2sp expects too; a custom
/// handler (none in e2sp) is left alone.
pub fn reset_sigchld() {
    // SAFETY: all-zero `sigaction` is valid; a null `act` only queries.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut old) } != 0 {
        return;
    }
    if old.sa_sigaction == libc::SIG_IGN {
        // SAFETY: async-signal-safe and thread-safe disposition change.
        unsafe {
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        }
    }
}

/// The group the handler must kill: [`ACTIVE_PGID`], waiting while a
/// [`SpawnWindow`] is open on another thread (the spawning thread blocks the
/// signals, so it is never the caller). Async-signal-safe (atomics only).
///
/// The group id is read again **after** the window is seen closed: tracking
/// happens before the window closes, so a value read before could be stale
/// (`0`) although the group is tracked by now.
fn tracked_pgid() -> i32 {
    loop {
        let pgid = ACTIVE_PGID.load(Ordering::SeqCst);
        if pgid != 0 {
            return pgid;
        }
        if SPAWNING.load(Ordering::SeqCst) == 0 {
            return ACTIVE_PGID.load(Ordering::SeqCst);
        }
        std::hint::spin_loop();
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
    fn tracked_pgid_waits_for_an_open_window_then_rereads() {
        // A pid no test child can have (pids are positive and < 2^22).
        let fake = i32::MAX - 11;
        SPAWNING.fetch_add(1, Ordering::SeqCst);
        let waiter = std::thread::spawn(tracked_pgid);
        std::thread::sleep(std::time::Duration::from_millis(50));
        // Track, then close the window, in the order `run` uses.
        let tracked = ACTIVE_PGID
            .compare_exchange(0, fake, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        SPAWNING.fetch_sub(1, Ordering::SeqCst);
        let seen = waiter.join().expect("waiter");
        if tracked {
            release_pid(fake);
        }
        // Another test's run may have been tracked meanwhile; either way the
        // handler never ends the wait with "no group" while one is tracked.
        assert_ne!(seen, 0);
    }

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
