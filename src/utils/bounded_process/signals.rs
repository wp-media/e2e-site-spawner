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
//!   once the group is tracked. A handler on another thread (pipe threads
//!   of an earlier run, a thread abandoned in a MySQL `connect()`
//!   (`utils::db`), test harness threads; a run's own pipe threads start
//!   after the window, unblocked) must never wait for the window: its thread
//!   may hold a lock the spawn needs (a malloc arena lock, which `fork`
//!   takes), a deadlock only `SIGKILL` ended. It hands the signal over
//!   instead ([`Shared::on_signal`]); the closing window kills the group and
//!   dies of it ([`SpawnWindow`]'s `Drop`).
//! - Hand-over protocol ([`Shared`]; all atomics `SeqCst`, so one total
//!   order). Closer, on the spawning thread: C1 track the group, C2
//!   `windows -= 1`, C3 `pending.swap(0)`; non-zero: kill the group, die
//!   of it. Handler: H1 a group is tracked → kill it, die. H2 no window
//!   open → kill the group read again (a window may have tracked one since
//!   H1), die. H3 `pending: 0 → sig` (another signal already pending:
//!   return, its owner ensures the death). H4 a window still open → return:
//!   its C2 follows H4, so its C3 follows H3 and clears the signal, unless
//!   an earlier C3 or a take-back already did. None → take `pending` back:
//!   done → kill the group read again (tracked at C1), die; failed → a
//!   closer took it, return. Whoever clears a non-zero
//!   `pending` dies and H4 makes sure someone clears it, so a handed-over
//!   signal always ends e2sp. Cases: before the window (H2; a child forked
//!   meanwhile still gets the parent-death signal); inside it (H3, H4 →
//!   C3); as it closes (H4 take-back); after tracking (H1); several signals
//!   (the first handed over wins); on the spawning thread once unblocked
//!   (H1, or H2 after a failed spawn). No step waits; the only wait,
//!   [`Shared::release`] for a kill in progress, is in normal context and
//!   bounded.
//! - [`reset_sigchld`]: an inherited ignored `SIGCHLD` would make the kernel
//!   reap children by itself (no zombie keeps the group id reserved, and
//!   every `wait` fails); e2sp resets it at start.

use std::process::Child;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// Signals that end e2sp by default and are forwarded to the run's group.
pub(super) const FORWARDED: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// State shared by the handler and normal code: lock-free atomics only, all
/// `SeqCst` (see the hand-over protocol in the module docs).
struct Shared {
    /// Process group of the tracked run, `0` when none.
    active: AtomicI32,
    /// Callers of [`Shared::kill_tracked`] between reading `active` and
    /// finishing their kill (see [`Shared::release`]).
    killing: AtomicUsize,
    /// Open [`SpawnWindow`]s.
    windows: AtomicUsize,
    /// Signal handed over to the next closing window, `0` when none.
    pending: AtomicI32,
}

/// What the handler does after [`Shared::on_signal`].
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// The tracked group (if any) was killed: die of the signal now.
    Die,
    /// Handed over to an open window, which dies of it: just return.
    HandedOver,
}

/// Outcome of [`Shared::offer`].
#[derive(Debug, PartialEq, Eq)]
enum Offer {
    /// A group is tracked or no window is open: handle the signal here.
    Declined,
    /// This signal is now pending: check that a closer will see it
    /// ([`Shared::offer_stands`]).
    Made,
    /// Another signal is pending already: its owner ensures e2sp dies.
    AlreadyPending,
}

impl Shared {
    /// No run tracked, no window, nothing pending.
    const fn new() -> Self {
        Self {
            active: AtomicI32::new(0),
            killing: AtomicUsize::new(0),
            windows: AtomicUsize::new(0),
            pending: AtomicI32::new(0),
        }
    }

    /// Makes `pid` the tracked group unless one is tracked already.
    ///
    /// # Returns
    ///
    /// Whether `pid` is now tracked.
    fn track(&self, pid: i32) -> bool {
        self.active
            .compare_exchange(0, pid, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Stops tracking `pid` (if tracked), then waits until no
    /// [`Shared::kill_tracked`] is between reading it and its kill, so no
    /// signal can follow the reap and hit a reused group id. Bounded: that
    /// section never blocks (atomics and one `killpg`).
    fn release(&self, pid: i32) {
        let _ = self
            .active
            .compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst);
        while self.killing.load(Ordering::SeqCst) != 0 {
            std::hint::spin_loop();
        }
    }

    /// Announces an open window.
    fn open_window(&self) {
        self.windows.fetch_add(1, Ordering::SeqCst);
    }

    /// Closes a window (steps C2, C3), after its run was tracked (C1).
    ///
    /// # Returns
    ///
    /// The handed-over signal e2sp must now die of, if any.
    fn close_window(&self) -> Option<libc::c_int> {
        self.close_window_with(|| ())
    }

    /// [`Shared::close_window`], running `between` after C2 and before C3
    /// (tests interleave a handler there).
    ///
    /// The order is load-bearing: C3 before C2 would let a handler offer its
    /// signal after the swap yet still see this window open (H4) and
    /// return, so nobody would clear it and e2sp would survive the signal.
    fn close_window_with(&self, between: impl FnOnce()) -> Option<libc::c_int> {
        self.windows.fetch_sub(1, Ordering::SeqCst);
        between();
        match self.pending.swap(0, Ordering::SeqCst) {
            0 => None,
            sig => Some(sig),
        }
    }

    /// The handler's decision for `sig`: hands it over to an open window, or
    /// calls `kill` with the tracked group (if any; read after the window
    /// check) and returns [`Verdict::Die`]. Never waits.
    fn on_signal(&self, sig: libc::c_int, kill: impl FnOnce(i32)) -> Verdict {
        let handed_over = match self.offer(sig) {
            Offer::Declined => false,
            Offer::Made => self.offer_stands(sig),
            Offer::AlreadyPending => true,
        };
        if handed_over {
            return Verdict::HandedOver;
        }
        self.kill_tracked(kill);
        Verdict::Die
    }

    /// Steps H1–H3: makes `sig` pending if no group is tracked while a
    /// window is open.
    fn offer(&self, sig: libc::c_int) -> Offer {
        if self.active.load(Ordering::SeqCst) != 0 || self.windows.load(Ordering::SeqCst) == 0 {
            return Offer::Declined;
        }
        match self
            .pending
            .compare_exchange(0, sig, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) => Offer::Made,
            Err(_) => Offer::AlreadyPending,
        }
    }

    /// Step H4, after [`Offer::Made`]: whether a closer takes `sig` (a
    /// window is still open, or one took it already). If every window closed
    /// without taking it, takes it back: the caller must handle it.
    fn offer_stands(&self, sig: libc::c_int) -> bool {
        if self.windows.load(Ordering::SeqCst) != 0 {
            return true;
        }
        self.pending
            .compare_exchange(sig, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
    }

    /// Calls `kill` with the tracked group, if any, marked as killing for
    /// [`Shared::release`].
    fn kill_tracked(&self, kill: impl FnOnce(i32)) {
        self.killing.fetch_add(1, Ordering::SeqCst);
        let pgid = self.active.load(Ordering::SeqCst);
        if pgid > 0 {
            kill(pgid);
        }
        self.killing.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The process-wide [`Shared`] state.
static SHARED: Shared = Shared::new();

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
        if SHARED.track(pid) {
            self.tracked = Some(pid);
        }
    }
}

impl Drop for Forwarding {
    /// Releases the tracked group, then restores the saved dispositions if
    /// this was the last guard.
    fn drop(&mut self) {
        if let Some(pid) = self.tracked {
            SHARED.release(pid);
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
/// "killed by signal", as without the handler); or hands `sig` over to an
/// open [`SpawnWindow`] and returns (see the module docs).
///
/// Async-signal-safe and wait-free: lock-free atomics, `killpg`, `signal`,
/// `raise`; no allocation, lock, output or waiting. `sig` stays blocked
/// while the handler runs, so the re-raised signal is delivered (and kills
/// e2sp) on return.
extern "C" fn kill_group_then_die(sig: libc::c_int) {
    if SHARED.on_signal(sig, sigkill_group) == Verdict::HandedOver {
        return;
    }
    // SAFETY: both are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// `SIGKILL`s process group `pgid` (async-signal-safe; errors ignored: the
/// group may hold only an unreaped zombie).
fn sigkill_group(pgid: i32) {
    // SAFETY: async-signal-safe syscall; `pgid` is an unreaped child's group
    // (see `Shared::release`).
    unsafe {
        libc::killpg(pgid, libc::SIGKILL);
    }
}

/// Kills the tracked group (if any), then makes e2sp die of `sig`, a signal
/// handed over to the spawn window just closed on this thread: default
/// disposition, `sig` unblocked (the caller's mask may block it), raised.
///
/// `_exit(128 + sig)`, the shell's code for it, only if `raise` returned,
/// which a default fatal disposition never allows.
fn die_of_handed_over(sig: libc::c_int) -> ! {
    SHARED.kill_tracked(sigkill_group);
    // SAFETY: plain signal-state calls on valid, exclusively borrowed sets;
    // `_exit` ends the process without running any more Rust code.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, sig);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(sig);
        libc::_exit(128 + sig)
    }
}

/// The forwarded signals blocked in the spawning thread from spawn to
/// [`Forwarding::track`] (see the module docs). Create it after the
/// [`Forwarding`] guard, so it is dropped (unblocking) first.
pub(super) struct SpawnWindow {
    /// The thread's mask before blocking; `None` if blocking failed (then
    /// the window is not announced either: no signal is handed over to it).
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
        SHARED.open_window();
        Self { prior: Some(prior) }
    }

    /// The mask the child must get back before exec (`None`: leave it).
    pub(super) fn child_mask(&self) -> Option<libc::sigset_t> {
        self.prior
    }
}

impl Drop for SpawnWindow {
    /// Closes the window (after tracking, or after a failed spawn) and
    /// restores the thread's mask: a signal aimed at this thread meanwhile
    /// is handled now, with the group tracked. If a handler on another
    /// thread handed a signal over, kills the group and dies of it instead
    /// of returning.
    fn drop(&mut self) {
        let Some(prior) = self.prior else {
            return;
        };
        let handed_over = SHARED.close_window();
        // SAFETY: restores the mask read by `pthread_sigmask` in `open`.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &prior, std::ptr::null_mut());
        }
        if let Some(sig) = handed_over {
            die_of_handed_over(sig);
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

/// Whether a signal was handed over and awaits a closing window (for the
/// helper-process tests in the parent module).
#[cfg(test)]
pub(super) fn signal_pending() -> bool {
    SHARED.pending.load(Ordering::SeqCst) != 0
}

/// Stops tracking `child`'s group; call it **before** reaping `child`.
pub(super) fn release(child: &Child) {
    if let Ok(pid) = i32::try_from(child.id()) {
        SHARED.release(pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A group id for the tests (they use their own [`Shared`]).
    const PID: i32 = 4242;

    /// Runs [`Shared::on_signal`] for `sig` on `shared`.
    ///
    /// # Returns
    ///
    /// The verdict and the group `kill` was called with, if it was.
    fn signal(shared: &Shared, sig: libc::c_int) -> (Verdict, Option<i32>) {
        let killed = Cell::new(None);
        let verdict = shared.on_signal(sig, |pgid| killed.set(Some(pgid)));
        (verdict, killed.get())
    }

    #[test]
    fn signal_without_window_or_group_dies_without_killing() {
        let shared = Shared::new();
        assert_eq!(signal(&shared, libc::SIGTERM), (Verdict::Die, None));
        assert_eq!(shared.pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn signal_after_tracking_kills_the_group_even_with_a_window_open() {
        let shared = Shared::new();
        shared.open_window();
        assert!(shared.track(PID));
        assert_eq!(signal(&shared, libc::SIGINT), (Verdict::Die, Some(PID)));
        assert_eq!(shared.close_window(), None, "nothing handed over");
    }

    #[test]
    fn signal_inside_the_window_is_handed_over_to_the_closer() {
        let shared = Shared::new();
        shared.open_window();
        assert_eq!(signal(&shared, libc::SIGTERM), (Verdict::HandedOver, None));
        assert!(shared.track(PID));
        assert_eq!(shared.close_window(), Some(libc::SIGTERM));
        assert_eq!(shared.pending.load(Ordering::SeqCst), 0, "taken");
    }

    #[test]
    fn signal_between_the_window_count_and_the_swap_is_handled_not_lost() {
        // No group (failed spawn), so only the window count decides. With C3
        // before C2 the handler would hand its signal over to a closer that
        // already swapped `pending`: nobody would die of it.
        let shared = Shared::new();
        shared.open_window();
        let mut verdict = None;
        let closed = shared.close_window_with(|| verdict = Some(signal(&shared, libc::SIGINT)));
        assert_eq!(verdict, Some((Verdict::Die, None)), "handled at once");
        assert_eq!(closed, None);
        assert_eq!(shared.pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn closing_without_a_signal_hands_nothing_over() {
        let shared = Shared::new();
        shared.open_window();
        assert_eq!(shared.close_window(), None);
        assert_eq!(shared.windows.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn first_handed_over_signal_wins() {
        let shared = Shared::new();
        shared.open_window();
        assert_eq!(signal(&shared, libc::SIGHUP).0, Verdict::HandedOver);
        assert_eq!(signal(&shared, libc::SIGTERM).0, Verdict::HandedOver);
        assert_eq!(shared.close_window(), Some(libc::SIGHUP));
    }

    #[test]
    fn offer_taken_by_a_closer_before_the_check_stands() {
        // The window closes between H3 and H4: its C3 took the signal.
        let shared = Shared::new();
        shared.open_window();
        assert_eq!(shared.offer(libc::SIGTERM), Offer::Made);
        assert!(shared.track(PID));
        assert_eq!(shared.close_window(), Some(libc::SIGTERM));
        assert!(shared.offer_stands(libc::SIGTERM));
    }

    #[test]
    fn offer_after_the_last_close_is_taken_back_and_kills_the_new_group() {
        // H1/H2 saw no group and an open window, which then tracked its group
        // and closed (C3 found nothing) before H3 stored the signal.
        let shared = Shared::new();
        shared.open_window();
        assert!(shared.track(PID));
        assert_eq!(shared.close_window(), None);
        shared.pending.store(libc::SIGTERM, Ordering::SeqCst);
        assert!(!shared.offer_stands(libc::SIGTERM), "nobody would take it");
        assert_eq!(shared.pending.load(Ordering::SeqCst), 0, "taken back");
        let killed = Cell::new(None);
        shared.kill_tracked(|pgid| killed.set(Some(pgid)));
        assert_eq!(killed.get(), Some(PID));
    }

    #[test]
    fn offer_stands_while_another_window_is_open() {
        let shared = Shared::new();
        shared.open_window();
        shared.open_window();
        assert_eq!(shared.offer(libc::SIGINT), Offer::Made);
        assert_eq!(shared.close_window(), Some(libc::SIGINT));
        assert!(shared.offer_stands(libc::SIGINT));
        assert_eq!(shared.close_window(), None);
    }

    #[test]
    fn offer_declined_without_window_or_with_a_group() {
        let shared = Shared::new();
        assert_eq!(shared.offer(libc::SIGTERM), Offer::Declined);
        shared.open_window();
        assert!(shared.track(PID));
        assert_eq!(shared.offer(libc::SIGTERM), Offer::Declined);
        assert_eq!(shared.pending.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn kill_tracked_skips_no_group_and_leaves_no_killer_behind() {
        let shared = Shared::new();
        shared.kill_tracked(|_| panic!("no group to kill"));
        assert!(shared.track(PID));
        let seen = Cell::new(0);
        shared.kill_tracked(|pgid| {
            assert_eq!(shared.killing.load(Ordering::SeqCst), 1, "marked");
            seen.set(pgid);
        });
        assert_eq!(seen.get(), PID);
        assert_eq!(shared.killing.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn track_keeps_the_first_group() {
        let shared = Shared::new();
        assert!(shared.track(PID));
        assert!(!shared.track(PID + 1));
        assert_eq!(shared.active.load(Ordering::SeqCst), PID);
    }

    #[test]
    fn release_clears_only_its_own_pid() {
        let shared = Shared::new();
        assert!(shared.track(PID));
        shared.release(PID - 1);
        assert_eq!(shared.active.load(Ordering::SeqCst), PID);
        shared.release(PID);
        assert_eq!(shared.active.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn release_waits_for_a_kill_in_progress() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let shared = Arc::new(Shared::new());
        assert!(shared.track(PID));
        let (mut releaser, mut finished_early) = (None, true);
        // No assertion inside the kill: a panic there would leave `killing`
        // raised and the releaser spinning.
        shared.kill_tracked(|_| {
            let other = Arc::clone(&shared);
            let handle = std::thread::spawn(move || other.release(PID));
            std::thread::sleep(Duration::from_millis(50));
            finished_early = handle.is_finished();
            releaser = Some(handle);
        });
        assert!(!finished_early, "release ignored the kill in progress");
        let releaser = releaser.expect("the kill ran");
        // Bounded: a releaser that never ends fails (and is left detached).
        let deadline = Instant::now() + Duration::from_secs(5);
        while !releaser.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(releaser.is_finished(), "release never ended after the kill");
        assert_eq!(shared.active.load(Ordering::SeqCst), 0);
    }
}
