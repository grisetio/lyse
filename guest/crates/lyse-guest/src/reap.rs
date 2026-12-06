//! Child exit collection.
//!
//! Two modes, chosen once per process:
//!
//! - **Direct** (default): the supervisor polls `waitpid(pid, WNOHANG)` for
//!   each worker it started. Nothing else in the process is touched, so this
//!   is the mode for tests and for a non-init run that is not a subreaper.
//! - **Global reaper**: as PID 1, or as a Linux child subreaper, orphaned
//!   grandchildren are re-parented to `lyse-guest` and must be reaped too. A
//!   background thread owns `waitpid(-1, ...)`. It hands the status of each
//!   registered worker to the waiting supervisor and silently reaps every
//!   other child, so no zombie accumulates. Workers are registered under the
//!   same lock that is held while spawning, so the reaper can never collect a
//!   worker before it is registered.
//!
//! In both modes `std::process::Child::wait` is never called: the raw wait
//! status comes from here.

use std::collections::{HashMap, HashSet};
use std::io;
use std::process::{Child, Command};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// How a worker ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Normal exit with this status.
    Code(i32),
    /// Killed by this signal.
    Signal(i32),
}

impl Exit {
    /// Decode a raw `waitpid` status.
    pub fn from_raw(status: libc::c_int) -> Exit {
        if libc::WIFEXITED(status) {
            Exit::Code(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Exit::Signal(libc::WTERMSIG(status))
        } else {
            // Stopped or continued: not reported because WUNTRACED is unset.
            Exit::Signal(0)
        }
    }

    /// `true` for exit status 0.
    pub fn success(self) -> bool {
        self == Exit::Code(0)
    }
}

#[derive(Default)]
struct State {
    watched: HashSet<i32>,
    exited: HashMap<i32, libc::c_int>,
}

struct Reaper {
    state: Mutex<State>,
    /// Signalled when a watched child exits.
    exited: Condvar,
    /// Signalled when a child is spawned, to wake an idle reaper.
    spawned: Condvar,
}

static REAPER: OnceLock<Arc<Reaper>> = OnceLock::new();

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Start the global reaper thread. Idempotent. Call before spawning any
/// child that should be reaped this way.
pub fn start_global_reaper() {
    let mut started = false;
    let reaper = REAPER.get_or_init(|| {
        started = true;
        Arc::new(Reaper {
            state: Mutex::new(State::default()),
            exited: Condvar::new(),
            spawned: Condvar::new(),
        })
    });
    if started {
        let r = Arc::clone(reaper);
        std::thread::Builder::new()
            .name("lyse-reaper".into())
            .spawn(move || reaper_loop(&r))
            .expect("spawn reaper thread");
    }
}

/// `true` when the global reaper owns `waitpid(-1)`.
pub fn global_reaper_active() -> bool {
    REAPER.get().is_some()
}

fn reaper_loop(r: &Reaper) -> ! {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid out-pointer for the call's duration.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid > 0 {
            let mut st = lock(&r.state);
            if st.watched.remove(&pid) {
                st.exited.insert(pid, status);
                r.exited.notify_all();
            }
            continue;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => {}
            _ => {
                // ECHILD: no children. Sleep until a spawn, or briefly, to also
                // catch children that `std` or libc start outside `spawn`.
                let st = lock(&r.state);
                let _ = r
                    .spawned
                    .wait_timeout(st, Duration::from_millis(100))
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
    }
}

/// Spawn a child whose exit status will be collected by [`wait_until`].
pub fn spawn(cmd: &mut Command) -> io::Result<Child> {
    match REAPER.get() {
        None => cmd.spawn(),
        Some(r) => {
            let mut st = lock(&r.state);
            let child = cmd.spawn()?;
            st.watched.insert(child.id() as i32);
            r.spawned.notify_all();
            Ok(child)
        }
    }
}

/// Wait for a child started with [`spawn`] to exit, until `deadline`.
/// Returns `None` on timeout; the child is then still running or unreaped.
pub fn wait_until(pid: i32, deadline: Instant) -> Option<Exit> {
    match REAPER.get() {
        Some(r) => {
            let mut st = lock(&r.state);
            loop {
                if let Some(s) = st.exited.remove(&pid) {
                    return Some(Exit::from_raw(s));
                }
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                st = r
                    .exited
                    .wait_timeout(st, deadline - now)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
        }
        None => {
            let mut pause = Duration::from_millis(1);
            loop {
                let mut status: libc::c_int = 0;
                // SAFETY: `status` is a valid out-pointer for the call's duration.
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == pid {
                    return Some(Exit::from_raw(status));
                }
                if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    // ECHILD: someone else reaped it. Report it as killed.
                    return Some(Exit::Signal(libc::SIGKILL));
                }
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                std::thread::sleep(pause.min(deadline - now));
                pause = (pause * 2).min(Duration::from_millis(10));
            }
        }
    }
}

/// Forget a child that was killed and will not be waited for again. In
/// global mode the reaper still collects it; this drops its record.
pub fn forget(pid: i32) {
    if let Some(r) = REAPER.get() {
        let mut st = lock(&r.state);
        st.watched.remove(&pid);
        st.exited.remove(&pid);
    }
}

/// Send `SIGKILL` to a worker's process group and to the worker itself.
pub fn kill_tree(pid: i32) {
    if pid <= 1 {
        return;
    }
    // SAFETY: plain syscalls on integer arguments. `pid > 1`, so `-pid` names
    // a single process group and never every process (`-1`).
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
        libc::kill(pid, libc::SIGKILL);
    }
}

/// Kill a worker and reap it, waiting at most `grace`.
pub fn kill_and_reap(pid: i32, grace: Duration) {
    kill_tree(pid);
    if wait_until(pid, Instant::now() + grace).is_none() {
        forget(pid);
    }
}

#[cfg(test)]
#[allow(
    clippy::zombie_processes,
    reason = "children are reaped through wait_until, not Child::wait"
)]
mod tests {
    use super::*;

    #[test]
    fn exit_decoding() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "exit 7"]);
        let child = spawn(&mut cmd).unwrap();
        let e = wait_until(child.id() as i32, Instant::now() + Duration::from_secs(10));
        assert_eq!(e, Some(Exit::Code(7)));

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "kill -9 $$"]);
        let child = spawn(&mut cmd).unwrap();
        let e = wait_until(child.id() as i32, Instant::now() + Duration::from_secs(10));
        assert_eq!(e, Some(Exit::Signal(9)));
    }

    #[test]
    fn wait_times_out_then_kill_reaps() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30"]);
        let child = spawn(&mut cmd).unwrap();
        let pid = child.id() as i32;
        let t = Instant::now();
        assert_eq!(wait_until(pid, t + Duration::from_millis(50)), None);
        kill_tree(pid);
        let e = wait_until(pid, Instant::now() + Duration::from_secs(10));
        assert_eq!(e, Some(Exit::Signal(libc::SIGKILL)));
        assert!(t.elapsed() < Duration::from_secs(10));
    }
}
