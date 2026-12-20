use std::collections::{HashMap, HashSet};
use std::io;
use std::process::{Child, Command};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    pub fn from_raw(status: libc::c_int) -> Exit {
        if libc::WIFEXITED(status) {
            Exit::Code(libc::WEXITSTATUS(status))
        } else if libc::WIFSIGNALED(status) {
            Exit::Signal(libc::WTERMSIG(status))
        } else {
            Exit::Signal(0)
        }
    }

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
    exited: Condvar,
    spawned: Condvar,
}

static REAPER: OnceLock<Arc<Reaper>> = OnceLock::new();

fn lock(m: &Mutex<State>) -> MutexGuard<'_, State> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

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

pub fn global_reaper_active() -> bool {
    REAPER.get().is_some()
}

fn reaper_loop(r: &Reaper) -> ! {
    loop {
        let mut status: libc::c_int = 0;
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
                let st = lock(&r.state);
                let _ = r
                    .spawned
                    .wait_timeout(st, Duration::from_millis(100))
                    .unwrap_or_else(|p| p.into_inner());
            }
        }
    }
}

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
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == pid {
                    return Some(Exit::from_raw(status));
                }
                if r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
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

pub fn forget(pid: i32) {
    if let Some(r) = REAPER.get() {
        let mut st = lock(&r.state);
        st.watched.remove(&pid);
        st.exited.remove(&pid);
    }
}

pub fn kill_tree(pid: i32) {
    if pid <= 1 {
        return;
    }
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
        libc::kill(pid, libc::SIGKILL);
    }
}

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
