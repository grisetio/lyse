//! `lyse-jail --self-test <profile>` (Linux only).
//!
//! Every check runs in a forked child so the reporting process stays
//! unfiltered. The command exits 0 iff no check fails:
//!
//! 1. Control: run every probe of [`crate::probes`] without any filter.
//! 2. Jailed: `no_new_privs`, a Landlock layer that grants read access to
//!    one temporary directory only, the profile filter in
//!    [`Mode::InProcess`], then every probe. Each must give its expected
//!    result (`EPERM` for denied syscalls).
//! 3. Landlock: inside the same child, writing into the read-only directory
//!    and opening `/` must fail with `EACCES`; `jvm-decompiler` also checks
//!    that `execve` outside the executable paths fails with `EACCES`.
//!    Skipped when the kernel does not enforce Landlock.
//! 4. `KILL_PROCESS`: with `--kill-on-violation` semantics, `socket()`
//!    kills the child with `SIGSYS`. On x86_64, an x32-ABI syscall also
//!    kills the child.
//! 5. `strict-rust` only: the exec gate end to end. A child installs the
//!    gate, this process supervises it, the child's first `execve` (of
//!    this binary in `--self-test-gate` mode) is let through, and that
//!    image's own `execve` and `execveat` must fail with `EPERM`. If the
//!    binary is statically linked, the full launcher path also runs with
//!    `--self-test-probe`.

use crate::arch::Arch;
use crate::bpf::SockFilter;
use crate::config::{FsRules, LandlockMode, Limits, RunConfig};
use crate::linux::{
    self, FsPolicy, SECCOMP_FILTER_FLAG_NEW_LISTENER, apply_landlock, apply_rlimits, exit_code,
    install_filter, recv_fd, send_fd, set_no_new_privs, supervise_exec_gate, write_line,
};
use crate::probes::{Probe, ProbeArg, seccomp_probes};
use crate::profile::{Mode, Profile, Violation, exec_gate_spec, filter_spec};
use crate::syscalls::Sys;
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Argument that makes `lyse-jail` exit with a usage error. Used as the
/// argument of exec attempts that must fail: if one succeeds, the new image
/// exits 2 and the check fails instead of passing silently.
pub const ESCAPE_SENTINEL: &str = "--exec-escape-sentinel";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    Fail,
    Skip,
}

struct Report {
    rows: Vec<(Outcome, &'static str, String, String)>,
}

impl Report {
    fn add(
        &mut self,
        o: Outcome,
        section: &'static str,
        name: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.rows.push((o, section, name.into(), detail.into()));
    }

    fn check(
        &mut self,
        ok: bool,
        section: &'static str,
        name: impl Into<String>,
        detail: impl Into<String>,
    ) {
        self.add(
            if ok { Outcome::Pass } else { Outcome::Fail },
            section,
            name,
            detail,
        );
    }

    fn print(&self) -> i32 {
        let width = self.rows.iter().map(|r| r.2.len()).max().unwrap_or(0);
        let (mut pass, mut fail, mut skip) = (0, 0, 0);
        for (o, section, name, detail) in &self.rows {
            let tag = match o {
                Outcome::Pass => {
                    pass += 1;
                    "PASS"
                }
                Outcome::Fail => {
                    fail += 1;
                    "FAIL"
                }
                Outcome::Skip => {
                    skip += 1;
                    "SKIP"
                }
            };
            println!("  {tag}  {section:<9} {name:<width$}  {detail}");
        }
        println!("result: {pass} passed, {fail} failed, {skip} skipped");
        if fail == 0 && pass > 0 { 0 } else { 1 }
    }
}

/// Symbolic name for common errno values in reports.
pub fn errno_name(e: i32) -> String {
    let name = match e {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::ESRCH => "ESRCH",
        libc::EBADF => "EBADF",
        libc::EACCES => "EACCES",
        libc::EFAULT => "EFAULT",
        libc::EINVAL => "EINVAL",
        libc::ENOTTY => "ENOTTY",
        libc::ENOSYS => "ENOSYS",
        libc::EAFNOSUPPORT => "EAFNOSUPPORT",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        libc::E2BIG => "E2BIG",
        _ => return format!("errno {e}"),
    };
    name.to_string()
}

fn describe(ret: i64, errno: i32) -> String {
    if ret >= 0 {
        "ok".to_string()
    } else {
        errno_name(errno)
    }
}

/// Fork, run `f` in the child with the write end of a pipe, and return what
/// the child wrote plus its wait status. A panic in the child exits 101 and
/// never unwinds into the caller's frames.
fn fork_collect<F: FnOnce(RawFd) -> i32>(f: F) -> (String, libc::c_int) {
    let mut fds = [0; 2];
    // SAFETY: valid out-array.
    assert_eq!(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "pipe2"
    );
    // SAFETY: fresh fds.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: the child runs `f` and then `_exit`s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        drop(r);
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(w.as_raw_fd())))
            .unwrap_or(101);
        unsafe { libc::_exit(code) };
    }
    drop(w);
    let mut out = String::new();
    let _ = std::fs::File::from(r).read_to_string(&mut out);
    let mut status = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    (out, status)
}

fn map_page() -> u64 {
    // SAFETY: anonymous private mapping.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap page");
    p as u64
}

fn raw_syscall(nr: u32, a: [u64; 6]) -> (i64, i32) {
    // SAFETY: probes pass integers or a pointer to a page we own; the
    // syscalls are expected to be refused or to be harmless.
    let ret = unsafe {
        libc::syscall(
            nr as libc::c_long,
            a[0] as libc::c_long,
            a[1] as libc::c_long,
            a[2] as libc::c_long,
            a[3] as libc::c_long,
            a[4] as libc::c_long,
            a[5] as libc::c_long,
        )
    };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    (ret as i64, errno)
}

/// Run the probes and write `P <index> <ret> <errno>` lines to `fd`.
fn run_probes(probes: &[Probe], arch: Arch, page: u64, fd: RawFd) {
    // SAFETY: trivial getter.
    let me = unsafe { libc::getpid() };
    for (i, p) in probes.iter().enumerate() {
        let args = p.args.map(|a| match a {
            ProbeArg::Imm(v) => v,
            ProbeArg::Page => page,
        });
        let (ret, errno) = raw_syscall(p.sys.nr(arch).expect("probe filtered by arch"), args);
        // A fork-style probe that succeeded: the copy leaves at once.
        if unsafe { libc::getpid() } != me {
            unsafe { libc::_exit(0) };
        }
        write_line(fd, &format!("P\t{i}\t{ret}\t{errno}\n"));
    }
}

fn parse_lines(out: &str) -> Vec<Vec<&str>> {
    out.lines().map(|l| l.split('\t').collect()).collect()
}

fn probe_results(lines: &[Vec<&str>], n: usize) -> Vec<Option<(i64, i32)>> {
    let mut v = vec![None; n];
    for l in lines {
        if l.len() == 4 && l[0] == "P" {
            if let (Ok(i), Ok(r), Ok(e)) = (l[1].parse::<usize>(), l[2].parse(), l[3].parse()) {
                if i < n {
                    v[i] = Some((r, e));
                }
            }
        }
    }
    v
}

fn tagged<'a>(lines: &'a [Vec<&'a str>], tag: &str) -> Option<&'a Vec<&'a str>> {
    lines.iter().find(|l| l.first() == Some(&tag))
}

fn cpath(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).expect("path without NUL")
}

fn open_probe(path: &CString, flags: libc::c_int) -> (i64, i32) {
    // SAFETY: valid C string; the fd, if any, is closed right away.
    let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC, 0o600) };
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
    (fd as i64, errno)
}

fn exec_probe(path: &CString) -> (i64, i32) {
    let arg0 = CString::new("lyse-jail").expect("no NUL");
    let arg1 = CString::new(ESCAPE_SENTINEL).expect("no NUL");
    let argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: NULL-terminated arrays of valid C strings.
    let r = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    (
        r as i64,
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    )
}

fn execveat_probe(path: &CString) -> (i64, i32) {
    let arg0 = CString::new("lyse-jail").expect("no NUL");
    let arg1 = CString::new(ESCAPE_SENTINEL).expect("no NUL");
    let argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: as above.
    let r = unsafe {
        libc::syscall(
            libc::SYS_execveat,
            libc::AT_FDCWD,
            path.as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
            0,
        )
    };
    (
        r as i64,
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
    )
}

fn uname_release() -> String {
    // SAFETY: utsname is plain data filled by the kernel.
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) != 0 {
            return "unknown".into();
        }
        std::ffi::CStr::from_ptr(u.release.as_ptr())
            .to_string_lossy()
            .into_owned()
    }
}

/// Run the self-test for `profile` and return the exit status.
pub fn run_self_test(profile: Profile) -> i32 {
    let arch = match linux::native_arch() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("lyse-jail: {e}");
            return 4;
        }
    };
    println!(
        "lyse-jail self-test: profile {profile}, arch {arch}, kernel {}",
        uname_release()
    );
    let mut report = Report { rows: Vec::new() };
    let probes = seccomp_probes(profile, arch);
    let prog = match filter_spec(profile, arch, Mode::InProcess, Violation::Errno).compile() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lyse-jail: filter does not compile: {e}");
            return 1;
        }
    };
    let self_exe = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok());

    // 1. Control.
    let (control_out, _) = fork_collect(|fd| {
        let page = map_page();
        run_probes(&probes, arch, page, fd);
        0
    });
    let control = probe_results(&parse_lines(&control_out), probes.len());

    // 2 and 3. Jailed.
    let tmp = std::env::temp_dir().join(format!("lyse-jail-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let setup = std::fs::create_dir(&tmp).and_then(|_| std::fs::write(tmp.join("readable"), b"ok"));
    if let Err(e) = setup {
        eprintln!("lyse-jail: cannot create {}: {e}", tmp.display());
        return 1;
    }
    let new_file = cpath(&tmp.join("new-file"));
    let readable = cpath(&tmp.join("readable"));
    let root = CString::new("/").expect("no NUL");
    let exe_c = self_exe.as_deref().map(cpath);
    let (jailed_out, jailed_status) = fork_collect(|fd| {
        let page = map_page();
        if let Err(e) = set_no_new_privs() {
            write_line(fd, &format!("E\tno_new_privs: {e}\n"));
            return 1;
        }
        let fs = FsRules {
            ro: vec![tmp.clone()],
            rw: Vec::new(),
            exec: Vec::new(),
        };
        let enforced = match apply_landlock(&FsPolicy::Full(&fs), LandlockMode::BestEffort, false) {
            Ok(r) => {
                write_line(fd, &format!("L\t{}\t{r}\n", r.is_enforced()));
                r.is_enforced()
            }
            Err(e) => {
                write_line(fd, &format!("E\tlandlock: {e}\n"));
                return 1;
            }
        };
        if let Err(e) = install_filter(&prog, 0) {
            write_line(fd, &format!("E\tseccomp: {e}\n"));
            return 1;
        }
        run_probes(&probes, arch, page, fd);
        if enforced {
            let (r, e) = open_probe(&new_file, libc::O_WRONLY | libc::O_CREAT);
            write_line(fd, &format!("LW\t{r}\t{e}\n"));
            let (r, e) = open_probe(&readable, libc::O_RDONLY);
            write_line(fd, &format!("LR\t{r}\t{e}\n"));
            let (r, e) = open_probe(&root, libc::O_RDONLY | libc::O_DIRECTORY);
            write_line(fd, &format!("LO\t{r}\t{e}\n"));
            if profile == Profile::JvmDecompiler {
                if let Some(exe) = &exe_c {
                    let (r, e) = exec_probe(exe);
                    write_line(fd, &format!("LX\t{r}\t{e}\n"));
                }
            }
        }
        write_line(fd, "D\n");
        0
    });
    let _ = std::fs::remove_dir_all(&tmp);
    let lines = parse_lines(&jailed_out);
    if let Some(l) = tagged(&lines, "E") {
        report.check(
            false,
            "setup",
            "jailed child",
            l.get(1).copied().unwrap_or("").to_string(),
        );
    }
    let jailed = probe_results(&lines, probes.len());
    for (i, p) in probes.iter().enumerate() {
        let control_txt = match control[i] {
            Some((r, e)) => {
                let same = p.expect.check(r, e);
                format!(
                    "(without filter: {}{})",
                    describe(r, e),
                    if same {
                        ", not discriminating here"
                    } else {
                        ""
                    }
                )
            }
            None => "(without filter: no result)".to_string(),
        };
        match jailed[i] {
            Some((r, e)) => report.check(
                p.expect.check(r, e),
                "seccomp",
                p.name,
                format!("-> {} {control_txt}", describe(r, e)),
            ),
            None => report.check(false, "seccomp", p.name, "no result: the jailed child died"),
        }
    }
    let completed = tagged(&lines, "D").is_some() && exit_code(jailed_status) == 0;
    report.check(
        completed,
        "seccomp",
        "jailed child completed",
        format!("exit {}", exit_code(jailed_status)),
    );
    match tagged(&lines, "L") {
        Some(l) if l.get(1) == Some(&"true") => {
            let detail = l.get(2).copied().unwrap_or("").to_string();
            report.add(Outcome::Pass, "landlock", "ruleset enforced", detail);
            let expect = |tag: &str, want: Option<i32>, name: &'static str, report: &mut Report| {
                match tagged(&lines, tag) {
                    Some(l) => {
                        let r: i64 = l.get(1).and_then(|v| v.parse().ok()).unwrap_or(-2);
                        let e: i32 = l.get(2).and_then(|v| v.parse().ok()).unwrap_or(0);
                        let ok = match want {
                            Some(errno) => r == -1 && e == errno,
                            None => r >= 0,
                        };
                        report.check(ok, "landlock", name, format!("-> {}", describe(r, e)));
                    }
                    None => report.check(false, "landlock", name, "no result"),
                }
            };
            expect(
                "LW",
                Some(libc::EACCES),
                "create file in read-only dir",
                &mut report,
            );
            expect("LR", None, "read file in read-only dir", &mut report);
            expect(
                "LO",
                Some(libc::EACCES),
                "open / (outside rules)",
                &mut report,
            );
            if profile == Profile::JvmDecompiler && exe_c.is_some() {
                expect(
                    "LX",
                    Some(libc::EACCES),
                    "execve outside --exec paths",
                    &mut report,
                );
            }
        }
        Some(l) => report.add(
            Outcome::Skip,
            "landlock",
            "ruleset enforced",
            l.get(2).copied().unwrap_or("").to_string(),
        ),
        None => report.check(false, "landlock", "ruleset status", "no result"),
    }

    // 4. KILL_PROCESS.
    let kill_prog = filter_spec(profile, arch, Mode::InProcess, Violation::KillProcess).compile();
    match kill_prog {
        Ok(kp) => {
            let status = killed_by(
                &kp,
                Sys::socket.nr(arch).expect("socket"),
                [libc::AF_INET as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
            );
            report.check(
                status == Some(libc::SIGSYS),
                "kill",
                "socket() with --kill-on-violation",
                signal_text(status),
            );
        }
        Err(e) => report.check(
            false,
            "kill",
            "compile kill-on-violation filter",
            e.to_string(),
        ),
    }
    if arch == Arch::X86_64 {
        let nr = crate::bpf::X32_SYSCALL_BIT | Sys::getpid.nr(arch).expect("getpid");
        let status = killed_by(&prog, nr, [0; 6]);
        report.check(
            status == Some(libc::SIGSYS),
            "kill",
            "x32-ABI syscall",
            signal_text(status),
        );
    }

    // 5. Exec gate.
    if profile == Profile::StrictRust {
        gate_checks(arch, self_exe.as_deref(), &mut report);
    }
    report.print()
}

fn signal_text(s: Option<libc::c_int>) -> String {
    match s {
        Some(sig) if sig == libc::SIGSYS => "-> killed by SIGSYS".into(),
        Some(sig) => format!("-> killed by signal {sig}"),
        None => "-> survived".into(),
    }
}

/// Install `prog` in a child, issue one syscall, and return the signal that
/// killed the child, if any.
fn killed_by(prog: &[SockFilter], nr: u32, args: [u64; 6]) -> Option<libc::c_int> {
    let (_, status) = fork_collect(|_| {
        let _ = apply_rlimits(&Limits::none());
        if set_no_new_privs().is_err() || install_filter(prog, 0).is_err() {
            return 3;
        }
        raw_syscall(nr, args);
        0
    });
    if libc::WIFSIGNALED(status) {
        Some(libc::WTERMSIG(status))
    } else {
        None
    }
}

fn gate_checks(arch: Arch, self_exe: Option<&Path>, report: &mut Report) {
    if !linux::action_available(crate::bpf::SECCOMP_RET_USER_NOTIF) {
        report.add(
            Outcome::Skip,
            "exec-gate",
            "supervised execve",
            "kernel lacks SECCOMP_RET_USER_NOTIF",
        );
        return;
    }
    let Some(exe) = self_exe else {
        report.check(
            false,
            "exec-gate",
            "supervised execve",
            "cannot find own executable",
        );
        return;
    };
    let gate = match exec_gate_spec(arch).compile() {
        Ok(g) => g,
        Err(e) => {
            report.check(false, "exec-gate", "compile gate", e.to_string());
            return;
        }
    };
    let exe_c = cpath(exe);
    let mut fds = [0; 2];
    // SAFETY: valid out-array.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        report.check(
            false,
            "exec-gate",
            "socketpair",
            std::io::Error::last_os_error().to_string(),
        );
        return;
    }
    // SAFETY: fresh fds.
    let (sp, sc) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: the child only installs the gate, sends the fd, and execs.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        drop(sp);
        let code = (|| {
            set_no_new_privs().ok()?;
            let l = install_filter(&gate, SECCOMP_FILTER_FLAG_NEW_LISTENER).ok()??;
            send_fd(sc.as_raw_fd(), l.as_raw_fd()).ok()?;
            let arg0 = CString::new("lyse-jail").ok()?;
            let arg1 = CString::new("--self-test-gate").ok()?;
            let argv = [arg0.as_ptr(), arg1.as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            // SAFETY: NULL-terminated arrays of valid C strings.
            unsafe { libc::execve(exe_c.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            Some(126)
        })()
        .unwrap_or(125);
        unsafe { libc::_exit(code) };
    }
    drop(sc);
    let listener = recv_fd(sp.as_raw_fd()).ok().flatten();
    let got_listener = listener.is_some();
    match supervise_exec_gate(listener, pid) {
        Ok((status, stats)) => {
            let code = exit_code(status);
            report.check(
                got_listener && code == 0 && stats.allowed == 1 && stats.denied >= 2,
                "exec-gate",
                "first execve continued, later execve/execveat -> EPERM",
                format!(
                    "-> exit {code}, {} allowed, {} denied",
                    stats.allowed, stats.denied
                ),
            );
        }
        Err(e) => report.check(false, "exec-gate", "supervise", e.to_string()),
    }

    // Full launcher path, which needs a statically linked lyse-jail.
    match linux::check_strict_target(exe, arch) {
        Ok(()) => {
            let cfg = RunConfig {
                profile: Profile::StrictRust,
                namespaces: false,
                fs: FsRules::default(),
                limits: Limits::for_profile(Profile::StrictRust),
                uid: None,
                gid: None,
                violation: Violation::Errno,
                landlock: LandlockMode::BestEffort,
                verbose: false,
                program: exe.as_os_str().to_owned(),
                args: vec!["--self-test-probe".into(), "strict-rust".into()],
            };
            let code = linux::launch(&cfg);
            report.check(
                code == 0,
                "launcher",
                "strict-rust launcher end to end",
                format!("-> exit {code}"),
            );
        }
        Err(why) => {
            report.add(
                Outcome::Pass,
                "launcher",
                "refuses dynamically linked strict-rust target",
                "",
            );
            report.add(
                Outcome::Skip,
                "launcher",
                "strict-rust launcher end to end",
                why,
            );
        }
    }
}

/// `--self-test-gate`: running under the exec gate only. Both exec forms
/// must fail with `EPERM`.
pub fn run_gate_probe() -> i32 {
    let path = CString::new("/proc/self/exe").expect("no NUL");
    let (r1, e1) = exec_probe(&path);
    let (r2, e2) = execveat_probe(&path);
    if r1 == -1 && e1 == libc::EPERM && r2 == -1 && e2 == libc::EPERM {
        0
    } else {
        1
    }
}

/// `--self-test-probe <profile>`: running as the jailed target of the
/// launcher. Runs the profile's probes without installing anything, plus an
/// exec-escape attempt, and prints one line per probe.
pub fn run_probe(profile: Profile) -> i32 {
    let Ok(arch) = linux::native_arch() else {
        return 4;
    };
    let probes = seccomp_probes(profile, arch);
    let page = map_page();
    let mut failed = 0;
    // SAFETY: trivial getter.
    let me = unsafe { libc::getpid() };
    for p in &probes {
        let args = p.args.map(|a| match a {
            ProbeArg::Imm(v) => v,
            ProbeArg::Page => page,
        });
        let (r, e) = raw_syscall(p.sys.nr(arch).expect("probe filtered by arch"), args);
        if unsafe { libc::getpid() } != me {
            unsafe { libc::_exit(0) };
        }
        let ok = p.expect.check(r, e);
        failed += usize::from(!ok);
        println!(
            "  {}  launcher  {}  -> {}",
            if ok { "PASS" } else { "FAIL" },
            p.name,
            describe(r, e)
        );
    }
    if profile == Profile::StrictRust {
        let path = CString::new("/proc/self/exe").expect("no NUL");
        let (r, e) = exec_probe(&path);
        let ok = r == -1 && e == libc::EPERM;
        failed += usize::from(!ok);
        println!(
            "  {}  launcher  execve after start  -> {}",
            if ok { "PASS" } else { "FAIL" },
            describe(r, e)
        );
    }
    if failed == 0 { 0 } else { 1 }
}
