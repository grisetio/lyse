//! The self-test plan: which syscalls `--self-test` issues for each profile
//! and what each must return. The plan is data so it can be unit-tested on
//! any host; `linux::selftest` executes it.
//!
//! Arguments are chosen so that, without the filter, the kernel would give a
//! different answer (success, `EBADF`, `EFAULT`, `EINVAL`, ...). The self-test
//! also runs every probe once without a filter as a control and reports
//! which probes discriminate on the running kernel.

use crate::arch::Arch;
use crate::bpf::{ENOSYS, EPERM};
use crate::profile::{CLONE_NEWUSER, PROT_EXEC, Profile};
use crate::syscalls::Sys;

/// `AF_UNIX`.
pub const AF_UNIX: u64 = 1;
/// `AF_INET`.
pub const AF_INET: u64 = 2;
/// `AF_INET6`.
pub const AF_INET6: u64 = 10;
/// `SOCK_STREAM`.
pub const SOCK_STREAM: u64 = 1;
/// `SOCK_DGRAM`.
pub const SOCK_DGRAM: u64 = 2;
/// `PROT_READ`.
pub const PROT_READ: u64 = 1;
/// `PROT_WRITE`.
pub const PROT_WRITE: u64 = 2;
/// `MAP_PRIVATE`.
pub const MAP_PRIVATE: u64 = 0x02;
/// `MAP_ANONYMOUS`.
pub const MAP_ANONYMOUS: u64 = 0x20;
/// `SIGCHLD`, used as the exit signal of a fork-style `clone`.
pub const SIGCHLD: u64 = 17;
/// `READ_IMPLIES_EXEC` from `linux/personality.h`.
pub const READ_IMPLIES_EXEC: u64 = 0x0040_0000;
/// `PTRACE_PEEKDATA`.
pub const PTRACE_PEEKDATA: u64 = 2;
/// The value of `-1` as a raw syscall argument.
pub const NEG1: u64 = u64::MAX;

/// One syscall argument of a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeArg {
    /// A literal value.
    Imm(u64),
    /// The address of a page that the runner mapped read-write beforehand.
    Page,
}

/// What a probe must observe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// The syscall fails with this errno.
    Errno(u16),
    /// The syscall succeeds.
    Success,
    /// The syscall reaches the kernel: it succeeds or fails with anything
    /// other than `EPERM`.
    Allowed,
}

impl Expect {
    /// Check a raw syscall result (`ret` and `errno` as returned by libc's
    /// `syscall()`).
    pub fn check(self, ret: i64, errno: i32) -> bool {
        match self {
            Expect::Errno(e) => ret == -1 && errno == e as i32,
            Expect::Success => ret >= 0,
            Expect::Allowed => ret >= 0 || errno != EPERM as i32,
        }
    }
}

/// One self-test probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Probe {
    /// Short name for the report.
    pub name: &'static str,
    /// The syscall.
    pub sys: Sys,
    /// Its arguments.
    pub args: [ProbeArg; 6],
    /// Required result under the profile.
    pub expect: Expect,
}

const fn imm(a: [u64; 6]) -> [ProbeArg; 6] {
    [
        ProbeArg::Imm(a[0]),
        ProbeArg::Imm(a[1]),
        ProbeArg::Imm(a[2]),
        ProbeArg::Imm(a[3]),
        ProbeArg::Imm(a[4]),
        ProbeArg::Imm(a[5]),
    ]
}

const fn page(a1: u64, a2: u64, a3: u64) -> [ProbeArg; 6] {
    [
        ProbeArg::Page,
        ProbeArg::Imm(a1),
        ProbeArg::Imm(a2),
        ProbeArg::Imm(a3),
        ProbeArg::Imm(0),
        ProbeArg::Imm(0),
    ]
}

const fn denied(name: &'static str, sys: Sys, args: [u64; 6]) -> Probe {
    Probe {
        name,
        sys,
        args: imm(args),
        expect: Expect::Errno(EPERM),
    }
}

/// Probes shared by both profiles: no sockets, no escape syscalls.
fn common_denied() -> Vec<Probe> {
    vec![
        denied(
            "socket(AF_INET, SOCK_STREAM)",
            Sys::socket,
            [AF_INET, SOCK_STREAM, 0, 0, 0, 0],
        ),
        denied(
            "socket(AF_INET6, SOCK_DGRAM)",
            Sys::socket,
            [AF_INET6, SOCK_DGRAM, 0, 0, 0, 0],
        ),
        denied(
            "socket(AF_UNIX, SOCK_STREAM)",
            Sys::socket,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        ),
        denied(
            "socketpair(AF_UNIX, NULL)",
            Sys::socketpair,
            [AF_UNIX, SOCK_STREAM, 0, 0, 0, 0],
        ),
        denied("connect(-1)", Sys::connect, [NEG1, 0, 0, 0, 0, 0]),
        denied("bind(-1)", Sys::bind, [NEG1, 0, 0, 0, 0, 0]),
        denied("listen(-1)", Sys::listen, [NEG1, 0, 0, 0, 0, 0]),
        denied("accept(-1)", Sys::accept, [NEG1, 0, 0, 0, 0, 0]),
        denied("accept4(-1)", Sys::accept4, [NEG1, 0, 0, 0, 0, 0]),
        denied("sendto(-1)", Sys::sendto, [NEG1, 0, 0, 0, 0, 0]),
        denied("recvfrom(-1)", Sys::recvfrom, [NEG1, 0, 0, 0, 0, 0]),
        denied("sendmsg(-1)", Sys::sendmsg, [NEG1, 0, 0, 0, 0, 0]),
        denied("recvmsg(-1)", Sys::recvmsg, [NEG1, 0, 0, 0, 0, 0]),
        denied(
            "ptrace(PEEKDATA, 0)",
            Sys::ptrace,
            [PTRACE_PEEKDATA, 0, 0, 0, 0, 0],
        ),
        denied(
            "process_vm_readv(0)",
            Sys::process_vm_readv,
            [0, 0, 0, 0, 0, 0],
        ),
        denied(
            "unshare(CLONE_NEWUSER)",
            Sys::unshare,
            [CLONE_NEWUSER, 0, 0, 0, 0, 0],
        ),
        denied("mount(NULL)", Sys::mount, [0, 0, 0, 0, 0, 0]),
        denied("bpf(NULL)", Sys::bpf, [0, 0, 0, 0, 0, 0]),
        denied(
            "perf_event_open(NULL)",
            Sys::perf_event_open,
            [0, 0, NEG1, NEG1, 0, 0],
        ),
        denied(
            "io_uring_setup(NULL)",
            Sys::io_uring_setup,
            [1, 0, 0, 0, 0, 0],
        ),
        denied("add_key(NULL)", Sys::add_key, [0, 0, 0, 0, 0, 0]),
        denied(
            "personality(READ_IMPLIES_EXEC)",
            Sys::personality,
            [READ_IMPLIES_EXEC, 0, 0, 0, 0, 0],
        ),
        Probe {
            name: "pkey_mprotect(page, R|X)",
            sys: Sys::pkey_mprotect,
            args: page(4096, PROT_READ | PROT_EXEC, NEG1),
            expect: Expect::Errno(EPERM),
        },
        Probe {
            name: "getpid()",
            sys: Sys::getpid,
            args: imm([0; 6]),
            expect: Expect::Success,
        },
        Probe {
            name: "mmap(R|W, anonymous)",
            sys: Sys::mmap,
            args: imm([
                0,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                NEG1,
                0,
            ]),
            expect: Expect::Success,
        },
        Probe {
            name: "mprotect(page, R|W)",
            sys: Sys::mprotect,
            args: page(4096, PROT_READ | PROT_WRITE, 0),
            expect: Expect::Success,
        },
    ]
}

/// The seccomp probes for `profile` on `arch`. Probes whose syscall does
/// not exist on `arch` are left out.
pub fn seccomp_probes(profile: Profile, arch: Arch) -> Vec<Probe> {
    let mut v = common_denied();
    match profile {
        Profile::StrictRust => v.extend([
            denied("execve(NULL)", Sys::execve, [0, 0, 0, 0, 0, 0]),
            denied("execveat(-1, NULL)", Sys::execveat, [NEG1, 0, 0, 0, 0, 0]),
            denied(
                "mmap(R|X, anonymous)",
                Sys::mmap,
                [
                    0,
                    4096,
                    PROT_READ | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    NEG1,
                    0,
                ],
            ),
            Probe {
                name: "mprotect(page, R|X)",
                sys: Sys::mprotect,
                args: page(4096, PROT_READ | PROT_EXEC, 0),
                expect: Expect::Errno(EPERM),
            },
            denied(
                "clone(SIGCHLD) [fork]",
                Sys::clone,
                [SIGCHLD, 0, 0, 0, 0, 0],
            ),
            denied("fork()", Sys::fork, [0; 6]),
            denied("vfork()", Sys::vfork, [0; 6]),
            Probe {
                name: "clone3(NULL) -> ENOSYS",
                sys: Sys::clone3,
                args: imm([0; 6]),
                expect: Expect::Errno(ENOSYS),
            },
            denied("prctl(PR_SET_SECCOMP)", Sys::prctl, [22, 2, 0, 0, 0, 0]),
            denied("ioctl(0, TIOCGWINSZ)", Sys::ioctl, [0, 0x5413, 0, 0, 0, 0]),
        ]),
        Profile::JvmDecompiler => v.extend([
            Probe {
                name: "mmap(R|W|X, anonymous) [JIT]",
                sys: Sys::mmap,
                args: imm([
                    0,
                    4096,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    NEG1,
                    0,
                ]),
                expect: Expect::Success,
            },
            Probe {
                name: "mprotect(page, R|X) [JIT]",
                sys: Sys::mprotect,
                args: page(4096, PROT_READ | PROT_EXEC, 0),
                expect: Expect::Success,
            },
            Probe {
                name: "clone3(NULL) reaches kernel",
                sys: Sys::clone3,
                args: imm([0; 6]),
                expect: Expect::Allowed,
            },
            Probe {
                name: "execve(NULL) reaches kernel",
                sys: Sys::execve,
                args: imm([0; 6]),
                expect: Expect::Allowed,
            },
            denied(
                "clone(SIGCHLD|CLONE_NEWUSER)",
                Sys::clone,
                [SIGCHLD | CLONE_NEWUSER, 0, 0, 0, 0, 0],
            ),
            denied("ioctl(-1, TIOCSTI)", Sys::ioctl, [NEG1, 0x5412, 0, 0, 0, 0]),
        ]),
    }
    v.retain(|p| p.sys.nr(arch).is_some());
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{Action, SeccompData};
    use crate::emu::run_action;
    use crate::profile::{Mode, Violation, filter_spec};

    fn resolve(args: &[ProbeArg; 6]) -> [u64; 6] {
        args.map(|a| match a {
            ProbeArg::Imm(v) => v,
            ProbeArg::Page => 0x7f00_0000_0000,
        })
    }

    /// Every probe's expectation agrees with what the compiled filter does.
    #[test]
    fn probes_agree_with_filters() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                let prog = filter_spec(profile, arch, Mode::InProcess, Violation::Errno)
                    .compile()
                    .unwrap();
                for p in seccomp_probes(profile, arch) {
                    let d = SeccompData::new(arch, p.sys, resolve(&p.args));
                    let a = run_action(&prog, &d).unwrap().unwrap();
                    match p.expect {
                        Expect::Errno(e) => {
                            assert_eq!(a, Action::Errno(e), "{profile} {arch} {}", p.name)
                        }
                        Expect::Success | Expect::Allowed => {
                            assert_eq!(a, Action::Allow, "{profile} {arch} {}", p.name)
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn probes_cover_the_inv_2a_5_denials() {
        for arch in Arch::ALL {
            let strict = seccomp_probes(Profile::StrictRust, arch);
            for sys in [
                Sys::socket,
                Sys::socketpair,
                Sys::connect,
                Sys::bind,
                Sys::listen,
                Sys::accept,
                Sys::accept4,
                Sys::sendto,
                Sys::recvfrom,
                Sys::execve,
                Sys::execveat,
                Sys::mmap,
                Sys::mprotect,
            ] {
                assert!(
                    strict
                        .iter()
                        .any(|p| p.sys == sys && p.expect == Expect::Errno(EPERM)),
                    "{arch} strict {sys}"
                );
            }
            let jvm = seccomp_probes(Profile::JvmDecompiler, arch);
            for sys in [
                Sys::socket,
                Sys::connect,
                Sys::bind,
                Sys::listen,
                Sys::accept,
                Sys::accept4,
            ] {
                assert!(
                    jvm.iter()
                        .any(|p| p.sys == sys && p.expect == Expect::Errno(EPERM)),
                    "{arch} jvm {sys}"
                );
            }
        }
        assert!(
            seccomp_probes(Profile::StrictRust, Arch::Aarch64)
                .iter()
                .all(|p| p.sys != Sys::fork)
        );
        assert!(
            seccomp_probes(Profile::StrictRust, Arch::X86_64)
                .iter()
                .any(|p| p.sys == Sys::fork)
        );
    }

    #[test]
    fn expect_check() {
        assert!(Expect::Errno(1).check(-1, 1));
        assert!(!Expect::Errno(1).check(-1, 13));
        assert!(!Expect::Errno(1).check(3, 0));
        assert!(Expect::Success.check(0, 0));
        assert!(!Expect::Success.check(-1, 1));
        assert!(Expect::Allowed.check(-1, 22));
        assert!(!Expect::Allowed.check(-1, 1));
    }
}
