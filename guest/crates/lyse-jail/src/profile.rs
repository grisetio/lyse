use crate::arch::Arch;
use crate::bpf::{Action, ArgCheck, ENOSYS, EPERM, FilterSpec, SyscallRule};
use crate::syscalls::Sys;
use std::fmt;
use std::str::FromStr;

pub const PROT_EXEC: u64 = 0x4;

pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;
pub const CLONE_NS_MASK: u64 = CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;
pub const CLONE_THREAD_FLAGS: u64 = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;

pub const PR_SET_PDEATHSIG: u64 = 1;
pub const PR_GET_DUMPABLE: u64 = 3;
pub const PR_SET_DUMPABLE: u64 = 4;
pub const PR_SET_NAME: u64 = 15;
pub const PR_GET_NAME: u64 = 16;
pub const PR_GET_SECCOMP: u64 = 21;
pub const PR_SET_NO_NEW_PRIVS: u64 = 38;
pub const PR_GET_NO_NEW_PRIVS: u64 = 39;
pub const PR_SET_THP_DISABLE: u64 = 41;
pub const PR_GET_THP_DISABLE: u64 = 42;
pub const PR_SVE_SET_VL: u64 = 50;
pub const PR_SVE_GET_VL: u64 = 51;
pub const PR_SET_VMA: u64 = 0x5356_4d41;

pub const ARCH_SET_GS: u64 = 0x1001;
pub const ARCH_SET_FS: u64 = 0x1002;
pub const ARCH_GET_FS: u64 = 0x1003;
pub const ARCH_GET_GS: u64 = 0x1004;

pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541C;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    StrictRust,
    JvmDecompiler,
}

impl Profile {
    pub const ALL: [Profile; 2] = [Profile::StrictRust, Profile::JvmDecompiler];

    pub const fn name(self) -> &'static str {
        match self {
            Profile::StrictRust => "strict-rust",
            Profile::JvmDecompiler => "jvm-decompiler",
        }
    }

    pub const fn allows_exec(self) -> bool {
        matches!(self, Profile::JvmDecompiler)
    }

    pub const fn default_mem_mb(self) -> u64 {
        match self {
            Profile::StrictRust => 4096,
            Profile::JvmDecompiler => 16384,
        }
    }

    pub const fn default_nofile(self) -> u64 {
        match self {
            Profile::StrictRust => 1024,
            Profile::JvmDecompiler => 4096,
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Profile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "strict-rust" => Ok(Profile::StrictRust),
            "jvm-decompiler" => Ok(Profile::JvmDecompiler),
            other => Err(format!(
                "unknown profile `{other}` (expected strict-rust or jvm-decompiler)"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    InProcess,
    Launcher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Violation {
    #[default]
    Errno,
    KillProcess,
}

impl Violation {
    pub const fn action(self) -> Action {
        match self {
            Violation::Errno => Action::Errno(EPERM),
            Violation::KillProcess => Action::KillProcess,
        }
    }
}

pub const DEFAULT_ACTION: Action = Action::Errno(EPERM);

pub const NETWORK: &[Sys] = &[
    Sys::socket,
    Sys::socketpair,
    Sys::connect,
    Sys::bind,
    Sys::listen,
    Sys::accept,
    Sys::accept4,
    Sys::sendto,
    Sys::recvfrom,
    Sys::sendmsg,
    Sys::recvmsg,
    Sys::sendmmsg,
    Sys::recvmmsg,
    Sys::shutdown,
    Sys::getsockname,
    Sys::getpeername,
    Sys::setsockopt,
    Sys::getsockopt,
];

pub const CONTAINMENT: &[Sys] = &[
    Sys::ptrace,
    Sys::process_vm_readv,
    Sys::process_vm_writev,
    Sys::pidfd_getfd,
    Sys::kcmp,
    Sys::personality,
    Sys::pkey_mprotect,
    Sys::unshare,
    Sys::setns,
    Sys::mount,
    Sys::umount2,
    Sys::pivot_root,
    Sys::chroot,
    Sys::open_tree,
    Sys::move_mount,
    Sys::fsopen,
    Sys::fsconfig,
    Sys::fsmount,
    Sys::fspick,
    Sys::mount_setattr,
    Sys::bpf,
    Sys::perf_event_open,
    Sys::userfaultfd,
    Sys::io_uring_setup,
    Sys::io_uring_enter,
    Sys::io_uring_register,
    Sys::keyctl,
    Sys::add_key,
    Sys::request_key,
    Sys::kexec_load,
    Sys::kexec_file_load,
    Sys::init_module,
    Sys::finit_module,
    Sys::delete_module,
    Sys::name_to_handle_at,
    Sys::open_by_handle_at,
    Sys::iopl,
    Sys::ioperm,
    Sys::modify_ldt,
];

pub const EXEC: &[Sys] = &[Sys::execve, Sys::execveat];

pub const FORK: &[Sys] = &[Sys::fork, Sys::vfork];

pub const STRICT_RUST_ALLOW: &[Sys] = &[
    Sys::read,
    Sys::write,
    Sys::readv,
    Sys::writev,
    Sys::pread64,
    Sys::pwrite64,
    Sys::close,
    Sys::close_range,
    Sys::lseek,
    Sys::fstat,
    Sys::newfstatat,
    Sys::statx,
    Sys::stat,
    Sys::lstat,
    Sys::open,
    Sys::openat,
    Sys::access,
    Sys::faccessat,
    Sys::faccessat2,
    Sys::getdents64,
    Sys::readlink,
    Sys::readlinkat,
    Sys::getcwd,
    Sys::fcntl,
    Sys::dup,
    Sys::dup2,
    Sys::dup3,
    Sys::pipe,
    Sys::pipe2,
    Sys::ftruncate,
    Sys::fsync,
    Sys::fdatasync,
    Sys::mkdirat,
    Sys::unlinkat,
    Sys::poll,
    Sys::ppoll,
    Sys::epoll_create,
    Sys::epoll_create1,
    Sys::epoll_ctl,
    Sys::epoll_wait,
    Sys::epoll_pwait,
    Sys::epoll_pwait2,
    Sys::munmap,
    Sys::mremap,
    Sys::madvise,
    Sys::brk,
    Sys::mseal,
    Sys::rt_sigaction,
    Sys::rt_sigprocmask,
    Sys::rt_sigreturn,
    Sys::sigaltstack,
    Sys::tgkill,
    Sys::tkill,
    Sys::futex,
    Sys::set_tid_address,
    Sys::set_robust_list,
    Sys::rseq,
    Sys::sched_yield,
    Sys::sched_getaffinity,
    Sys::restart_syscall,
    Sys::clock_gettime,
    Sys::clock_getres,
    Sys::clock_nanosleep,
    Sys::nanosleep,
    Sys::gettimeofday,
    Sys::getrandom,
    Sys::getpid,
    Sys::gettid,
    Sys::getuid,
    Sys::geteuid,
    Sys::getgid,
    Sys::getegid,
    Sys::getcpu,
    Sys::uname,
    Sys::exit,
    Sys::exit_group,
];

pub const JVM_ALLOW: &[Sys] = &[
    Sys::read,
    Sys::write,
    Sys::readv,
    Sys::writev,
    Sys::pread64,
    Sys::pwrite64,
    Sys::preadv,
    Sys::pwritev,
    Sys::preadv2,
    Sys::pwritev2,
    Sys::open,
    Sys::openat,
    Sys::creat,
    Sys::close,
    Sys::close_range,
    Sys::stat,
    Sys::fstat,
    Sys::lstat,
    Sys::newfstatat,
    Sys::statx,
    Sys::statfs,
    Sys::fstatfs,
    Sys::lseek,
    Sys::access,
    Sys::faccessat,
    Sys::faccessat2,
    Sys::pipe,
    Sys::pipe2,
    Sys::dup,
    Sys::dup2,
    Sys::dup3,
    Sys::fcntl,
    Sys::flock,
    Sys::fsync,
    Sys::fdatasync,
    Sys::truncate,
    Sys::ftruncate,
    Sys::fallocate,
    Sys::fadvise64,
    Sys::getdents,
    Sys::getdents64,
    Sys::getcwd,
    Sys::chdir,
    Sys::fchdir,
    Sys::rename,
    Sys::renameat,
    Sys::renameat2,
    Sys::mkdir,
    Sys::mkdirat,
    Sys::rmdir,
    Sys::unlink,
    Sys::unlinkat,
    Sys::readlink,
    Sys::readlinkat,
    Sys::chmod,
    Sys::fchmod,
    Sys::fchmodat,
    Sys::umask,
    Sys::utimensat,
    Sys::sendfile,
    Sys::copy_file_range,
    Sys::select,
    Sys::pselect6,
    Sys::poll,
    Sys::ppoll,
    Sys::epoll_create,
    Sys::epoll_create1,
    Sys::epoll_ctl,
    Sys::epoll_wait,
    Sys::epoll_pwait,
    Sys::epoll_pwait2,
    Sys::eventfd2,
    Sys::mmap,
    Sys::mprotect,
    Sys::munmap,
    Sys::mremap,
    Sys::madvise,
    Sys::msync,
    Sys::mincore,
    Sys::brk,
    Sys::membarrier,
    Sys::memfd_create,
    Sys::mseal,
    Sys::get_mempolicy,
    Sys::rt_sigaction,
    Sys::rt_sigprocmask,
    Sys::rt_sigreturn,
    Sys::rt_sigpending,
    Sys::rt_sigtimedwait,
    Sys::rt_sigqueueinfo,
    Sys::rt_sigsuspend,
    Sys::rt_tgsigqueueinfo,
    Sys::sigaltstack,
    Sys::pause,
    Sys::kill,
    Sys::tkill,
    Sys::tgkill,
    Sys::clone3,
    Sys::fork,
    Sys::vfork,
    Sys::execve,
    Sys::execveat,
    Sys::wait4,
    Sys::waitid,
    Sys::exit,
    Sys::exit_group,
    Sys::futex,
    Sys::futex_waitv,
    Sys::set_tid_address,
    Sys::set_robust_list,
    Sys::get_robust_list,
    Sys::rseq,
    Sys::restart_syscall,
    Sys::sched_yield,
    Sys::sched_getaffinity,
    Sys::sched_setaffinity,
    Sys::sched_getparam,
    Sys::sched_getscheduler,
    Sys::sched_get_priority_max,
    Sys::sched_get_priority_min,
    Sys::getpriority,
    Sys::setpriority,
    Sys::nanosleep,
    Sys::clock_nanosleep,
    Sys::clock_gettime,
    Sys::clock_getres,
    Sys::gettimeofday,
    Sys::time,
    Sys::times,
    Sys::getitimer,
    Sys::setitimer,
    Sys::getcpu,
    Sys::getpid,
    Sys::getppid,
    Sys::gettid,
    Sys::getuid,
    Sys::geteuid,
    Sys::getgid,
    Sys::getegid,
    Sys::getresuid,
    Sys::getresgid,
    Sys::getgroups,
    Sys::getpgid,
    Sys::getpgrp,
    Sys::getsid,
    Sys::setsid,
    Sys::uname,
    Sys::sysinfo,
    Sys::getrusage,
    Sys::getrlimit,
    Sys::setrlimit,
    Sys::getrandom,
];

fn critical(rules: &mut Vec<SyscallRule>, list: &[Sys], violation: Violation) {
    rules.extend(
        list.iter()
            .map(|&s| SyscallRule::always(s, violation.action())),
    );
}

fn prctl_rule(options: &[u64]) -> SyscallRule {
    SyscallRule::allow_any(
        Sys::prctl,
        options.iter().map(|&o| vec![ArgCheck::eq(0, o)]).collect(),
        DEFAULT_ACTION,
    )
}

fn arch_prctl_rule() -> SyscallRule {
    SyscallRule::allow_any(
        Sys::arch_prctl,
        [ARCH_SET_GS, ARCH_SET_FS, ARCH_GET_FS, ARCH_GET_GS]
            .iter()
            .map(|&c| vec![ArgCheck::eq(0, c)])
            .collect(),
        DEFAULT_ACTION,
    )
}

fn strict_rust_rules(mode: Mode, violation: Violation) -> Vec<SyscallRule> {
    let mut rules: Vec<SyscallRule> = STRICT_RUST_ALLOW
        .iter()
        .map(|&s| SyscallRule::allow(s))
        .collect();
    rules.push(SyscallRule::allow_if(
        Sys::mmap,
        vec![ArgCheck::bits_clear(2, PROT_EXEC)],
        violation.action(),
    ));
    rules.push(SyscallRule::allow_if(
        Sys::mprotect,
        vec![ArgCheck::bits_clear(2, PROT_EXEC)],
        violation.action(),
    ));
    rules.push(SyscallRule::allow_if(
        Sys::clone,
        vec![ArgCheck::masked(
            0,
            CLONE_THREAD_FLAGS | CLONE_NS_MASK,
            CLONE_THREAD_FLAGS,
        )],
        violation.action(),
    ));
    rules.push(SyscallRule::always(Sys::clone3, Action::Errno(ENOSYS)));
    rules.push(SyscallRule::allow_if(
        Sys::prlimit64,
        vec![ArgCheck::eq(0, 0)],
        DEFAULT_ACTION,
    ));
    rules.push(prctl_rule(&[PR_SET_NAME, PR_GET_NAME, PR_SET_VMA]));
    rules.push(arch_prctl_rule());
    critical(&mut rules, NETWORK, violation);
    critical(&mut rules, CONTAINMENT, violation);
    critical(&mut rules, FORK, violation);
    match mode {
        Mode::InProcess => critical(&mut rules, EXEC, violation),
        Mode::Launcher => rules.extend(EXEC.iter().map(|&s| SyscallRule::allow(s))),
    }
    rules
}

fn jvm_rules(violation: Violation) -> Vec<SyscallRule> {
    let mut rules: Vec<SyscallRule> = JVM_ALLOW.iter().map(|&s| SyscallRule::allow(s)).collect();
    rules.push(SyscallRule::allow_if(
        Sys::clone,
        vec![ArgCheck::bits_clear(0, CLONE_NS_MASK)],
        violation.action(),
    ));
    rules.push(SyscallRule::allow_if(
        Sys::prlimit64,
        vec![ArgCheck::eq(0, 0)],
        DEFAULT_ACTION,
    ));
    rules.push(prctl_rule(&[
        PR_SET_PDEATHSIG,
        PR_GET_DUMPABLE,
        PR_SET_DUMPABLE,
        PR_SET_NAME,
        PR_GET_NAME,
        PR_GET_SECCOMP,
        PR_SET_NO_NEW_PRIVS,
        PR_GET_NO_NEW_PRIVS,
        PR_SET_THP_DISABLE,
        PR_GET_THP_DISABLE,
        PR_SVE_SET_VL,
        PR_SVE_GET_VL,
        PR_SET_VMA,
    ]));
    rules.push(arch_prctl_rule());
    rules.push(SyscallRule {
        sys: Sys::ioctl,
        clauses: vec![
            crate::bpf::Clause {
                all_of: vec![ArgCheck::eq32(1, TIOCSTI)],
                action: violation.action(),
            },
            crate::bpf::Clause {
                all_of: vec![ArgCheck::eq32(1, TIOCLINUX)],
                action: violation.action(),
            },
        ],
        otherwise: Action::Allow,
    });
    critical(&mut rules, NETWORK, violation);
    critical(&mut rules, CONTAINMENT, violation);
    rules
}

pub fn filter_spec(profile: Profile, arch: Arch, mode: Mode, violation: Violation) -> FilterSpec {
    let rules = match profile {
        Profile::StrictRust => strict_rust_rules(mode, violation),
        Profile::JvmDecompiler => jvm_rules(violation),
    };
    FilterSpec {
        arch,
        default_action: DEFAULT_ACTION,
        rules,
    }
}

pub fn exec_gate_spec(arch: Arch) -> FilterSpec {
    FilterSpec {
        arch,
        default_action: Action::Allow,
        rules: EXEC
            .iter()
            .map(|&s| SyscallRule::always(s, Action::UserNotif))
            .collect(),
    }
}

pub fn stack_actions(newest_first: &[Action]) -> Action {
    fn rank(a: Action) -> u8 {
        match a {
            Action::KillProcess => 0,
            Action::KillThread => 1,
            Action::Trap => 2,
            Action::Errno(_) => 3,
            Action::UserNotif => 4,
            Action::Log => 6,
            Action::Allow => 7,
        }
    }
    newest_first
        .iter()
        .copied()
        .min_by_key(|&a| rank(a))
        .unwrap_or(Action::Allow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{SeccompData, X32_SYSCALL_BIT};
    use crate::emu::run_action;
    use crate::syscalls;

    const ALL_MODES: [Mode; 2] = [Mode::InProcess, Mode::Launcher];
    const ALL_VIOLATIONS: [Violation; 2] = [Violation::Errno, Violation::KillProcess];

    fn denied(a: Action) -> bool {
        !a.permits() && a != Action::UserNotif
    }

    fn arg_samples() -> Vec<[u64; 6]> {
        let mut v = vec![[0; 6], [u64::MAX; 6]];
        for prot in [
            0,
            1,
            3,
            PROT_EXEC,
            PROT_EXEC | 1,
            PROT_EXEC | 3,
            PROT_EXEC | (1 << 33),
            1 << 33,
        ] {
            v.push([0, 4096, prot, 0x22, u64::MAX, 0]);
        }
        for flags in [
            CLONE_THREAD_FLAGS,
            CLONE_THREAD_FLAGS | 0x3d0f00,
            CLONE_THREAD_FLAGS | CLONE_NEWUSER,
            CLONE_THREAD_FLAGS | CLONE_NEWNET,
            CLONE_VM | CLONE_SIGHAND,
            17,
            0x4111,
        ] {
            v.push([flags, 0, 0, 0, 0, 0]);
        }
        for opt in [
            PR_SET_NAME,
            PR_GET_NAME,
            PR_SET_VMA,
            PR_SET_NO_NEW_PRIVS,
            22,
            PR_SET_NAME | (1 << 32),
        ] {
            v.push([opt, 0, 0, 0, 0, 0]);
        }
        for cmd in [
            TIOCSTI as u64,
            TIOCLINUX as u64,
            TIOCSTI as u64 | (1 << 32),
            0x5401,
        ] {
            v.push([0, cmd, 0, 0, 0, 0]);
        }
        for pid in [0u64, 1, 1234] {
            v.push([pid, 7, 0, 0, 0, 0]);
        }
        v
    }

    #[test]
    fn bytecode_matches_reference_model() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                for mode in ALL_MODES {
                    for violation in ALL_VIOLATIONS {
                        let spec = filter_spec(profile, arch, mode, violation);
                        let prog = spec.compile().unwrap();
                        let samples = arg_samples();
                        for nr in 0..=(syscalls::max_nr(arch) + 64) {
                            for args in &samples {
                                let d = SeccompData::raw(arch.audit_arch(), nr as i32, *args);
                                let got = run_action(&prog, &d).unwrap().unwrap();
                                assert_eq!(
                                    got,
                                    spec.evaluate(&d),
                                    "{profile} {arch} {mode:?} nr={nr} args={args:x?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn filters_are_small() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                let n = filter_spec(profile, arch, Mode::InProcess, Violation::Errno)
                    .compile()
                    .unwrap()
                    .len();
                assert!(n < 1024, "{profile} {arch}: {n} instructions");
            }
        }
    }

    fn eval(
        profile: Profile,
        arch: Arch,
        mode: Mode,
        v: Violation,
        sys: Sys,
        args: [u64; 6],
    ) -> Action {
        let prog = filter_spec(profile, arch, mode, v).compile().unwrap();
        run_action(&prog, &SeccompData::new(arch, sys, args))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn both_profiles_deny_every_network_syscall_for_all_args() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                for mode in ALL_MODES {
                    for &sys in NETWORK {
                        for args in arg_samples() {
                            let a = eval(profile, arch, mode, Violation::Errno, sys, args);
                            assert_eq!(a, Action::Errno(EPERM), "{profile} {arch} {sys}");
                            let a = eval(profile, arch, mode, Violation::KillProcess, sys, args);
                            assert_eq!(a, Action::KillProcess, "{profile} {arch} {sys}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn both_profiles_deny_containment_syscalls() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                for &sys in CONTAINMENT {
                    if sys.nr(arch).is_none() {
                        continue;
                    }
                    for args in arg_samples() {
                        assert!(
                            denied(eval(
                                profile,
                                arch,
                                Mode::InProcess,
                                Violation::Errno,
                                sys,
                                args
                            )),
                            "{profile} {arch} {sys}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn strict_rust_allowlist_is_allowed() {
        for arch in Arch::ALL {
            for mode in ALL_MODES {
                for &sys in STRICT_RUST_ALLOW {
                    if sys.nr(arch).is_none() {
                        continue;
                    }
                    assert_eq!(
                        eval(
                            Profile::StrictRust,
                            arch,
                            mode,
                            Violation::Errno,
                            sys,
                            [0; 6]
                        ),
                        Action::Allow,
                        "{arch} {sys}"
                    );
                }
            }
        }
    }

    #[test]
    fn strict_rust_has_the_spec_allowlist() {
        let required = [
            Sys::read,
            Sys::write,
            Sys::pread64,
            Sys::pwrite64,
            Sys::close,
            Sys::fstat,
            Sys::newfstatat,
            Sys::statx,
            Sys::lseek,
            Sys::mmap,
            Sys::mprotect,
            Sys::munmap,
            Sys::brk,
            Sys::rt_sigaction,
            Sys::rt_sigprocmask,
            Sys::rt_sigreturn,
            Sys::sigaltstack,
            Sys::futex,
            Sys::clock_gettime,
            Sys::getrandom,
            Sys::getpid,
            Sys::gettid,
            Sys::exit,
            Sys::exit_group,
            Sys::sched_yield,
            Sys::sched_getaffinity,
            Sys::poll,
            Sys::ppoll,
            Sys::epoll_create1,
            Sys::epoll_ctl,
            Sys::epoll_pwait,
            Sys::fcntl,
            Sys::dup,
            Sys::dup3,
            Sys::pipe2,
            Sys::openat,
            Sys::getdents64,
            Sys::readlinkat,
            Sys::prlimit64,
            Sys::rseq,
            Sys::set_tid_address,
            Sys::set_robust_list,
            Sys::madvise,
        ];
        for arch in Arch::ALL {
            for sys in required {
                if sys.nr(arch).is_none() {
                    continue;
                }
                assert_eq!(
                    eval(
                        Profile::StrictRust,
                        arch,
                        Mode::InProcess,
                        Violation::KillProcess,
                        sys,
                        [0; 6]
                    ),
                    Action::Allow,
                    "{arch} {sys}"
                );
            }
        }
    }

    #[test]
    fn strict_rust_never_maps_executable_memory() {
        for arch in Arch::ALL {
            for mode in ALL_MODES {
                for sys in [Sys::mmap, Sys::mprotect, Sys::pkey_mprotect] {
                    for prot in [
                        PROT_EXEC,
                        PROT_EXEC | 1,
                        PROT_EXEC | 3,
                        PROT_EXEC | 7,
                        PROT_EXEC | (1 << 40),
                    ] {
                        let a = eval(
                            Profile::StrictRust,
                            arch,
                            mode,
                            Violation::Errno,
                            sys,
                            [0, 4096, prot, 0x22, 0, 0],
                        );
                        assert_eq!(a, Action::Errno(EPERM), "{arch} {sys} prot={prot:#x}");
                    }
                }
                for prot in [0, 1, 3] {
                    let a = eval(
                        Profile::StrictRust,
                        arch,
                        mode,
                        Violation::KillProcess,
                        Sys::mmap,
                        [0, 4096, prot, 0x22, 0, 0],
                    );
                    assert_eq!(a, Action::Allow);
                    let a = eval(
                        Profile::StrictRust,
                        arch,
                        mode,
                        Violation::KillProcess,
                        Sys::mprotect,
                        [0, 4096, prot, 0, 0, 0],
                    );
                    assert_eq!(a, Action::Allow);
                }
                let a = eval(
                    Profile::StrictRust,
                    arch,
                    mode,
                    Violation::Errno,
                    Sys::personality,
                    [0x0040_0000, 0, 0, 0, 0, 0],
                );
                assert_eq!(a, Action::Errno(EPERM));
            }
        }
    }

    #[test]
    fn strict_rust_in_process_never_execs() {
        for arch in Arch::ALL {
            for &sys in EXEC {
                for args in arg_samples() {
                    assert_eq!(
                        eval(
                            Profile::StrictRust,
                            arch,
                            Mode::InProcess,
                            Violation::Errno,
                            sys,
                            args
                        ),
                        Action::Errno(EPERM)
                    );
                    assert_eq!(
                        eval(
                            Profile::StrictRust,
                            arch,
                            Mode::InProcess,
                            Violation::KillProcess,
                            sys,
                            args
                        ),
                        Action::KillProcess
                    );
                }
            }
        }
    }

    #[test]
    fn strict_rust_launcher_routes_exec_to_supervisor() {
        for arch in Arch::ALL {
            let gate = exec_gate_spec(arch).compile().unwrap();
            for &sys in EXEC {
                let d = SeccompData::new(arch, sys, [0; 6]);
                let profile = eval(
                    Profile::StrictRust,
                    arch,
                    Mode::Launcher,
                    Violation::Errno,
                    sys,
                    [0; 6],
                );
                let gate_action = run_action(&gate, &d).unwrap().unwrap();
                assert_eq!(gate_action, Action::UserNotif);
                assert_eq!(
                    stack_actions(&[profile, gate_action]),
                    Action::UserNotif,
                    "{arch} {sys}"
                );
            }
            let d = SeccompData::new(arch, Sys::socket, [2, 1, 0, 0, 0, 0]);
            let gate_action = run_action(&gate, &d).unwrap().unwrap();
            assert_eq!(gate_action, Action::Allow);
            let profile = eval(
                Profile::StrictRust,
                arch,
                Mode::Launcher,
                Violation::Errno,
                Sys::socket,
                [2, 1, 0, 0, 0, 0],
            );
            assert_eq!(stack_actions(&[profile, gate_action]), Action::Errno(EPERM));
            let foreign = SeccompData::raw(0x4000_0003, 11, [0; 6]);
            assert_eq!(
                run_action(&gate, &foreign).unwrap(),
                Some(Action::KillProcess)
            );
            if arch == Arch::X86_64 {
                let x32 =
                    SeccompData::raw(arch.audit_arch(), (X32_SYSCALL_BIT | 59) as i32, [0; 6]);
                assert_eq!(run_action(&gate, &x32).unwrap(), Some(Action::KillProcess));
            }
        }
    }

    #[test]
    fn strict_rust_threads_but_no_processes() {
        for arch in Arch::ALL {
            let thread = [
                CLONE_THREAD_FLAGS | 0x3d0f00 & !CLONE_NS_MASK,
                0,
                0,
                0,
                0,
                0,
            ];
            assert_eq!(
                eval(
                    Profile::StrictRust,
                    arch,
                    Mode::InProcess,
                    Violation::Errno,
                    Sys::clone,
                    thread
                ),
                Action::Allow
            );
            for flags in [
                17u64,
                CLONE_VM | 17,
                CLONE_THREAD_FLAGS | CLONE_NEWUSER,
                CLONE_THREAD_FLAGS | CLONE_NEWPID,
            ] {
                let a = eval(
                    Profile::StrictRust,
                    arch,
                    Mode::InProcess,
                    Violation::Errno,
                    Sys::clone,
                    [flags, 0, 0, 0, 0, 0],
                );
                assert_eq!(a, Action::Errno(EPERM), "{arch} flags={flags:#x}");
            }
            assert_eq!(
                eval(
                    Profile::StrictRust,
                    arch,
                    Mode::InProcess,
                    Violation::KillProcess,
                    Sys::clone3,
                    [0; 6]
                ),
                Action::Errno(ENOSYS)
            );
            for &sys in FORK {
                if sys.nr(arch).is_some() {
                    assert!(denied(eval(
                        Profile::StrictRust,
                        arch,
                        Mode::InProcess,
                        Violation::Errno,
                        sys,
                        [0; 6]
                    )));
                }
            }
        }
    }

    #[test]
    fn strict_rust_limits_and_prctl() {
        for arch in Arch::ALL {
            let e = |sys, args| {
                eval(
                    Profile::StrictRust,
                    arch,
                    Mode::InProcess,
                    Violation::Errno,
                    sys,
                    args,
                )
            };
            assert_eq!(e(Sys::prlimit64, [0, 7, 0, 0, 0, 0]), Action::Allow);
            assert_eq!(e(Sys::prlimit64, [1, 7, 0, 0, 0, 0]), Action::Errno(EPERM));
            assert_eq!(e(Sys::prctl, [PR_SET_NAME, 0, 0, 0, 0, 0]), Action::Allow);
            assert_eq!(
                e(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0]),
                Action::Errno(EPERM)
            );
            assert_eq!(e(Sys::prctl, [22, 2, 0, 0, 0, 0]), Action::Errno(EPERM));
            assert_eq!(
                e(Sys::prctl, [PR_SET_NAME | (1 << 32), 0, 0, 0, 0, 0]),
                Action::Errno(EPERM)
            );
            assert_eq!(e(Sys::ioctl, [0, 0x5401, 0, 0, 0, 0]), Action::Errno(EPERM));
        }
        let e = |args| {
            eval(
                Profile::StrictRust,
                Arch::X86_64,
                Mode::InProcess,
                Violation::Errno,
                Sys::arch_prctl,
                args,
            )
        };
        assert_eq!(e([ARCH_SET_FS, 0, 0, 0, 0, 0]), Action::Allow);
        assert_eq!(e([0x3001, 0, 0, 0, 0, 0]), Action::Errno(EPERM));
    }

    #[test]
    fn unknown_syscalls_get_the_default() {
        for profile in Profile::ALL {
            for arch in Arch::ALL {
                let prog = filter_spec(profile, arch, Mode::InProcess, Violation::KillProcess)
                    .compile()
                    .unwrap();
                for nr in [syscalls::max_nr(arch) + 1, 999, 0x3fff_ffff] {
                    let d = SeccompData::raw(arch.audit_arch(), nr as i32, [0; 6]);
                    assert_eq!(run_action(&prog, &d).unwrap(), Some(Action::Errno(EPERM)));
                }
            }
        }
    }

    #[test]
    fn jvm_allows_what_openjdk_needs() {
        for arch in Arch::ALL {
            let e = |sys, args| {
                eval(
                    Profile::JvmDecompiler,
                    arch,
                    Mode::Launcher,
                    Violation::KillProcess,
                    sys,
                    args,
                )
            };
            assert_eq!(
                e(Sys::mmap, [0, 4096, PROT_EXEC | 3, 0x22, 0, 0]),
                Action::Allow
            );
            assert_eq!(
                e(Sys::mprotect, [0, 4096, PROT_EXEC | 1, 0, 0, 0]),
                Action::Allow
            );
            assert_eq!(e(Sys::clone3, [0; 6]), Action::Allow);
            assert_eq!(
                e(Sys::clone, [CLONE_THREAD_FLAGS | 0x3d0f00, 0, 0, 0, 0, 0]),
                Action::Allow
            );
            assert_eq!(
                e(Sys::clone, [CLONE_VM | 0x4000 | 17, 0, 0, 0, 0, 0]),
                Action::Allow
            );
            assert_eq!(
                e(Sys::clone, [17 | CLONE_NEWUSER, 0, 0, 0, 0, 0]),
                Action::KillProcess
            );
            assert_eq!(e(Sys::execve, [0; 6]), Action::Allow);
            assert_eq!(e(Sys::execveat, [0; 6]), Action::Allow);
            assert_eq!(e(Sys::wait4, [0; 6]), Action::Allow);
            assert_eq!(e(Sys::prctl, [PR_SET_NAME, 0, 0, 0, 0, 0]), Action::Allow);
            assert_eq!(e(Sys::prctl, [PR_SVE_GET_VL, 0, 0, 0, 0, 0]), Action::Allow);
            assert_eq!(e(Sys::ioctl, [0, 0x541B, 0, 0, 0, 0]), Action::Allow);
            assert_eq!(
                e(Sys::ioctl, [0, TIOCSTI as u64, 0, 0, 0, 0]),
                Action::KillProcess
            );
            assert_eq!(
                e(Sys::ioctl, [0, TIOCSTI as u64 | (7 << 32), 0, 0, 0, 0]),
                Action::KillProcess
            );
            assert_eq!(e(Sys::ptrace, [0; 6]), Action::KillProcess);
            assert_eq!(e(Sys::socket, [1, 1, 0, 0, 0, 0]), Action::KillProcess);
        }
    }

    #[test]
    fn stacking_precedence() {
        assert_eq!(
            stack_actions(&[Action::Allow, Action::UserNotif]),
            Action::UserNotif
        );
        assert_eq!(
            stack_actions(&[Action::UserNotif, Action::Errno(1)]),
            Action::Errno(1)
        );
        assert_eq!(
            stack_actions(&[Action::Errno(1), Action::KillProcess]),
            Action::KillProcess
        );
        assert_eq!(stack_actions(&[Action::Log, Action::Allow]), Action::Log);
        assert_eq!(
            stack_actions(&[Action::Errno(38), Action::Errno(1)]),
            Action::Errno(38)
        );
    }

    #[test]
    fn profile_names() {
        for p in Profile::ALL {
            assert_eq!(p.name().parse::<Profile>().unwrap(), p);
        }
        assert!("bwrap".parse::<Profile>().is_err());
    }
}
