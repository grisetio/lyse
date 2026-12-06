//! Syscall number tables for `aarch64-linux` and `x86_64-linux`.
//!
//! Sources (public Linux kernel UAPI, see `PROVENANCE.md`):
//! - `aarch64`: `include/uapi/asm-generic/unistd.h` (the generic table that
//!   arm64 uses, including the `__ARCH_WANT_RENAMEAT` and
//!   `__ARCH_WANT_NEW_STAT` entries that arm64 enables).
//! - `x86_64`: `arch/x86/entry/syscalls/syscall_64.tbl`, `common` and `64`
//!   ABI rows only. `x32` rows are never allowed (see `bpf.rs`).
//!
//! `None` means the syscall does not exist on that ABI. Filter rules for such
//! syscalls are skipped when compiling for that architecture.

use crate::arch::Arch;
use std::fmt;

macro_rules! syscall_table {
    ($( $variant:ident = $name:literal, $aarch64:expr, $x86_64:expr; )*) => {
        /// A Linux syscall, identified by its kernel name.
        #[allow(non_camel_case_types)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Sys {
            $( #[doc = concat!("`", $name, "`")] $variant, )*
        }

        impl Sys {
            /// Every syscall in the table.
            pub const ALL: &'static [Sys] = &[ $( Sys::$variant, )* ];

            /// The kernel name of the syscall.
            pub const fn name(self) -> &'static str {
                match self { $( Sys::$variant => $name, )* }
            }

            /// The syscall number on `arch`, or `None` when the ABI lacks it.
            pub const fn nr(self, arch: Arch) -> Option<u32> {
                match arch {
                    Arch::Aarch64 => match self { $( Sys::$variant => $aarch64, )* },
                    Arch::X86_64 => match self { $( Sys::$variant => $x86_64, )* },
                }
            }
        }
    };
}

const fn n(v: u32) -> Option<u32> {
    Some(v)
}
const NA: Option<u32> = None;

syscall_table! {
    // File I/O.
    read = "read", n(63), n(0);
    write = "write", n(64), n(1);
    readv = "readv", n(65), n(19);
    writev = "writev", n(66), n(20);
    pread64 = "pread64", n(67), n(17);
    pwrite64 = "pwrite64", n(68), n(18);
    preadv = "preadv", n(69), n(295);
    pwritev = "pwritev", n(70), n(296);
    preadv2 = "preadv2", n(286), n(327);
    pwritev2 = "pwritev2", n(287), n(328);
    open = "open", NA, n(2);
    openat = "openat", n(56), n(257);
    openat2 = "openat2", n(437), n(437);
    creat = "creat", NA, n(85);
    close = "close", n(57), n(3);
    close_range = "close_range", n(436), n(436);
    stat = "stat", NA, n(4);
    fstat = "fstat", n(80), n(5);
    lstat = "lstat", NA, n(6);
    newfstatat = "newfstatat", n(79), n(262);
    statx = "statx", n(291), n(332);
    statfs = "statfs", n(43), n(137);
    fstatfs = "fstatfs", n(44), n(138);
    lseek = "lseek", n(62), n(8);
    ioctl = "ioctl", n(29), n(16);
    access = "access", NA, n(21);
    faccessat = "faccessat", n(48), n(269);
    faccessat2 = "faccessat2", n(439), n(439);
    pipe = "pipe", NA, n(22);
    pipe2 = "pipe2", n(59), n(293);
    dup = "dup", n(23), n(32);
    dup2 = "dup2", NA, n(33);
    dup3 = "dup3", n(24), n(292);
    fcntl = "fcntl", n(25), n(72);
    flock = "flock", n(32), n(73);
    fsync = "fsync", n(82), n(74);
    fdatasync = "fdatasync", n(83), n(75);
    truncate = "truncate", n(45), n(76);
    ftruncate = "ftruncate", n(46), n(77);
    fallocate = "fallocate", n(47), n(285);
    fadvise64 = "fadvise64", n(223), n(221);
    getdents = "getdents", NA, n(78);
    getdents64 = "getdents64", n(61), n(217);
    getcwd = "getcwd", n(17), n(79);
    chdir = "chdir", n(49), n(80);
    fchdir = "fchdir", n(50), n(81);
    rename = "rename", NA, n(82);
    renameat = "renameat", n(38), n(264);
    renameat2 = "renameat2", n(276), n(316);
    mkdir = "mkdir", NA, n(83);
    mkdirat = "mkdirat", n(34), n(258);
    rmdir = "rmdir", NA, n(84);
    unlink = "unlink", NA, n(87);
    unlinkat = "unlinkat", n(35), n(263);
    readlink = "readlink", NA, n(89);
    readlinkat = "readlinkat", n(78), n(267);
    chmod = "chmod", NA, n(90);
    fchmod = "fchmod", n(52), n(91);
    fchmodat = "fchmodat", n(53), n(268);
    umask = "umask", n(166), n(95);
    utimensat = "utimensat", n(88), n(280);
    sendfile = "sendfile", n(71), n(40);
    copy_file_range = "copy_file_range", n(285), n(326);
    mknod = "mknod", NA, n(133);
    mknodat = "mknodat", n(33), n(259);
    name_to_handle_at = "name_to_handle_at", n(264), n(303);
    open_by_handle_at = "open_by_handle_at", n(265), n(304);

    // Polling and events.
    select = "select", NA, n(23);
    pselect6 = "pselect6", n(72), n(270);
    poll = "poll", NA, n(7);
    ppoll = "ppoll", n(73), n(271);
    epoll_create = "epoll_create", NA, n(213);
    epoll_create1 = "epoll_create1", n(20), n(291);
    epoll_ctl = "epoll_ctl", n(21), n(233);
    epoll_wait = "epoll_wait", NA, n(232);
    epoll_pwait = "epoll_pwait", n(22), n(281);
    epoll_pwait2 = "epoll_pwait2", n(441), n(441);
    eventfd2 = "eventfd2", n(19), n(290);

    // Memory.
    mmap = "mmap", n(222), n(9);
    mprotect = "mprotect", n(226), n(10);
    munmap = "munmap", n(215), n(11);
    mremap = "mremap", n(216), n(25);
    madvise = "madvise", n(233), n(28);
    msync = "msync", n(227), n(26);
    mincore = "mincore", n(232), n(27);
    brk = "brk", n(214), n(12);
    membarrier = "membarrier", n(283), n(324);
    memfd_create = "memfd_create", n(279), n(319);
    mseal = "mseal", n(462), n(462);
    pkey_mprotect = "pkey_mprotect", n(288), n(329);
    pkey_alloc = "pkey_alloc", n(289), n(330);
    pkey_free = "pkey_free", n(290), n(331);
    get_mempolicy = "get_mempolicy", n(236), n(239);
    set_mempolicy = "set_mempolicy", n(237), n(238);
    mbind = "mbind", n(235), n(237);
    migrate_pages = "migrate_pages", n(238), n(256);
    move_pages = "move_pages", n(239), n(279);
    userfaultfd = "userfaultfd", n(282), n(323);

    // Signals.
    rt_sigaction = "rt_sigaction", n(134), n(13);
    rt_sigprocmask = "rt_sigprocmask", n(135), n(14);
    rt_sigreturn = "rt_sigreturn", n(139), n(15);
    rt_sigpending = "rt_sigpending", n(136), n(127);
    rt_sigtimedwait = "rt_sigtimedwait", n(137), n(128);
    rt_sigqueueinfo = "rt_sigqueueinfo", n(138), n(129);
    rt_sigsuspend = "rt_sigsuspend", n(133), n(130);
    rt_tgsigqueueinfo = "rt_tgsigqueueinfo", n(240), n(297);
    sigaltstack = "sigaltstack", n(132), n(131);
    pause = "pause", NA, n(34);
    kill = "kill", n(129), n(62);
    tkill = "tkill", n(130), n(200);
    tgkill = "tgkill", n(131), n(234);
    pidfd_send_signal = "pidfd_send_signal", n(424), n(424);

    // Scheduling, time, and threads.
    sched_yield = "sched_yield", n(124), n(24);
    sched_getaffinity = "sched_getaffinity", n(123), n(204);
    sched_setaffinity = "sched_setaffinity", n(122), n(203);
    sched_getparam = "sched_getparam", n(121), n(143);
    sched_getscheduler = "sched_getscheduler", n(120), n(145);
    sched_setscheduler = "sched_setscheduler", n(119), n(144);
    sched_get_priority_max = "sched_get_priority_max", n(125), n(146);
    sched_get_priority_min = "sched_get_priority_min", n(126), n(147);
    getpriority = "getpriority", n(141), n(140);
    setpriority = "setpriority", n(140), n(141);
    nanosleep = "nanosleep", n(101), n(35);
    clock_nanosleep = "clock_nanosleep", n(115), n(230);
    clock_gettime = "clock_gettime", n(113), n(228);
    clock_getres = "clock_getres", n(114), n(229);
    clock_settime = "clock_settime", n(112), n(227);
    clock_adjtime = "clock_adjtime", n(266), n(305);
    gettimeofday = "gettimeofday", n(169), n(96);
    settimeofday = "settimeofday", n(170), n(164);
    adjtimex = "adjtimex", n(171), n(159);
    time = "time", NA, n(201);
    times = "times", n(153), n(100);
    getitimer = "getitimer", n(102), n(36);
    setitimer = "setitimer", n(103), n(38);
    futex = "futex", n(98), n(202);
    futex_waitv = "futex_waitv", n(449), n(449);
    set_tid_address = "set_tid_address", n(96), n(218);
    set_robust_list = "set_robust_list", n(99), n(273);
    get_robust_list = "get_robust_list", n(100), n(274);
    rseq = "rseq", n(293), n(334);
    restart_syscall = "restart_syscall", n(128), n(219);
    getcpu = "getcpu", n(168), n(309);

    // Processes.
    clone = "clone", n(220), n(56);
    clone3 = "clone3", n(435), n(435);
    fork = "fork", NA, n(57);
    vfork = "vfork", NA, n(58);
    execve = "execve", n(221), n(59);
    execveat = "execveat", n(281), n(322);
    exit = "exit", n(93), n(60);
    exit_group = "exit_group", n(94), n(231);
    wait4 = "wait4", n(260), n(61);
    waitid = "waitid", n(95), n(247);
    pidfd_open = "pidfd_open", n(434), n(434);
    pidfd_getfd = "pidfd_getfd", n(438), n(438);
    kcmp = "kcmp", n(272), n(312);
    ptrace = "ptrace", n(117), n(101);
    process_vm_readv = "process_vm_readv", n(270), n(310);
    process_vm_writev = "process_vm_writev", n(271), n(311);
    prctl = "prctl", n(167), n(157);
    arch_prctl = "arch_prctl", NA, n(158);
    personality = "personality", n(92), n(135);
    seccomp = "seccomp", n(277), n(317);

    // Identity and limits.
    getpid = "getpid", n(172), n(39);
    getppid = "getppid", n(173), n(110);
    gettid = "gettid", n(178), n(186);
    getuid = "getuid", n(174), n(102);
    geteuid = "geteuid", n(175), n(107);
    getgid = "getgid", n(176), n(104);
    getegid = "getegid", n(177), n(108);
    getresuid = "getresuid", n(148), n(118);
    getresgid = "getresgid", n(150), n(120);
    getgroups = "getgroups", n(158), n(115);
    getpgid = "getpgid", n(155), n(121);
    getpgrp = "getpgrp", NA, n(111);
    getsid = "getsid", n(156), n(124);
    setsid = "setsid", n(157), n(112);
    setuid = "setuid", n(146), n(105);
    setgid = "setgid", n(144), n(106);
    setgroups = "setgroups", n(159), n(116);
    setresuid = "setresuid", n(147), n(117);
    setresgid = "setresgid", n(149), n(119);
    uname = "uname", n(160), n(63);
    sysinfo = "sysinfo", n(179), n(99);
    getrandom = "getrandom", n(278), n(318);
    getrlimit = "getrlimit", n(163), n(97);
    setrlimit = "setrlimit", n(164), n(160);
    prlimit64 = "prlimit64", n(261), n(302);
    getrusage = "getrusage", n(165), n(98);

    // Networking.
    socket = "socket", n(198), n(41);
    socketpair = "socketpair", n(199), n(53);
    connect = "connect", n(203), n(42);
    accept = "accept", n(202), n(43);
    accept4 = "accept4", n(242), n(288);
    sendto = "sendto", n(206), n(44);
    recvfrom = "recvfrom", n(207), n(45);
    sendmsg = "sendmsg", n(211), n(46);
    recvmsg = "recvmsg", n(212), n(47);
    sendmmsg = "sendmmsg", n(269), n(307);
    recvmmsg = "recvmmsg", n(243), n(299);
    shutdown = "shutdown", n(210), n(48);
    bind = "bind", n(200), n(49);
    listen = "listen", n(201), n(50);
    getsockname = "getsockname", n(204), n(51);
    getpeername = "getpeername", n(205), n(52);
    setsockopt = "setsockopt", n(208), n(54);
    getsockopt = "getsockopt", n(209), n(55);

    // Namespaces, mounts, and system administration.
    mount = "mount", n(40), n(165);
    umount2 = "umount2", n(39), n(166);
    pivot_root = "pivot_root", n(41), n(155);
    chroot = "chroot", n(51), n(161);
    unshare = "unshare", n(97), n(272);
    setns = "setns", n(268), n(308);
    open_tree = "open_tree", n(428), n(428);
    move_mount = "move_mount", n(429), n(429);
    fsopen = "fsopen", n(430), n(430);
    fsconfig = "fsconfig", n(431), n(431);
    fsmount = "fsmount", n(432), n(432);
    fspick = "fspick", n(433), n(433);
    mount_setattr = "mount_setattr", n(442), n(442);
    bpf = "bpf", n(280), n(321);
    perf_event_open = "perf_event_open", n(241), n(298);
    io_uring_setup = "io_uring_setup", n(425), n(425);
    io_uring_enter = "io_uring_enter", n(426), n(426);
    io_uring_register = "io_uring_register", n(427), n(427);
    keyctl = "keyctl", n(219), n(250);
    add_key = "add_key", n(217), n(248);
    request_key = "request_key", n(218), n(249);
    kexec_load = "kexec_load", n(104), n(246);
    kexec_file_load = "kexec_file_load", n(294), n(320);
    init_module = "init_module", n(105), n(175);
    finit_module = "finit_module", n(273), n(313);
    delete_module = "delete_module", n(106), n(176);
    reboot = "reboot", n(142), n(169);
    swapon = "swapon", n(224), n(167);
    swapoff = "swapoff", n(225), n(168);
    acct = "acct", n(89), n(163);
    syslog = "syslog", n(116), n(103);
    sethostname = "sethostname", n(161), n(170);
    setdomainname = "setdomainname", n(162), n(171);
    quotactl = "quotactl", n(60), n(179);
    fanotify_init = "fanotify_init", n(262), n(300);
    lookup_dcookie = "lookup_dcookie", n(18), n(212);
    vhangup = "vhangup", n(58), n(153);
    iopl = "iopl", NA, n(172);
    ioperm = "ioperm", NA, n(173);
    modify_ldt = "modify_ldt", NA, n(154);
    uselib = "uselib", NA, n(134);
    landlock_create_ruleset = "landlock_create_ruleset", n(444), n(444);
    landlock_add_rule = "landlock_add_rule", n(445), n(445);
    landlock_restrict_self = "landlock_restrict_self", n(446), n(446);
}

impl fmt::Display for Sys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Sys {
    /// Look a syscall up by its kernel name.
    pub fn from_name(name: &str) -> Option<Sys> {
        Sys::ALL.iter().copied().find(|s| s.name() == name)
    }

    /// Reverse lookup: the syscall that has number `nr` on `arch`.
    pub fn from_nr(arch: Arch, nr: u32) -> Option<Sys> {
        Sys::ALL.iter().copied().find(|s| s.nr(arch) == Some(nr))
    }
}

/// Highest syscall number in the table for `arch`.
pub fn max_nr(arch: Arch) -> u32 {
    Sys::ALL
        .iter()
        .filter_map(|s| s.nr(arch))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn numbers_are_unique_per_arch() {
        for arch in Arch::ALL {
            let mut seen: HashMap<u32, Sys> = HashMap::new();
            for &sys in Sys::ALL {
                if let Some(nr) = sys.nr(arch) {
                    if let Some(prev) = seen.insert(nr, sys) {
                        panic!("{arch}: {prev} and {sys} share number {nr}");
                    }
                }
            }
        }
    }

    #[test]
    fn names_are_unique_and_round_trip() {
        let mut names = std::collections::HashSet::new();
        for &sys in Sys::ALL {
            assert!(names.insert(sys.name()), "duplicate name {}", sys.name());
            assert_eq!(Sys::from_name(sys.name()), Some(sys));
        }
    }

    #[test]
    fn spot_checks_from_uapi() {
        // asm-generic/unistd.h
        assert_eq!(Sys::read.nr(Arch::Aarch64), Some(63));
        assert_eq!(Sys::openat.nr(Arch::Aarch64), Some(56));
        assert_eq!(Sys::mmap.nr(Arch::Aarch64), Some(222));
        assert_eq!(Sys::mprotect.nr(Arch::Aarch64), Some(226));
        assert_eq!(Sys::socket.nr(Arch::Aarch64), Some(198));
        assert_eq!(Sys::execve.nr(Arch::Aarch64), Some(221));
        assert_eq!(Sys::clone3.nr(Arch::Aarch64), Some(435));
        assert_eq!(Sys::open.nr(Arch::Aarch64), None);
        assert_eq!(Sys::poll.nr(Arch::Aarch64), None);
        // syscall_64.tbl
        assert_eq!(Sys::read.nr(Arch::X86_64), Some(0));
        assert_eq!(Sys::mmap.nr(Arch::X86_64), Some(9));
        assert_eq!(Sys::mprotect.nr(Arch::X86_64), Some(10));
        assert_eq!(Sys::socket.nr(Arch::X86_64), Some(41));
        assert_eq!(Sys::execve.nr(Arch::X86_64), Some(59));
        assert_eq!(Sys::execveat.nr(Arch::X86_64), Some(322));
        assert_eq!(Sys::arch_prctl.nr(Arch::X86_64), Some(158));
        assert_eq!(Sys::rseq.nr(Arch::X86_64), Some(334));
    }

    #[test]
    fn reverse_lookup() {
        assert_eq!(Sys::from_nr(Arch::X86_64, 59), Some(Sys::execve));
        assert_eq!(Sys::from_nr(Arch::Aarch64, 221), Some(Sys::execve));
        assert_eq!(Sys::from_nr(Arch::Aarch64, 9999), None);
        assert_eq!(max_nr(Arch::Aarch64), 462);
    }

    /// On a Linux build, compare every entry for the native ABI with the
    /// `SYS_*` constants that the `libc` crate exports.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_table_matches_libc() {
        let arch = Arch::native().expect("supported architecture");
        let mut checked = 0;
        for (sys, nr) in libc_numbers() {
            assert_eq!(sys.nr(arch), Some(nr as u32), "{sys} on {arch}");
            checked += 1;
        }
        assert!(checked > 100);
    }

    #[cfg(target_os = "linux")]
    fn libc_numbers() -> Vec<(Sys, libc::c_long)> {
        let v = vec![
            (Sys::read, libc::SYS_read),
            (Sys::write, libc::SYS_write),
            (Sys::readv, libc::SYS_readv),
            (Sys::writev, libc::SYS_writev),
            (Sys::pread64, libc::SYS_pread64),
            (Sys::pwrite64, libc::SYS_pwrite64),
            (Sys::preadv, libc::SYS_preadv),
            (Sys::pwritev, libc::SYS_pwritev),
            (Sys::preadv2, libc::SYS_preadv2),
            (Sys::pwritev2, libc::SYS_pwritev2),
            (Sys::openat, libc::SYS_openat),
            (Sys::openat2, libc::SYS_openat2),
            (Sys::close, libc::SYS_close),
            (Sys::close_range, libc::SYS_close_range),
            (Sys::fstat, libc::SYS_fstat),
            (Sys::newfstatat, libc::SYS_newfstatat),
            (Sys::statx, libc::SYS_statx),
            (Sys::statfs, libc::SYS_statfs),
            (Sys::fstatfs, libc::SYS_fstatfs),
            (Sys::lseek, libc::SYS_lseek),
            (Sys::ioctl, libc::SYS_ioctl),
            (Sys::faccessat, libc::SYS_faccessat),
            (Sys::faccessat2, libc::SYS_faccessat2),
            (Sys::pipe2, libc::SYS_pipe2),
            (Sys::dup, libc::SYS_dup),
            (Sys::dup3, libc::SYS_dup3),
            (Sys::fcntl, libc::SYS_fcntl),
            (Sys::flock, libc::SYS_flock),
            (Sys::fsync, libc::SYS_fsync),
            (Sys::fdatasync, libc::SYS_fdatasync),
            (Sys::truncate, libc::SYS_truncate),
            (Sys::ftruncate, libc::SYS_ftruncate),
            (Sys::fallocate, libc::SYS_fallocate),
            (Sys::fadvise64, libc::SYS_fadvise64),
            (Sys::getdents64, libc::SYS_getdents64),
            (Sys::getcwd, libc::SYS_getcwd),
            (Sys::chdir, libc::SYS_chdir),
            (Sys::fchdir, libc::SYS_fchdir),
            (Sys::renameat, libc::SYS_renameat),
            (Sys::renameat2, libc::SYS_renameat2),
            (Sys::mkdirat, libc::SYS_mkdirat),
            (Sys::unlinkat, libc::SYS_unlinkat),
            (Sys::readlinkat, libc::SYS_readlinkat),
            (Sys::fchmod, libc::SYS_fchmod),
            (Sys::fchmodat, libc::SYS_fchmodat),
            (Sys::umask, libc::SYS_umask),
            (Sys::utimensat, libc::SYS_utimensat),
            (Sys::sendfile, libc::SYS_sendfile),
            (Sys::copy_file_range, libc::SYS_copy_file_range),
            (Sys::mknodat, libc::SYS_mknodat),
            (Sys::name_to_handle_at, libc::SYS_name_to_handle_at),
            (Sys::open_by_handle_at, libc::SYS_open_by_handle_at),
            (Sys::pselect6, libc::SYS_pselect6),
            (Sys::ppoll, libc::SYS_ppoll),
            (Sys::epoll_create1, libc::SYS_epoll_create1),
            (Sys::epoll_ctl, libc::SYS_epoll_ctl),
            (Sys::epoll_pwait, libc::SYS_epoll_pwait),
            (Sys::epoll_pwait2, libc::SYS_epoll_pwait2),
            (Sys::eventfd2, libc::SYS_eventfd2),
            (Sys::mmap, libc::SYS_mmap),
            (Sys::mprotect, libc::SYS_mprotect),
            (Sys::munmap, libc::SYS_munmap),
            (Sys::mremap, libc::SYS_mremap),
            (Sys::madvise, libc::SYS_madvise),
            (Sys::msync, libc::SYS_msync),
            (Sys::mincore, libc::SYS_mincore),
            (Sys::brk, libc::SYS_brk),
            (Sys::membarrier, libc::SYS_membarrier),
            (Sys::memfd_create, libc::SYS_memfd_create),
            (Sys::pkey_mprotect, libc::SYS_pkey_mprotect),
            (Sys::pkey_alloc, libc::SYS_pkey_alloc),
            (Sys::pkey_free, libc::SYS_pkey_free),
            (Sys::get_mempolicy, libc::SYS_get_mempolicy),
            (Sys::set_mempolicy, libc::SYS_set_mempolicy),
            (Sys::mbind, libc::SYS_mbind),
            (Sys::migrate_pages, libc::SYS_migrate_pages),
            (Sys::move_pages, libc::SYS_move_pages),
            (Sys::userfaultfd, libc::SYS_userfaultfd),
            (Sys::rt_sigaction, libc::SYS_rt_sigaction),
            (Sys::rt_sigprocmask, libc::SYS_rt_sigprocmask),
            (Sys::rt_sigreturn, libc::SYS_rt_sigreturn),
            (Sys::rt_sigpending, libc::SYS_rt_sigpending),
            (Sys::rt_sigtimedwait, libc::SYS_rt_sigtimedwait),
            (Sys::rt_sigqueueinfo, libc::SYS_rt_sigqueueinfo),
            (Sys::rt_sigsuspend, libc::SYS_rt_sigsuspend),
            (Sys::rt_tgsigqueueinfo, libc::SYS_rt_tgsigqueueinfo),
            (Sys::sigaltstack, libc::SYS_sigaltstack),
            (Sys::kill, libc::SYS_kill),
            (Sys::tkill, libc::SYS_tkill),
            (Sys::tgkill, libc::SYS_tgkill),
            (Sys::pidfd_send_signal, libc::SYS_pidfd_send_signal),
            (Sys::sched_yield, libc::SYS_sched_yield),
            (Sys::sched_getaffinity, libc::SYS_sched_getaffinity),
            (Sys::sched_setaffinity, libc::SYS_sched_setaffinity),
            (Sys::sched_getparam, libc::SYS_sched_getparam),
            (Sys::sched_getscheduler, libc::SYS_sched_getscheduler),
            (Sys::sched_setscheduler, libc::SYS_sched_setscheduler),
            (
                Sys::sched_get_priority_max,
                libc::SYS_sched_get_priority_max,
            ),
            (
                Sys::sched_get_priority_min,
                libc::SYS_sched_get_priority_min,
            ),
            (Sys::getpriority, libc::SYS_getpriority),
            (Sys::setpriority, libc::SYS_setpriority),
            (Sys::nanosleep, libc::SYS_nanosleep),
            (Sys::clock_nanosleep, libc::SYS_clock_nanosleep),
            (Sys::clock_gettime, libc::SYS_clock_gettime),
            (Sys::clock_getres, libc::SYS_clock_getres),
            (Sys::clock_settime, libc::SYS_clock_settime),
            (Sys::clock_adjtime, libc::SYS_clock_adjtime),
            (Sys::gettimeofday, libc::SYS_gettimeofday),
            (Sys::settimeofday, libc::SYS_settimeofday),
            (Sys::adjtimex, libc::SYS_adjtimex),
            (Sys::times, libc::SYS_times),
            (Sys::getitimer, libc::SYS_getitimer),
            (Sys::setitimer, libc::SYS_setitimer),
            (Sys::futex, libc::SYS_futex),
            (Sys::futex_waitv, libc::SYS_futex_waitv),
            (Sys::set_tid_address, libc::SYS_set_tid_address),
            (Sys::set_robust_list, libc::SYS_set_robust_list),
            (Sys::get_robust_list, libc::SYS_get_robust_list),
            (Sys::rseq, libc::SYS_rseq),
            (Sys::restart_syscall, libc::SYS_restart_syscall),
            (Sys::getcpu, libc::SYS_getcpu),
            (Sys::clone, libc::SYS_clone),
            (Sys::clone3, libc::SYS_clone3),
            (Sys::execve, libc::SYS_execve),
            (Sys::execveat, libc::SYS_execveat),
            (Sys::exit, libc::SYS_exit),
            (Sys::exit_group, libc::SYS_exit_group),
            (Sys::wait4, libc::SYS_wait4),
            (Sys::waitid, libc::SYS_waitid),
            (Sys::pidfd_open, libc::SYS_pidfd_open),
            (Sys::pidfd_getfd, libc::SYS_pidfd_getfd),
            (Sys::kcmp, libc::SYS_kcmp),
            (Sys::ptrace, libc::SYS_ptrace),
            (Sys::process_vm_readv, libc::SYS_process_vm_readv),
            (Sys::process_vm_writev, libc::SYS_process_vm_writev),
            (Sys::prctl, libc::SYS_prctl),
            (Sys::personality, libc::SYS_personality),
            (Sys::seccomp, libc::SYS_seccomp),
            (Sys::getpid, libc::SYS_getpid),
            (Sys::getppid, libc::SYS_getppid),
            (Sys::gettid, libc::SYS_gettid),
            (Sys::getuid, libc::SYS_getuid),
            (Sys::geteuid, libc::SYS_geteuid),
            (Sys::getgid, libc::SYS_getgid),
            (Sys::getegid, libc::SYS_getegid),
            (Sys::getresuid, libc::SYS_getresuid),
            (Sys::getresgid, libc::SYS_getresgid),
            (Sys::getgroups, libc::SYS_getgroups),
            (Sys::getpgid, libc::SYS_getpgid),
            (Sys::getsid, libc::SYS_getsid),
            (Sys::setsid, libc::SYS_setsid),
            (Sys::setuid, libc::SYS_setuid),
            (Sys::setgid, libc::SYS_setgid),
            (Sys::setgroups, libc::SYS_setgroups),
            (Sys::setresuid, libc::SYS_setresuid),
            (Sys::setresgid, libc::SYS_setresgid),
            (Sys::uname, libc::SYS_uname),
            (Sys::sysinfo, libc::SYS_sysinfo),
            (Sys::getrandom, libc::SYS_getrandom),
            (Sys::getrlimit, libc::SYS_getrlimit),
            (Sys::setrlimit, libc::SYS_setrlimit),
            (Sys::prlimit64, libc::SYS_prlimit64),
            (Sys::getrusage, libc::SYS_getrusage),
            (Sys::socket, libc::SYS_socket),
            (Sys::socketpair, libc::SYS_socketpair),
            (Sys::connect, libc::SYS_connect),
            (Sys::accept, libc::SYS_accept),
            (Sys::accept4, libc::SYS_accept4),
            (Sys::sendto, libc::SYS_sendto),
            (Sys::recvfrom, libc::SYS_recvfrom),
            (Sys::sendmsg, libc::SYS_sendmsg),
            (Sys::recvmsg, libc::SYS_recvmsg),
            (Sys::sendmmsg, libc::SYS_sendmmsg),
            (Sys::recvmmsg, libc::SYS_recvmmsg),
            (Sys::shutdown, libc::SYS_shutdown),
            (Sys::bind, libc::SYS_bind),
            (Sys::listen, libc::SYS_listen),
            (Sys::getsockname, libc::SYS_getsockname),
            (Sys::getpeername, libc::SYS_getpeername),
            (Sys::setsockopt, libc::SYS_setsockopt),
            (Sys::getsockopt, libc::SYS_getsockopt),
            (Sys::mount, libc::SYS_mount),
            (Sys::umount2, libc::SYS_umount2),
            (Sys::pivot_root, libc::SYS_pivot_root),
            (Sys::chroot, libc::SYS_chroot),
            (Sys::unshare, libc::SYS_unshare),
            (Sys::setns, libc::SYS_setns),
            (Sys::open_tree, libc::SYS_open_tree),
            (Sys::move_mount, libc::SYS_move_mount),
            (Sys::fsopen, libc::SYS_fsopen),
            (Sys::fsconfig, libc::SYS_fsconfig),
            (Sys::fsmount, libc::SYS_fsmount),
            (Sys::fspick, libc::SYS_fspick),
            (Sys::mount_setattr, libc::SYS_mount_setattr),
            (Sys::bpf, libc::SYS_bpf),
            (Sys::perf_event_open, libc::SYS_perf_event_open),
            (Sys::io_uring_setup, libc::SYS_io_uring_setup),
            (Sys::io_uring_enter, libc::SYS_io_uring_enter),
            (Sys::io_uring_register, libc::SYS_io_uring_register),
            (Sys::keyctl, libc::SYS_keyctl),
            (Sys::add_key, libc::SYS_add_key),
            (Sys::request_key, libc::SYS_request_key),
            (Sys::kexec_load, libc::SYS_kexec_load),
            // kexec_file_load is missing from libc's musl tables; checked against glibc.
            (Sys::init_module, libc::SYS_init_module),
            (Sys::finit_module, libc::SYS_finit_module),
            (Sys::delete_module, libc::SYS_delete_module),
            (Sys::reboot, libc::SYS_reboot),
            (Sys::swapon, libc::SYS_swapon),
            (Sys::swapoff, libc::SYS_swapoff),
            (Sys::acct, libc::SYS_acct),
            (Sys::syslog, libc::SYS_syslog),
            (Sys::sethostname, libc::SYS_sethostname),
            (Sys::setdomainname, libc::SYS_setdomainname),
            (Sys::quotactl, libc::SYS_quotactl),
            (Sys::fanotify_init, libc::SYS_fanotify_init),
            (Sys::lookup_dcookie, libc::SYS_lookup_dcookie),
            (Sys::vhangup, libc::SYS_vhangup),
            (
                Sys::landlock_create_ruleset,
                libc::SYS_landlock_create_ruleset,
            ),
            (Sys::landlock_add_rule, libc::SYS_landlock_add_rule),
            (
                Sys::landlock_restrict_self,
                libc::SYS_landlock_restrict_self,
            ),
        ];
        #[cfg(target_arch = "x86_64")]
        let v = {
            let mut v = v;
            v.extend([
                (Sys::open, libc::SYS_open),
                (Sys::creat, libc::SYS_creat),
                (Sys::stat, libc::SYS_stat),
                (Sys::lstat, libc::SYS_lstat),
                (Sys::access, libc::SYS_access),
                (Sys::pipe, libc::SYS_pipe),
                (Sys::dup2, libc::SYS_dup2),
                (Sys::getdents, libc::SYS_getdents),
                (Sys::rename, libc::SYS_rename),
                (Sys::mkdir, libc::SYS_mkdir),
                (Sys::rmdir, libc::SYS_rmdir),
                (Sys::unlink, libc::SYS_unlink),
                (Sys::readlink, libc::SYS_readlink),
                (Sys::chmod, libc::SYS_chmod),
                (Sys::mknod, libc::SYS_mknod),
                (Sys::select, libc::SYS_select),
                (Sys::poll, libc::SYS_poll),
                (Sys::epoll_create, libc::SYS_epoll_create),
                (Sys::epoll_wait, libc::SYS_epoll_wait),
                (Sys::pause, libc::SYS_pause),
                (Sys::time, libc::SYS_time),
                (Sys::fork, libc::SYS_fork),
                (Sys::vfork, libc::SYS_vfork),
                (Sys::arch_prctl, libc::SYS_arch_prctl),
                (Sys::getpgrp, libc::SYS_getpgrp),
                (Sys::iopl, libc::SYS_iopl),
                (Sys::ioperm, libc::SYS_ioperm),
                (Sys::modify_ldt, libc::SYS_modify_ldt),
                (Sys::uselib, libc::SYS_uselib),
            ]);
            v
        };
        v
    }
}
