use crate::arch::Arch;
use crate::syscalls::Sys;
use std::collections::HashSet;
use std::fmt;

pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;

pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_IND: u16 = 0x40;
pub const BPF_MEM: u16 = 0x60;
pub const BPF_LEN: u16 = 0x80;

pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xa0;

pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;
pub const BPF_A: u16 = 0x10;

pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

pub const BPF_MAXINSNS: usize = 4096;
pub const BPF_MEMWORDS: u32 = 16;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

pub const SECCOMP_DATA_SIZE: u32 = 64;
pub const OFF_NR: u32 = 0;
pub const OFF_ARCH: u32 = 4;
pub const OFF_IP: u32 = 8;
pub const OFF_ARGS: u32 = 16;

pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

pub const EPERM: u16 = 1;
pub const ENOENT: u16 = 2;
pub const EACCES: u16 = 13;
pub const ENOSYS: u16 = 38;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn stmt(code: u16, k: u32) -> Self {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        SockFilter { code, jt, jf, k }
    }

    pub const fn load(offset: u32) -> Self {
        Self::stmt(BPF_LD | BPF_W | BPF_ABS, offset)
    }

    pub const fn ret(value: u32) -> Self {
        Self::stmt(BPF_RET | BPF_K, value)
    }

    pub const fn and(mask: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_AND | BPF_K, mask)
    }

    pub const fn jeq(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf)
    }

    pub const fn jge(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGE | BPF_K, k, jt, jf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Allow,
    Errno(u16),
    KillProcess,
    KillThread,
    Trap,
    Log,
    UserNotif,
}

impl Action {
    pub const fn ret_value(self) -> u32 {
        match self {
            Action::Allow => SECCOMP_RET_ALLOW,
            Action::Errno(e) => SECCOMP_RET_ERRNO | e as u32,
            Action::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Action::KillThread => SECCOMP_RET_KILL_THREAD,
            Action::Trap => SECCOMP_RET_TRAP,
            Action::Log => SECCOMP_RET_LOG,
            Action::UserNotif => SECCOMP_RET_USER_NOTIF,
        }
    }

    pub const fn from_ret_value(v: u32) -> Option<Action> {
        match v & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_ALLOW => Some(Action::Allow),
            SECCOMP_RET_ERRNO => Some(Action::Errno((v & SECCOMP_RET_DATA) as u16)),
            SECCOMP_RET_KILL_PROCESS => Some(Action::KillProcess),
            SECCOMP_RET_KILL_THREAD => Some(Action::KillThread),
            SECCOMP_RET_TRAP => Some(Action::Trap),
            SECCOMP_RET_LOG => Some(Action::Log),
            SECCOMP_RET_USER_NOTIF => Some(Action::UserNotif),
            _ => None,
        }
    }

    pub const fn permits(self) -> bool {
        matches!(self, Action::Allow | Action::Log)
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Allow => f.write_str("allow"),
            Action::Errno(e) => write!(f, "errno({e})"),
            Action::KillProcess => f.write_str("kill-process"),
            Action::KillThread => f.write_str("kill-thread"),
            Action::Trap => f.write_str("trap"),
            Action::Log => f.write_str("log"),
            Action::UserNotif => f.write_str("user-notif"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArgCheck {
    pub index: u8,
    pub mask: u64,
    pub value: u64,
}

impl ArgCheck {
    pub const fn eq(index: u8, value: u64) -> Self {
        ArgCheck {
            index,
            mask: u64::MAX,
            value,
        }
    }

    pub const fn eq32(index: u8, value: u32) -> Self {
        ArgCheck {
            index,
            mask: 0xffff_ffff,
            value: value as u64,
        }
    }

    pub const fn masked(index: u8, mask: u64, value: u64) -> Self {
        ArgCheck { index, mask, value }
    }

    pub const fn bits_clear(index: u8, bits: u64) -> Self {
        ArgCheck {
            index,
            mask: bits,
            value: 0,
        }
    }

    pub fn matches(&self, args: &[u64; 6]) -> bool {
        args[self.index as usize] & self.mask == self.value
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    pub all_of: Vec<ArgCheck>,
    pub action: Action,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallRule {
    pub sys: Sys,
    pub clauses: Vec<Clause>,
    pub otherwise: Action,
}

impl SyscallRule {
    pub fn allow(sys: Sys) -> Self {
        SyscallRule {
            sys,
            clauses: Vec::new(),
            otherwise: Action::Allow,
        }
    }

    pub fn always(sys: Sys, action: Action) -> Self {
        SyscallRule {
            sys,
            clauses: Vec::new(),
            otherwise: action,
        }
    }

    pub fn allow_if(sys: Sys, checks: Vec<ArgCheck>, deny: Action) -> Self {
        SyscallRule {
            sys,
            clauses: vec![Clause {
                all_of: checks,
                action: Action::Allow,
            }],
            otherwise: deny,
        }
    }

    pub fn allow_any(sys: Sys, alternatives: Vec<Vec<ArgCheck>>, deny: Action) -> Self {
        SyscallRule {
            sys,
            clauses: alternatives
                .into_iter()
                .map(|all_of| Clause {
                    all_of,
                    action: Action::Allow,
                })
                .collect(),
            otherwise: deny,
        }
    }

    pub fn evaluate(&self, args: &[u64; 6]) -> Action {
        for clause in &self.clauses {
            if clause.all_of.iter().all(|c| c.matches(args)) {
                return clause.action;
            }
        }
        self.otherwise
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSpec {
    pub arch: Arch,
    pub default_action: Action,
    pub rules: Vec<SyscallRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterError {
    DuplicateRule(Sys),
    BadArgIndex { sys: Sys, index: u8 },
    UnsatisfiableCheck { sys: Sys, check: ArgCheck },
    JumpTooFar(Sys),
    BadLength(usize),
    BadOpcode { pc: usize, code: u16 },
    BadLoad { pc: usize, offset: u32 },
    JumpOutOfRange { pc: usize },
    BadMemIndex { pc: usize, index: u32 },
    DivByZero { pc: usize },
    NoFinalReturn,
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FilterError::DuplicateRule(s) => write!(f, "syscall `{s}` has more than one rule"),
            FilterError::BadArgIndex { sys, index } => {
                write!(
                    f,
                    "rule for `{sys}` checks argument {index}; only 0 to 5 exist"
                )
            }
            FilterError::UnsatisfiableCheck { sys, check } => write!(
                f,
                "rule for `{sys}` can never match: value {:#x} has bits outside mask {:#x}",
                check.value, check.mask
            ),
            FilterError::JumpTooFar(s) => write!(f, "rule for `{s}` is too long for an 8-bit jump"),
            FilterError::BadLength(n) => {
                write!(f, "program length {n} is outside 1..={BPF_MAXINSNS}")
            }
            FilterError::BadOpcode { pc, code } => {
                write!(f, "opcode {code:#06x} at {pc} is not allowed in seccomp")
            }
            FilterError::BadLoad { pc, offset } => {
                write!(f, "load of offset {offset} at {pc} is outside seccomp_data")
            }
            FilterError::JumpOutOfRange { pc } => write!(f, "jump at {pc} leaves the program"),
            FilterError::BadMemIndex { pc, index } => {
                write!(f, "scratch index {index} at {pc} is out of range")
            }
            FilterError::DivByZero { pc } => write!(f, "division by constant zero at {pc}"),
            FilterError::NoFinalReturn => f.write_str("the last instruction is not a return"),
        }
    }
}

impl std::error::Error for FilterError {}

impl FilterSpec {
    pub fn new(arch: Arch, default_action: Action) -> Self {
        FilterSpec {
            arch,
            default_action,
            rules: Vec::new(),
        }
    }

    pub fn evaluate(&self, data: &SeccompData) -> Action {
        if data.arch != self.arch.audit_arch() {
            return Action::KillProcess;
        }
        let nr = data.nr as u32;
        if self.arch == Arch::X86_64 && nr >= X32_SYSCALL_BIT {
            return Action::KillProcess;
        }
        for rule in &self.rules {
            if rule.sys.nr(self.arch) == Some(nr) {
                return rule.evaluate(&data.args);
            }
        }
        self.default_action
    }

    pub fn rule(&self, sys: Sys) -> Option<&SyscallRule> {
        self.rules.iter().find(|r| r.sys == sys)
    }

    pub fn compile(&self) -> Result<Vec<SockFilter>, FilterError> {
        let mut seen = HashSet::new();
        let mut prog = vec![
            SockFilter::load(OFF_ARCH),
            SockFilter::jeq(self.arch.audit_arch(), 1, 0),
            SockFilter::ret(SECCOMP_RET_KILL_PROCESS),
            SockFilter::load(OFF_NR),
        ];
        if self.arch == Arch::X86_64 {
            prog.push(SockFilter::jge(X32_SYSCALL_BIT, 0, 1));
            prog.push(SockFilter::ret(SECCOMP_RET_KILL_PROCESS));
        }
        for rule in &self.rules {
            if !seen.insert(rule.sys) {
                return Err(FilterError::DuplicateRule(rule.sys));
            }
            let Some(nr) = rule.sys.nr(self.arch) else {
                continue;
            };
            let body = compile_rule_body(rule)?;
            let skip = u8::try_from(body.len()).map_err(|_| FilterError::JumpTooFar(rule.sys))?;
            prog.push(SockFilter::jeq(nr, 0, skip));
            prog.extend(body);
        }
        prog.push(SockFilter::ret(self.default_action.ret_value()));
        verify(&prog)?;
        Ok(prog)
    }
}

fn compile_rule_body(rule: &SyscallRule) -> Result<Vec<SockFilter>, FilterError> {
    let mut body = Vec::new();
    for clause in &rule.clauses {
        let mut block: Vec<SockFilter> = Vec::new();
        let mut fail_jumps: Vec<usize> = Vec::new();
        for check in &clause.all_of {
            if check.index > 5 {
                return Err(FilterError::BadArgIndex {
                    sys: rule.sys,
                    index: check.index,
                });
            }
            if check.value & !check.mask != 0 {
                return Err(FilterError::UnsatisfiableCheck {
                    sys: rule.sys,
                    check: *check,
                });
            }
            let base = OFF_ARGS + 8 * check.index as u32;
            for (offset, mask, value) in [
                (base, check.mask as u32, check.value as u32),
                (
                    base + 4,
                    (check.mask >> 32) as u32,
                    (check.value >> 32) as u32,
                ),
            ] {
                if mask == 0 {
                    continue;
                }
                block.push(SockFilter::load(offset));
                if mask != u32::MAX {
                    block.push(SockFilter::and(mask));
                }
                fail_jumps.push(block.len());
                block.push(SockFilter::jeq(value, 0, 0));
            }
        }
        block.push(SockFilter::ret(clause.action.ret_value()));
        let end = block.len();
        for at in fail_jumps {
            let off = end - at - 1;
            block[at].jf = u8::try_from(off).map_err(|_| FilterError::JumpTooFar(rule.sys))?;
        }
        body.extend(block);
    }
    body.push(SockFilter::ret(rule.otherwise.ret_value()));
    Ok(body)
}

pub fn verify(prog: &[SockFilter]) -> Result<(), FilterError> {
    if prog.is_empty() || prog.len() > BPF_MAXINSNS {
        return Err(FilterError::BadLength(prog.len()));
    }
    let len = prog.len();
    for (pc, ins) in prog.iter().enumerate() {
        let code = ins.code;
        match code {
            c if c == BPF_LD | BPF_W | BPF_ABS => {
                if ins.k % 4 != 0 || ins.k >= SECCOMP_DATA_SIZE {
                    return Err(FilterError::BadLoad { pc, offset: ins.k });
                }
            }
            c if c == BPF_LD | BPF_W | BPF_LEN
                || c == BPF_LDX | BPF_W | BPF_LEN
                || c == BPF_LD | BPF_IMM
                || c == BPF_LDX | BPF_IMM
                || c == BPF_MISC | BPF_TAX
                || c == BPF_MISC | BPF_TXA
                || c == BPF_RET | BPF_K
                || c == BPF_RET | BPF_A
                || c == BPF_ALU | BPF_NEG => {}
            c if c == BPF_LD | BPF_MEM || c == BPF_LDX | BPF_MEM || c == BPF_ST || c == BPF_STX => {
                if ins.k >= BPF_MEMWORDS {
                    return Err(FilterError::BadMemIndex { pc, index: ins.k });
                }
            }
            c if c & 0x07 == BPF_ALU => {
                let op = c & 0xf0;
                let src = c & 0x08;
                if c & !0xff != 0
                    || !matches!(
                        op,
                        BPF_ADD
                            | BPF_SUB
                            | BPF_MUL
                            | BPF_DIV
                            | BPF_OR
                            | BPF_AND
                            | BPF_LSH
                            | BPF_RSH
                            | BPF_XOR
                    )
                {
                    return Err(FilterError::BadOpcode { pc, code });
                }
                if op == BPF_DIV && src == BPF_K && ins.k == 0 {
                    return Err(FilterError::DivByZero { pc });
                }
            }
            c if c == BPF_JMP | BPF_JA => {
                if pc + 1 + ins.k as usize >= len {
                    return Err(FilterError::JumpOutOfRange { pc });
                }
            }
            c if c & 0x07 == BPF_JMP => {
                let op = c & 0xf0;
                if c & !0xff != 0 || !matches!(op, BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET) {
                    return Err(FilterError::BadOpcode { pc, code });
                }
                if pc + 1 + ins.jt as usize >= len || pc + 1 + ins.jf as usize >= len {
                    return Err(FilterError::JumpOutOfRange { pc });
                }
            }
            _ => return Err(FilterError::BadOpcode { pc, code }),
        }
    }
    let last = prog[len - 1].code;
    if last != BPF_RET | BPF_K && last != BPF_RET | BPF_A {
        return Err(FilterError::NoFinalReturn);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    pub fn new(arch: Arch, sys: Sys, args: [u64; 6]) -> Self {
        let nr = sys
            .nr(arch)
            .unwrap_or_else(|| panic!("{sys} does not exist on {arch}"));
        SeccompData {
            nr: nr as i32,
            arch: arch.audit_arch(),
            instruction_pointer: 0,
            args,
        }
    }

    pub fn raw(arch_value: u32, nr: i32, args: [u64; 6]) -> Self {
        SeccompData {
            nr,
            arch: arch_value,
            instruction_pointer: 0,
            args,
        }
    }

    pub fn to_bytes(&self) -> [u8; SECCOMP_DATA_SIZE as usize] {
        let mut b = [0u8; SECCOMP_DATA_SIZE as usize];
        b[0..4].copy_from_slice(&self.nr.to_le_bytes());
        b[4..8].copy_from_slice(&self.arch.to_le_bytes());
        b[8..16].copy_from_slice(&self.instruction_pointer.to_le_bytes());
        for (i, a) in self.args.iter().enumerate() {
            let o = 16 + 8 * i;
            b[o..o + 8].copy_from_slice(&a.to_le_bytes());
        }
        b
    }
}

pub fn disassemble(prog: &[SockFilter], arch: Option<Arch>) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (pc, ins) in prog.iter().enumerate() {
        let text = match ins.code {
            c if c == BPF_LD | BPF_W | BPF_ABS => {
                let what = match ins.k {
                    OFF_NR => "nr".to_string(),
                    OFF_ARCH => "arch".to_string(),
                    OFF_IP => "ip".to_string(),
                    k if k >= OFF_ARGS => {
                        let i = (k - OFF_ARGS) / 8;
                        let half = if (k - OFF_ARGS) % 8 == 0 { "lo" } else { "hi" };
                        format!("args[{i}].{half}")
                    }
                    k => format!("{k}"),
                };
                format!("ld  [{what}]")
            }
            c if c == BPF_ALU | BPF_AND | BPF_K => format!("and #{:#x}", ins.k),
            c if c == BPF_JMP | BPF_JEQ | BPF_K => {
                let name = arch
                    .and_then(|a| Sys::from_nr(a, ins.k))
                    .map(|s| format!("  ; {s}"))
                    .unwrap_or_default();
                format!(
                    "jeq #{:#x}, {}, {}{name}",
                    ins.k,
                    pc + 1 + ins.jt as usize,
                    pc + 1 + ins.jf as usize
                )
            }
            c if c == BPF_JMP | BPF_JGE | BPF_K => {
                format!(
                    "jge #{:#x}, {}, {}",
                    ins.k,
                    pc + 1 + ins.jt as usize,
                    pc + 1 + ins.jf as usize
                )
            }
            c if c == BPF_RET | BPF_K => match Action::from_ret_value(ins.k) {
                Some(a) => format!("ret {a}"),
                None => format!("ret #{:#x}", ins.k),
            },
            _ => format!(
                "op {:#06x} jt={} jf={} k={:#x}",
                ins.code, ins.jt, ins.jf, ins.k
            ),
        };
        let _ = writeln!(out, "{pc:04}: {text}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emu::run;

    fn spec(arch: Arch) -> FilterSpec {
        let mut s = FilterSpec::new(arch, Action::Errno(EPERM));
        s.rules.push(SyscallRule::allow(Sys::read));
        s.rules
            .push(SyscallRule::always(Sys::socket, Action::KillProcess));
        s.rules.push(SyscallRule::allow_if(
            Sys::mmap,
            vec![ArgCheck::bits_clear(2, 0x4)],
            Action::Errno(EPERM),
        ));
        s.rules.push(SyscallRule::allow_any(
            Sys::prctl,
            vec![vec![ArgCheck::eq(0, 15)], vec![ArgCheck::eq(0, 16)]],
            Action::Errno(EACCES),
        ));
        s
    }

    #[test]
    fn header_checks_arch_first() {
        let prog = spec(Arch::Aarch64).compile().unwrap();
        assert_eq!(prog[0], SockFilter::load(OFF_ARCH));
        assert_eq!(prog[1], SockFilter::jeq(0xC000_00B7, 1, 0));
        assert_eq!(prog[2], SockFilter::ret(SECCOMP_RET_KILL_PROCESS));
        assert_eq!(prog[3], SockFilter::load(OFF_NR));
        assert_eq!(
            *prog.last().unwrap(),
            SockFilter::ret(SECCOMP_RET_ERRNO | 1)
        );
    }

    #[test]
    fn x86_64_rejects_x32() {
        let s = spec(Arch::X86_64);
        let prog = s.compile().unwrap();
        let read_x32 = SeccompData::raw(Arch::X86_64.audit_arch(), X32_SYSCALL_BIT as i32, [0; 6]);
        assert_eq!(run(&prog, &read_x32).unwrap(), SECCOMP_RET_KILL_PROCESS);
        let neg = SeccompData::raw(Arch::X86_64.audit_arch(), -1, [0; 6]);
        assert_eq!(run(&prog, &neg).unwrap(), SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn wrong_arch_is_killed() {
        for arch in Arch::ALL {
            let prog = spec(arch).compile().unwrap();
            for foreign in [0x4000_0003u32, 0x4000_0028, 0] {
                let d = SeccompData::raw(foreign, Sys::read.nr(arch).unwrap() as i32, [0; 6]);
                assert_eq!(run(&prog, &d).unwrap(), SECCOMP_RET_KILL_PROCESS);
            }
            let other = if arch == Arch::Aarch64 {
                Arch::X86_64
            } else {
                Arch::Aarch64
            };
            let d = SeccompData::raw(other.audit_arch(), 0, [0; 6]);
            assert_eq!(run(&prog, &d).unwrap(), SECCOMP_RET_KILL_PROCESS);
        }
    }

    #[test]
    fn argument_checks_use_both_halves() {
        for arch in Arch::ALL {
            let s = spec(arch);
            let prog = s.compile().unwrap();
            let mm =
                |prot: u64| SeccompData::new(arch, Sys::mmap, [0, 4096, prot, 0x22, u64::MAX, 0]);
            assert_eq!(run(&prog, &mm(0x3)).unwrap(), SECCOMP_RET_ALLOW);
            assert_eq!(run(&prog, &mm(0x7)).unwrap(), SECCOMP_RET_ERRNO | 1);
            assert_eq!(
                run(&prog, &mm(0x4 | (1 << 40))).unwrap(),
                SECCOMP_RET_ERRNO | 1
            );
            assert_eq!(run(&prog, &mm(1 << 40)).unwrap(), SECCOMP_RET_ALLOW);
            let pr = |opt: u64| SeccompData::new(arch, Sys::prctl, [opt, 0, 0, 0, 0, 0]);
            assert_eq!(run(&prog, &pr(15)).unwrap(), SECCOMP_RET_ALLOW);
            assert_eq!(run(&prog, &pr(16)).unwrap(), SECCOMP_RET_ALLOW);
            assert_eq!(run(&prog, &pr(17)).unwrap(), SECCOMP_RET_ERRNO | 13);
            assert_eq!(
                run(&prog, &pr(15 | (1 << 32))).unwrap(),
                SECCOMP_RET_ERRNO | 13
            );
        }
    }

    #[test]
    fn duplicate_rule_is_rejected() {
        let mut s = spec(Arch::Aarch64);
        s.rules
            .push(SyscallRule::always(Sys::read, Action::Errno(EPERM)));
        assert_eq!(s.compile(), Err(FilterError::DuplicateRule(Sys::read)));
    }

    #[test]
    fn unsatisfiable_and_bad_index_are_rejected() {
        let mut s = FilterSpec::new(Arch::Aarch64, Action::Errno(EPERM));
        s.rules.push(SyscallRule::allow_if(
            Sys::mmap,
            vec![ArgCheck::masked(2, 0x4, 0x8)],
            Action::KillProcess,
        ));
        assert!(matches!(
            s.compile(),
            Err(FilterError::UnsatisfiableCheck { .. })
        ));
        let mut s = FilterSpec::new(Arch::Aarch64, Action::Errno(EPERM));
        s.rules.push(SyscallRule::allow_if(
            Sys::mmap,
            vec![ArgCheck::eq(6, 0)],
            Action::KillProcess,
        ));
        assert!(matches!(
            s.compile(),
            Err(FilterError::BadArgIndex { index: 6, .. })
        ));
    }

    #[test]
    fn rules_for_missing_syscalls_are_skipped() {
        let mut s = FilterSpec::new(Arch::Aarch64, Action::Errno(EPERM));
        s.rules.push(SyscallRule::allow(Sys::open));
        let prog = s.compile().unwrap();
        assert_eq!(prog.len(), 5);
    }

    #[test]
    fn long_bodies_are_rejected_not_miscompiled() {
        let mut s = FilterSpec::new(Arch::Aarch64, Action::Errno(EPERM));
        let alts = (0..100u64).map(|i| vec![ArgCheck::eq(0, i)]).collect();
        s.rules.push(SyscallRule::allow_any(
            Sys::prctl,
            alts,
            Action::Errno(EPERM),
        ));
        assert_eq!(s.compile(), Err(FilterError::JumpTooFar(Sys::prctl)));
    }

    #[test]
    fn verifier_rejects_bad_programs() {
        assert_eq!(verify(&[]), Err(FilterError::BadLength(0)));
        assert_eq!(
            verify(&[SockFilter::load(0)]),
            Err(FilterError::NoFinalReturn)
        );
        assert!(matches!(
            verify(&[SockFilter::load(64), SockFilter::ret(0)]),
            Err(FilterError::BadLoad { .. })
        ));
        assert!(matches!(
            verify(&[SockFilter::load(2), SockFilter::ret(0)]),
            Err(FilterError::BadLoad { .. })
        ));
        assert!(matches!(
            verify(&[SockFilter::jeq(0, 5, 0), SockFilter::ret(0)]),
            Err(FilterError::JumpOutOfRange { .. })
        ));
        assert!(matches!(
            verify(&[
                SockFilter::stmt(BPF_LD | BPF_B | BPF_ABS, 0),
                SockFilter::ret(0)
            ]),
            Err(FilterError::BadOpcode { .. })
        ));
        assert!(matches!(
            verify(&[
                SockFilter::stmt(BPF_LD | BPF_W | BPF_IND, 0),
                SockFilter::ret(0)
            ]),
            Err(FilterError::BadOpcode { .. })
        ));
        assert!(matches!(
            verify(&[
                SockFilter::stmt(BPF_ALU | BPF_MOD | BPF_K, 3),
                SockFilter::ret(0)
            ]),
            Err(FilterError::BadOpcode { .. })
        ));
        assert!(matches!(
            verify(&[
                SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_K, 0),
                SockFilter::ret(0)
            ]),
            Err(FilterError::DivByZero { .. })
        ));
        assert!(matches!(
            verify(&[SockFilter::stmt(BPF_ST, 16), SockFilter::ret(0)]),
            Err(FilterError::BadMemIndex { .. })
        ));
        assert_eq!(
            verify(&vec![SockFilter::ret(0); BPF_MAXINSNS + 1]),
            Err(FilterError::BadLength(4097))
        );
    }

    #[test]
    fn action_round_trip() {
        for a in [
            Action::Allow,
            Action::Errno(EPERM),
            Action::Errno(ENOSYS),
            Action::KillProcess,
            Action::KillThread,
            Action::Trap,
            Action::Log,
            Action::UserNotif,
        ] {
            assert_eq!(Action::from_ret_value(a.ret_value()), Some(a));
        }
        assert_eq!(Action::from_ret_value(0x1234_0000), None);
    }

    #[test]
    fn seccomp_data_layout() {
        let d = SeccompData {
            nr: 9,
            arch: 0xC000_003E,
            instruction_pointer: 0x1122,
            args: [1, 2, 3, 4, 5, 0x0102_0304_0506_0708],
        };
        let b = d.to_bytes();
        assert_eq!(&b[0..4], &9i32.to_le_bytes());
        assert_eq!(&b[4..8], &0xC000_003Eu32.to_le_bytes());
        assert_eq!(&b[56..60], &0x0506_0708u32.to_le_bytes());
        assert_eq!(&b[60..64], &0x0102_0304u32.to_le_bytes());
    }

    #[test]
    fn disassembly_names_syscalls() {
        let prog = spec(Arch::X86_64).compile().unwrap();
        let text = disassemble(&prog, Some(Arch::X86_64));
        assert!(text.contains("; socket"), "{text}");
        assert!(text.contains("ret kill-process"));
        assert!(text.contains("ld  [args[2].lo]"));
    }
}
