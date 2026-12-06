//! Clean-room classic BPF assembler and seccomp filter compiler.
//!
//! Written from the public kernel ABI only (see `PROVENANCE.md`):
//! `seccomp(2)`, `linux/seccomp.h`, `linux/filter.h`, and `linux/bpf_common.h`.
//!
//! A [`FilterSpec`] is a declarative policy: an architecture, a default
//! action, and an ordered list of per-syscall rules. [`FilterSpec::compile`]
//! turns it into `sock_filter` instructions with this layout:
//!
//! ```text
//!   ld  [arch]                      ; seccomp_data.arch
//!   jeq #AUDIT_ARCH_<arch>, +1, +0
//!   ret #KILL_PROCESS               ; foreign ABI (e.g. i386 int 0x80)
//!   ld  [nr]                        ; seccomp_data.nr
//!   jge #0x40000000, +0, +1         ; x86_64 only: x32 ABI bit
//!   ret #KILL_PROCESS               ; x86_64 only
//!   ; one block per rule:
//!   jeq #<nr>, +0, +<len(body)>
//!   <body: argument checks, each block ends in a ret>
//!   ...
//!   ret #<default>
//! ```
//!
//! Every rule body ends in `ret`, so the accumulator still holds the syscall
//! number whenever control reaches the next rule's `jeq`. All jumps are
//! forward and fit in the 8-bit `jt`/`jf` fields; the compiler checks this.

use crate::arch::Arch;
use crate::syscalls::Sys;
use std::collections::HashSet;
use std::fmt;

// --- linux/bpf_common.h ------------------------------------------------------

/// Instruction class: load into the accumulator.
pub const BPF_LD: u16 = 0x00;
/// Instruction class: load into the index register.
pub const BPF_LDX: u16 = 0x01;
/// Instruction class: store the accumulator into scratch memory.
pub const BPF_ST: u16 = 0x02;
/// Instruction class: store the index register into scratch memory.
pub const BPF_STX: u16 = 0x03;
/// Instruction class: arithmetic on the accumulator.
pub const BPF_ALU: u16 = 0x04;
/// Instruction class: jumps.
pub const BPF_JMP: u16 = 0x05;
/// Instruction class: return.
pub const BPF_RET: u16 = 0x06;
/// Instruction class: register transfers.
pub const BPF_MISC: u16 = 0x07;

/// Load size: 32-bit word.
pub const BPF_W: u16 = 0x00;
/// Load size: 16-bit half word (rejected by seccomp).
pub const BPF_H: u16 = 0x08;
/// Load size: byte (rejected by seccomp).
pub const BPF_B: u16 = 0x10;

/// Load mode: immediate.
pub const BPF_IMM: u16 = 0x00;
/// Load mode: absolute offset into the packet (here `seccomp_data`).
pub const BPF_ABS: u16 = 0x20;
/// Load mode: indirect (rejected by seccomp).
pub const BPF_IND: u16 = 0x40;
/// Load mode: scratch memory.
pub const BPF_MEM: u16 = 0x60;
/// Load mode: packet length.
pub const BPF_LEN: u16 = 0x80;

/// ALU op: add.
pub const BPF_ADD: u16 = 0x00;
/// ALU op: subtract.
pub const BPF_SUB: u16 = 0x10;
/// ALU op: multiply.
pub const BPF_MUL: u16 = 0x20;
/// ALU op: divide.
pub const BPF_DIV: u16 = 0x30;
/// ALU op: bitwise or.
pub const BPF_OR: u16 = 0x40;
/// ALU op: bitwise and.
pub const BPF_AND: u16 = 0x50;
/// ALU op: left shift.
pub const BPF_LSH: u16 = 0x60;
/// ALU op: right shift.
pub const BPF_RSH: u16 = 0x70;
/// ALU op: negate.
pub const BPF_NEG: u16 = 0x80;
/// ALU op: modulo (rejected by seccomp).
pub const BPF_MOD: u16 = 0x90;
/// ALU op: exclusive or.
pub const BPF_XOR: u16 = 0xa0;

/// Jump op: unconditional.
pub const BPF_JA: u16 = 0x00;
/// Jump op: equal.
pub const BPF_JEQ: u16 = 0x10;
/// Jump op: unsigned greater than.
pub const BPF_JGT: u16 = 0x20;
/// Jump op: unsigned greater or equal.
pub const BPF_JGE: u16 = 0x30;
/// Jump op: any bit set.
pub const BPF_JSET: u16 = 0x40;

/// Operand source: constant `k`.
pub const BPF_K: u16 = 0x00;
/// Operand source: index register `X`.
pub const BPF_X: u16 = 0x08;
/// Return source: accumulator.
pub const BPF_A: u16 = 0x10;

/// Misc op: copy A to X.
pub const BPF_TAX: u16 = 0x00;
/// Misc op: copy X to A.
pub const BPF_TXA: u16 = 0x80;

/// `BPF_MAXINSNS` from `linux/bpf_common.h`.
pub const BPF_MAXINSNS: usize = 4096;
/// `BPF_MEMWORDS` from `linux/filter.h`.
pub const BPF_MEMWORDS: u32 = 16;

// --- linux/seccomp.h ---------------------------------------------------------

/// Kill the whole process (Linux 4.14+).
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Kill the calling thread.
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
/// Deliver `SIGSYS`.
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
/// Return an errno; the low 16 bits carry the value.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// Hand the syscall to a user-space supervisor (Linux 5.0+).
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
/// Notify a ptrace tracer.
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
/// Allow and log.
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
/// Allow.
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// Mask for the action part of a return value.
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
/// Mask for the data part of a return value.
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

/// `sizeof(struct seccomp_data)`.
pub const SECCOMP_DATA_SIZE: u32 = 64;
/// Offset of `seccomp_data.nr`.
pub const OFF_NR: u32 = 0;
/// Offset of `seccomp_data.arch`.
pub const OFF_ARCH: u32 = 4;
/// Offset of `seccomp_data.instruction_pointer`.
pub const OFF_IP: u32 = 8;
/// Offset of `seccomp_data.args[0]`.
pub const OFF_ARGS: u32 = 16;

/// `__X32_SYSCALL_BIT` from `arch/x86/include/uapi/asm/unistd.h`.
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// --- Linux errno values (asm-generic/errno-base.h, asm-generic/errno.h) -----
// These are the Linux values for both supported ABIs. They are defined here
// rather than taken from `libc` so the compiler gives the same output on a
// macOS build host, where `libc::ENOSYS` differs.

/// `EPERM`.
pub const EPERM: u16 = 1;
/// `ENOENT`.
pub const ENOENT: u16 = 2;
/// `EACCES`.
pub const EACCES: u16 = 13;
/// `ENOSYS`.
pub const ENOSYS: u16 = 38;

/// One classic BPF instruction, laid out like the kernel's `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SockFilter {
    /// Opcode.
    pub code: u16,
    /// Jump offset when the condition is true.
    pub jt: u8,
    /// Jump offset when the condition is false.
    pub jf: u8,
    /// Generic operand.
    pub k: u32,
}

impl SockFilter {
    /// A non-jump instruction (`BPF_STMT`).
    pub const fn stmt(code: u16, k: u32) -> Self {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// A conditional jump (`BPF_JUMP`).
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        SockFilter { code, jt, jf, k }
    }

    /// `ld [k]`: load a 32-bit word of `seccomp_data`.
    pub const fn load(offset: u32) -> Self {
        Self::stmt(BPF_LD | BPF_W | BPF_ABS, offset)
    }

    /// `ret #k`.
    pub const fn ret(value: u32) -> Self {
        Self::stmt(BPF_RET | BPF_K, value)
    }

    /// `and #k`.
    pub const fn and(mask: u32) -> Self {
        Self::stmt(BPF_ALU | BPF_AND | BPF_K, mask)
    }

    /// `jeq #k, jt, jf`.
    pub const fn jeq(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JEQ | BPF_K, k, jt, jf)
    }

    /// `jge #k, jt, jf`.
    pub const fn jge(k: u32, jt: u8, jf: u8) -> Self {
        Self::jump(BPF_JMP | BPF_JGE | BPF_K, k, jt, jf)
    }
}

/// What the kernel should do with a syscall.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Run the syscall.
    Allow,
    /// Fail the syscall with this errno.
    Errno(u16),
    /// Kill the whole process with `SIGSYS`.
    KillProcess,
    /// Kill the calling thread.
    KillThread,
    /// Deliver `SIGSYS` to the thread.
    Trap,
    /// Allow and write an audit record.
    Log,
    /// Ask the supervisor that holds the listener fd.
    UserNotif,
}

impl Action {
    /// The 32-bit `SECCOMP_RET_*` value.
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

    /// Decode a `SECCOMP_RET_*` value. Unknown actions decode to `None`.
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

    /// True for actions that let the syscall run.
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

/// A test on one syscall argument: `(args[index] & mask) == value`.
///
/// The comparison is done on the full 64-bit argument, as two 32-bit halves.
/// A half whose mask is zero is not loaded at all. When the kernel only reads
/// the low 32 bits of an argument (for example `ioctl`'s `cmd`), use a mask
/// with a zero high half so a caller cannot dodge the rule by setting high
/// bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArgCheck {
    /// Argument index, 0 to 5.
    pub index: u8,
    /// Bits of the argument that take part in the comparison.
    pub mask: u64,
    /// Expected value of the masked bits.
    pub value: u64,
}

impl ArgCheck {
    /// `args[index] == value` on all 64 bits.
    pub const fn eq(index: u8, value: u64) -> Self {
        ArgCheck {
            index,
            mask: u64::MAX,
            value,
        }
    }

    /// `(args[index] as u32) == value`, for arguments the kernel reads as
    /// `int` or `unsigned int`.
    pub const fn eq32(index: u8, value: u32) -> Self {
        ArgCheck {
            index,
            mask: 0xffff_ffff,
            value: value as u64,
        }
    }

    /// `(args[index] & mask) == value`.
    pub const fn masked(index: u8, mask: u64, value: u64) -> Self {
        ArgCheck { index, mask, value }
    }

    /// `(args[index] & bits) == 0`.
    pub const fn bits_clear(index: u8, bits: u64) -> Self {
        ArgCheck {
            index,
            mask: bits,
            value: 0,
        }
    }

    /// Evaluate against concrete arguments. Used by the reference model.
    pub fn matches(&self, args: &[u64; 6]) -> bool {
        args[self.index as usize] & self.mask == self.value
    }
}

/// A conjunction of argument checks and the action to take when all hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause {
    /// Checks that must all hold. Empty means "always".
    pub all_of: Vec<ArgCheck>,
    /// Action when the clause matches.
    pub action: Action,
}

/// The policy for one syscall.
///
/// Clauses are tried in order and the first that matches decides. When none
/// matches, `otherwise` decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyscallRule {
    /// The syscall.
    pub sys: Sys,
    /// Ordered argument clauses.
    pub clauses: Vec<Clause>,
    /// Action when no clause matches.
    pub otherwise: Action,
}

impl SyscallRule {
    /// Unconditionally allow `sys`.
    pub fn allow(sys: Sys) -> Self {
        SyscallRule {
            sys,
            clauses: Vec::new(),
            otherwise: Action::Allow,
        }
    }

    /// Unconditionally apply `action` to `sys`.
    pub fn always(sys: Sys, action: Action) -> Self {
        SyscallRule {
            sys,
            clauses: Vec::new(),
            otherwise: action,
        }
    }

    /// Allow `sys` when all `checks` hold, otherwise apply `deny`.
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

    /// Allow `sys` when any one of `alternatives` holds, otherwise apply `deny`.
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

    /// Reference semantics of the rule, independent of the bytecode.
    pub fn evaluate(&self, args: &[u64; 6]) -> Action {
        for clause in &self.clauses {
            if clause.all_of.iter().all(|c| c.matches(args)) {
                return clause.action;
            }
        }
        self.otherwise
    }
}

/// A complete seccomp policy for one architecture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSpec {
    /// Target ABI. Any other `seccomp_data.arch` kills the process.
    pub arch: Arch,
    /// Action for syscalls without a rule.
    pub default_action: Action,
    /// Per-syscall rules, in evaluation order.
    pub rules: Vec<SyscallRule>,
}

/// Errors from [`FilterSpec::compile`] and [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterError {
    /// The same syscall has two rules.
    DuplicateRule(Sys),
    /// An argument index outside 0..=5.
    BadArgIndex {
        /// Syscall of the rule.
        sys: Sys,
        /// The bad index.
        index: u8,
    },
    /// A check whose value has bits outside its mask can never match.
    UnsatisfiableCheck {
        /// Syscall of the rule.
        sys: Sys,
        /// The check.
        check: ArgCheck,
    },
    /// A rule body needs a jump longer than 255 instructions.
    JumpTooFar(Sys),
    /// The program is empty or longer than `BPF_MAXINSNS`.
    BadLength(usize),
    /// An opcode that seccomp does not accept.
    BadOpcode {
        /// Instruction index.
        pc: usize,
        /// The opcode.
        code: u16,
    },
    /// A load outside `seccomp_data` or not 4-byte aligned.
    BadLoad {
        /// Instruction index.
        pc: usize,
        /// The offset.
        offset: u32,
    },
    /// A jump that leaves the program.
    JumpOutOfRange {
        /// Instruction index.
        pc: usize,
    },
    /// Scratch memory index out of range.
    BadMemIndex {
        /// Instruction index.
        pc: usize,
        /// The slot.
        index: u32,
    },
    /// Division by the constant zero.
    DivByZero {
        /// Instruction index.
        pc: usize,
    },
    /// The last instruction is not a return.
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
    /// Create a spec with no rules.
    pub fn new(arch: Arch, default_action: Action) -> Self {
        FilterSpec {
            arch,
            default_action,
            rules: Vec::new(),
        }
    }

    /// Reference semantics of the whole filter, independent of the bytecode.
    ///
    /// The compiled program must agree with this function on every input;
    /// the tests check that with the emulator in [`crate::emu`].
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

    /// The rule for `sys`, if any.
    pub fn rule(&self, sys: Sys) -> Option<&SyscallRule> {
        self.rules.iter().find(|r| r.sys == sys)
    }

    /// Compile to classic BPF and run the verifier on the result.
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

/// Emit the body for one rule. The body starts right after the rule's
/// `jeq #nr` and always ends in `ret`.
fn compile_rule_body(rule: &SyscallRule) -> Result<Vec<SockFilter>, FilterError> {
    let mut body = Vec::new();
    for clause in &rule.clauses {
        // Each check becomes up to two (ld, [and], jeq) triples. A failed
        // jeq jumps to the first instruction after this clause's `ret`.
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
            // Little-endian: the low half is at `base`, the high half at `base + 4`.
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
            // Offsets are relative to the instruction after the jump.
            let off = end - at - 1;
            block[at].jf = u8::try_from(off).map_err(|_| FilterError::JumpTooFar(rule.sys))?;
        }
        body.extend(block);
    }
    body.push(SockFilter::ret(rule.otherwise.ret_value()));
    Ok(body)
}

/// Check a program the way the kernel does before it accepts a seccomp
/// filter: length bounds, the seccomp opcode subset, aligned loads inside
/// `seccomp_data`, in-range jumps and scratch slots, no constant division by
/// zero, and a final `ret`.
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

/// The input the kernel passes to a seccomp filter (`struct seccomp_data`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    /// Syscall number.
    pub nr: i32,
    /// `AUDIT_ARCH_*` value.
    pub arch: u32,
    /// Instruction pointer at the syscall.
    pub instruction_pointer: u64,
    /// Raw syscall arguments.
    pub args: [u64; 6],
}

impl SeccompData {
    /// Input for syscall `sys` on `arch` with the given arguments.
    /// Panics if `sys` does not exist on `arch`.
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

    /// Input for a raw syscall number.
    pub fn raw(arch_value: u32, nr: i32, args: [u64; 6]) -> Self {
        SeccompData {
            nr,
            arch: arch_value,
            instruction_pointer: 0,
            args,
        }
    }

    /// The little-endian byte image the filter reads from.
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

/// Render a program as an assembly listing, one instruction per line.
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
        let read_x32 = SeccompData::raw(
            Arch::X86_64.audit_arch(),
            X32_SYSCALL_BIT as i32, // x32 `read`
            [0; 6],
        );
        assert_eq!(run(&prog, &read_x32).unwrap(), SECCOMP_RET_KILL_PROCESS);
        let neg = SeccompData::raw(Arch::X86_64.audit_arch(), -1, [0; 6]);
        assert_eq!(run(&prog, &neg).unwrap(), SECCOMP_RET_KILL_PROCESS);
    }

    #[test]
    fn wrong_arch_is_killed() {
        for arch in Arch::ALL {
            let prog = spec(arch).compile().unwrap();
            for foreign in [
                0x4000_0003u32, /* AUDIT_ARCH_I386 */
                0x4000_0028,    /* ARM */
                0,
            ] {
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
            // High bits set: a 64-bit equality must not match.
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
