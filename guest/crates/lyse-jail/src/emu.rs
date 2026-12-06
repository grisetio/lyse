//! A classic BPF interpreter for seccomp programs.
//!
//! It runs a verified `sock_filter` program against a synthetic
//! `seccomp_data`, with the semantics described in the kernel's public BPF
//! documentation (`Documentation/networking/filter.rst`) for the opcode
//! subset that `seccomp(2)` accepts. The tests use it to check every
//! compiled filter on any build host, including macOS.

use crate::bpf::*;

/// Errors raised while running a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmuError {
    /// The program failed [`verify`].
    Invalid(FilterError),
    /// Execution ran past the end without a return. A verified program
    /// cannot do this; the check guards against bugs in the interpreter.
    FellOffEnd,
}

impl std::fmt::Display for EmuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EmuError::Invalid(e) => write!(f, "invalid program: {e}"),
            EmuError::FellOffEnd => f.write_str("execution fell off the end of the program"),
        }
    }
}

impl std::error::Error for EmuError {}

/// Verify `prog`, run it on `data`, and return the 32-bit `SECCOMP_RET_*` value.
pub fn run(prog: &[SockFilter], data: &SeccompData) -> Result<u32, EmuError> {
    verify(prog).map_err(EmuError::Invalid)?;
    let bytes = data.to_bytes();
    let word = |k: u32| -> u32 {
        let k = k as usize;
        u32::from_le_bytes([bytes[k], bytes[k + 1], bytes[k + 2], bytes[k + 3]])
    };
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS as usize];
    let mut pc = 0usize;
    while pc < prog.len() {
        let ins = prog[pc];
        pc += 1;
        let code = ins.code;
        match code & 0x07 {
            BPF_LD => match code & 0xe0 {
                BPF_ABS => a = word(ins.k),
                BPF_LEN => a = SECCOMP_DATA_SIZE,
                BPF_IMM => a = ins.k,
                BPF_MEM => a = mem[ins.k as usize],
                _ => unreachable!("rejected by verify"),
            },
            BPF_LDX => match code & 0xe0 {
                BPF_LEN => x = SECCOMP_DATA_SIZE,
                BPF_IMM => x = ins.k,
                BPF_MEM => x = mem[ins.k as usize],
                _ => unreachable!("rejected by verify"),
            },
            BPF_ST => mem[ins.k as usize] = a,
            BPF_STX => mem[ins.k as usize] = x,
            BPF_ALU => {
                let src = if code & BPF_X != 0 { x } else { ins.k };
                a = match code & 0xf0 {
                    BPF_ADD => a.wrapping_add(src),
                    BPF_SUB => a.wrapping_sub(src),
                    BPF_MUL => a.wrapping_mul(src),
                    // Division by a zero register makes the kernel return 0.
                    BPF_DIV => match a.checked_div(src) {
                        Some(v) => v,
                        None => return Ok(0),
                    },
                    BPF_OR => a | src,
                    BPF_AND => a & src,
                    BPF_LSH => a.checked_shl(src).unwrap_or(0),
                    BPF_RSH => a.checked_shr(src).unwrap_or(0),
                    BPF_XOR => a ^ src,
                    BPF_NEG => a.wrapping_neg(),
                    _ => unreachable!("rejected by verify"),
                };
            }
            BPF_JMP => {
                if code & 0xf0 == BPF_JA {
                    pc += ins.k as usize;
                    continue;
                }
                let src = if code & BPF_X != 0 { x } else { ins.k };
                let taken = match code & 0xf0 {
                    BPF_JEQ => a == src,
                    BPF_JGT => a > src,
                    BPF_JGE => a >= src,
                    BPF_JSET => a & src != 0,
                    _ => unreachable!("rejected by verify"),
                };
                pc += if taken { ins.jt } else { ins.jf } as usize;
            }
            BPF_RET => {
                return Ok(if code & BPF_A != 0 { a } else { ins.k });
            }
            BPF_MISC => {
                if code & 0xf8 == BPF_TXA {
                    a = x;
                } else {
                    x = a;
                }
            }
            _ => unreachable!("rejected by verify"),
        }
    }
    Err(EmuError::FellOffEnd)
}

/// Run `prog` and decode the result as an [`Action`].
pub fn run_action(prog: &[SockFilter], data: &SeccompData) -> Result<Option<Action>, EmuError> {
    run(prog, data).map(Action::from_ret_value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::Arch;

    #[test]
    fn hand_assembled_program() {
        // A = nr; X = A; A = 7; A += X; mem[3] = A; A = 0; A = mem[3];
        // if A >= 10 return A else return 1
        let prog = [
            SockFilter::load(OFF_NR),
            SockFilter::stmt(BPF_MISC | BPF_TAX, 0),
            SockFilter::stmt(BPF_LD | BPF_IMM, 7),
            SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_X, 0),
            SockFilter::stmt(BPF_ST, 3),
            SockFilter::stmt(BPF_LD | BPF_IMM, 0),
            SockFilter::stmt(BPF_LD | BPF_MEM, 3),
            SockFilter::jge(10, 0, 1),
            SockFilter::stmt(BPF_RET | BPF_A, 0),
            SockFilter::ret(1),
        ];
        let d = |nr| SeccompData::raw(0, nr, [0; 6]);
        assert_eq!(run(&prog, &d(5)).unwrap(), 12);
        assert_eq!(run(&prog, &d(2)).unwrap(), 1);
    }

    #[test]
    fn alu_and_jumps() {
        let prog = [
            SockFilter::load(OFF_ARGS), // A = args[0].lo
            SockFilter::stmt(BPF_ALU | BPF_LSH | BPF_K, 4),
            SockFilter::stmt(BPF_ALU | BPF_OR | BPF_K, 1),
            SockFilter::stmt(BPF_ALU | BPF_XOR | BPF_K, 0xff),
            SockFilter::jump(BPF_JMP | BPF_JSET | BPF_K, 0x100, 3, 0),
            SockFilter::stmt(BPF_JMP | BPF_JA, 1),
            SockFilter::ret(0xdead),
            SockFilter::stmt(BPF_RET | BPF_A, 0),
            SockFilter::ret(0xbeef),
        ];
        // (3 << 4 | 1) ^ 0xff = 0xce; bit 0x100 clear, so JA skips to `ret A`.
        let d = SeccompData::raw(0, 0, [3, 0, 0, 0, 0, 0]);
        assert_eq!(run(&prog, &d).unwrap(), 0xce);
        // (0x10 << 4 | 1) ^ 0xff = 0x1fe; bit 0x100 set, jt=3 lands on `ret 0xbeef`.
        let d = SeccompData::raw(0, 0, [0x10, 0, 0, 0, 0, 0]);
        assert_eq!(run(&prog, &d).unwrap(), 0xbeef);
    }

    #[test]
    fn div_by_zero_register_returns_zero() {
        let prog = [
            SockFilter::stmt(BPF_LDX | BPF_IMM, 0),
            SockFilter::stmt(BPF_LD | BPF_IMM, 10),
            SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_X, 0),
            SockFilter::ret(SECCOMP_RET_ALLOW),
        ];
        assert_eq!(run(&prog, &SeccompData::raw(0, 0, [0; 6])).unwrap(), 0);
    }

    #[test]
    fn invalid_programs_are_not_run() {
        let prog = [SockFilter::load(3), SockFilter::ret(0)];
        assert!(matches!(
            run(&prog, &SeccompData::raw(0, 0, [0; 6])),
            Err(EmuError::Invalid(_))
        ));
    }

    #[test]
    fn reads_high_and_low_argument_halves() {
        let prog = [
            SockFilter::load(OFF_ARGS + 8 * 5 + 4),
            SockFilter::stmt(BPF_RET | BPF_A, 0),
        ];
        let d = SeccompData::new(
            Arch::X86_64,
            crate::syscalls::Sys::read,
            [0, 0, 0, 0, 0, 0xaabb_ccdd_0000_0001],
        );
        assert_eq!(run(&prog, &d).unwrap(), 0xaabb_ccdd);
        let prog = [
            SockFilter::load(OFF_ARCH),
            SockFilter::stmt(BPF_RET | BPF_A, 0),
        ];
        assert_eq!(run(&prog, &d).unwrap(), Arch::X86_64.audit_arch());
        let prog = [
            SockFilter::stmt(BPF_LD | BPF_W | BPF_LEN, 0),
            SockFilter::stmt(BPF_RET | BPF_A, 0),
        ];
        assert_eq!(run(&prog, &d).unwrap(), 64);
    }
}
