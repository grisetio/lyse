//! Target architectures understood by the seccomp filter compiler.
//!
//! The `AUDIT_ARCH_*` values come from the Linux UAPI header
//! `linux/audit.h`: `EM_<machine> | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.

use std::fmt;
use std::str::FromStr;

/// `__AUDIT_ARCH_64BIT` from `linux/audit.h`.
const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
/// `__AUDIT_ARCH_LE` from `linux/audit.h`.
const AUDIT_ARCH_LE: u32 = 0x4000_0000;
/// `EM_X86_64` from `linux/elf-em.h`.
pub const EM_X86_64: u16 = 62;
/// `EM_AARCH64` from `linux/elf-em.h`.
pub const EM_AARCH64: u16 = 183;

/// A Linux syscall ABI that `lyse-jail` can build filters for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arch {
    /// `aarch64-linux`, syscall numbers from `asm-generic/unistd.h`.
    Aarch64,
    /// `x86_64-linux`, syscall numbers from `arch/x86/entry/syscalls/syscall_64.tbl`.
    X86_64,
}

impl Arch {
    /// Every supported architecture, in a stable order.
    pub const ALL: [Arch; 2] = [Arch::Aarch64, Arch::X86_64];

    /// The value the kernel reports in `seccomp_data.arch` for this ABI.
    pub const fn audit_arch(self) -> u32 {
        match self {
            Arch::Aarch64 => EM_AARCH64 as u32 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE,
            Arch::X86_64 => EM_X86_64 as u32 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE,
        }
    }

    /// ELF `e_machine` value for binaries of this architecture.
    pub const fn elf_machine(self) -> u16 {
        match self {
            Arch::Aarch64 => EM_AARCH64,
            Arch::X86_64 => EM_X86_64,
        }
    }

    /// Short name used on the command line and in reports.
    pub const fn name(self) -> &'static str {
        match self {
            Arch::Aarch64 => "aarch64",
            Arch::X86_64 => "x86_64",
        }
    }

    /// The architecture of the running build, if it is a supported one.
    pub const fn native() -> Option<Arch> {
        if cfg!(target_arch = "aarch64") {
            Some(Arch::Aarch64)
        } else if cfg!(target_arch = "x86_64") {
            Some(Arch::X86_64)
        } else {
            None
        }
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Arch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "aarch64" | "arm64" => Ok(Arch::Aarch64),
            "x86_64" | "amd64" => Ok(Arch::X86_64),
            other => Err(format!(
                "unknown architecture `{other}` (expected aarch64 or x86_64)"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_arch_values_match_uapi() {
        assert_eq!(Arch::Aarch64.audit_arch(), 0xC000_00B7);
        assert_eq!(Arch::X86_64.audit_arch(), 0xC000_003E);
    }

    #[test]
    fn parse_round_trip() {
        for arch in Arch::ALL {
            assert_eq!(arch.name().parse::<Arch>().unwrap(), arch);
        }
        assert!("riscv64".parse::<Arch>().is_err());
    }
}
