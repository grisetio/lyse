#![forbid(unsafe_code)]

//! Clean-room ABI setup and stub calling-convention marshalling for `icicle-vm`
//! (SysV AMD64 ABI, AAPCS64, Microsoft x64 ABI subset, x86 cdecl, and ARM32 AAPCS).
//!
//! See `PROVENANCE.md` for public ABI specifications referenced.

use icicle_vm::cpu::{Cpu, mem::perm};
use lyse_proto::attest::{MAX_FAIL_INPUT_BYTES, TargetArchAbi, TargetTriple};
use lyse_proto::caps::TargetFormatIsa;
use lyse_proto::hash::Sha256Hasher;
use pcode::VarNode;

use crate::ipc::{CaseInput, ConcreteParam};

/// Preferred base VA for relocated candidate `.o` sections in `candidate-emu`.
pub const CANDIDATE_CODE_BASE: u64 = 0x0000_5000_0000_0000;
/// Base VA of stub trampoline pages (1 page per stub), placed 32 MiB above
/// `CANDIDATE_CODE_BASE` so both x86-64 `rel32` (±2 GiB) and AArch64 `bl`
/// (±128 MiB) direct call relocations reach every stub without thunks.
pub const STUB_TRAMPOLINE_BASE: u64 = 0x0000_5000_0200_0000;
/// Virtual address of the 1-page return sentinel (mapped RX, breakpointed).
pub const RETURN_SENTINEL_VA: u64 = 0x0000_5000_0300_0000;
/// Base VA for pointer parameter buffers (separated by unmapped guard pages).
pub const INPUT_BUF_BASE: u64 = 0x0000_7000_0000_0000;
/// Stride per pointer parameter slot (64 KiB buffer + 64 KiB guard = 128 KiB).
pub const INPUT_BUF_STRIDE: u64 = 0x0002_0000;
/// Emulated stack region (1 MiB, 16-byte aligned top, guard pages above/below).
pub const STACK_BASE: u64 = 0x0000_7fff_f000_0000;
pub const STACK_SIZE: u64 = 0x0010_0000;
pub const STACK_TOP: u64 = STACK_BASE + STACK_SIZE - 0x1000;

/// 32-bit virtual address layout for `X86Cdecl` and `Arm32Aapcs` (fits cleanly in `u32`).
pub const CANDIDATE_CODE_BASE_32: u64 = 0x5000_0000;
pub const STUB_TRAMPOLINE_BASE_32: u64 = 0x5200_0000;
pub const RETURN_SENTINEL_VA_32: u64 = 0x5300_0000;
pub const INPUT_BUF_BASE_32: u64 = 0x7000_0000;
pub const STACK_BASE_32: u64 = 0x7ff0_0000;
pub const STACK_TOP_32: u64 = STACK_BASE_32 + STACK_SIZE - 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiKind {
    SysVAmd64,
    Aapcs64,
    Win64,
    X86Cdecl,
    Arm32Aapcs,
}

impl AbiKind {
    pub const fn from_arch_abi(abi: TargetArchAbi) -> Self {
        match abi.triple {
            TargetTriple::X86_64LinuxGnu | TargetTriple::X86_64AppleDarwin => Self::SysVAmd64,
            TargetTriple::Aarch64LinuxGnu
            | TargetTriple::Arm64AppleDarwin
            | TargetTriple::Arm64eAppleDarwin => Self::Aapcs64,
            TargetTriple::X86_64PcWindowsMsvc => Self::Win64,
        }
    }

    /// Resolve the emulation ABI directly from a parsed binary's [`TargetFormatIsa`],
    /// including 32-bit x86 (`ElfX86`, `PeX86`) and ARM32 (`ElfArm32`).
    pub const fn from_format_isa(format_isa: TargetFormatIsa) -> Option<Self> {
        match format_isa {
            TargetFormatIsa::ElfX86_64 | TargetFormatIsa::MachoX86_64 => Some(Self::SysVAmd64),
            TargetFormatIsa::ElfAarch64
            | TargetFormatIsa::MachoArm64
            | TargetFormatIsa::MachoArm64e => Some(Self::Aapcs64),
            TargetFormatIsa::PeX86_64 => Some(Self::Win64),
            TargetFormatIsa::ElfX86 | TargetFormatIsa::PeX86 => Some(Self::X86Cdecl),
            TargetFormatIsa::ElfArm32 => Some(Self::Arm32Aapcs),
            TargetFormatIsa::ElfRiscv64
            | TargetFormatIsa::ElfRiscv32
            | TargetFormatIsa::ElfMips
            | TargetFormatIsa::AndroidApk
            | TargetFormatIsa::IosIpa
            | TargetFormatIsa::Other => None,
        }
    }

    pub const fn is_aarch64(self) -> bool {
        matches!(self, Self::Aapcs64)
    }

    pub const fn is_arm32(self) -> bool {
        matches!(self, Self::Arm32Aapcs)
    }

    pub const fn is_32bit(self) -> bool {
        matches!(self, Self::X86Cdecl | Self::Arm32Aapcs)
    }

    pub const fn ptr_size(self) -> u64 {
        if self.is_32bit() { 4 } else { 8 }
    }

    pub const fn candidate_code_base(self) -> u64 {
        if self.is_32bit() {
            CANDIDATE_CODE_BASE_32
        } else {
            CANDIDATE_CODE_BASE
        }
    }

    pub const fn stub_trampoline_base(self) -> u64 {
        if self.is_32bit() {
            STUB_TRAMPOLINE_BASE_32
        } else {
            STUB_TRAMPOLINE_BASE
        }
    }

    pub const fn return_sentinel_va(self) -> u64 {
        if self.is_32bit() {
            RETURN_SENTINEL_VA_32
        } else {
            RETURN_SENTINEL_VA
        }
    }

    pub const fn input_buf_base(self) -> u64 {
        if self.is_32bit() {
            INPUT_BUF_BASE_32
        } else {
            INPUT_BUF_BASE
        }
    }

    pub const fn stack_base(self) -> u64 {
        if self.is_32bit() {
            STACK_BASE_32
        } else {
            STACK_BASE
        }
    }

    pub const fn stack_top(self) -> u64 {
        if self.is_32bit() {
            STACK_TOP_32
        } else {
            STACK_TOP
        }
    }

    pub const fn icicle_triple(self) -> &'static str {
        match self {
            Self::SysVAmd64 | Self::Win64 => "x86_64-none",
            Self::Aapcs64 => "aarch64-none",
            Self::X86Cdecl => "i686-unknown-linux-gnu",
            Self::Arm32Aapcs => "armv7-unknown-linux-gnu",
        }
    }

    /// Minimal single-instruction return encoding placed at stub trampolines.
    pub const fn ret_insn_bytes(self) -> &'static [u8] {
        match self {
            Self::SysVAmd64 | Self::Win64 | Self::X86Cdecl => &[0xC3], // ret
            Self::Aapcs64 => &[0xC0, 0x03, 0x5F, 0xD6],                // ret (x30)
            Self::Arm32Aapcs => &[0x1E, 0xFF, 0x2F, 0xE1],             // bx lr
        }
    }

    /// Minimal halt/trap instruction placed at `return_sentinel_va()`.
    pub const fn sentinel_insn_bytes(self) -> &'static [u8] {
        match self {
            Self::SysVAmd64 | Self::Win64 | Self::X86Cdecl => &[0xF4], // hlt
            Self::Aapcs64 => &[0x00, 0x00, 0x20, 0xD4],                // brk #0
            Self::Arm32Aapcs => &[0x70, 0x00, 0x20, 0xE1],             // bkpt #0
        }
    }
}

/// Cached SLEIGH `VarNode` handles for fast per-case ABI register setup.
#[derive(Debug, Clone)]
pub struct AbiRegs {
    pub kind: AbiKind,
    pub arg_regs: Vec<VarNode>,
    pub ret_reg: VarNode,
    pub sp_reg: VarNode,
    pub lr_reg: Option<VarNode>,
    pub zero_regs: Vec<VarNode>,
}

impl AbiRegs {
    pub fn resolve(cpu: &Cpu, kind: AbiKind) -> Result<Self, String> {
        let get = |name: &str| {
            cpu.arch
                .sleigh
                .get_varnode(name)
                .ok_or_else(|| format!("missing SLEIGH register `{name}`"))
        };

        match kind {
            AbiKind::SysVAmd64 => {
                let arg_regs = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                let zero_regs = [
                    "RAX", "RBX", "RBP", "R10", "R11", "R12", "R13", "R14", "R15",
                ]
                .into_iter()
                .map(get)
                .collect::<Result<Vec<_>, _>>()?;
                Ok(Self {
                    kind,
                    arg_regs,
                    ret_reg: get("RAX")?,
                    sp_reg: get("RSP")?,
                    lr_reg: None,
                    zero_regs,
                })
            }
            AbiKind::Win64 => {
                let arg_regs = ["RCX", "RDX", "R8", "R9"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                let zero_regs = [
                    "RAX", "RBX", "RBP", "RSI", "RDI", "R10", "R11", "R12", "R13", "R14", "R15",
                ]
                .into_iter()
                .map(get)
                .collect::<Result<Vec<_>, _>>()?;
                Ok(Self {
                    kind,
                    arg_regs,
                    ret_reg: get("RAX")?,
                    sp_reg: get("RSP")?,
                    lr_reg: None,
                    zero_regs,
                })
            }
            AbiKind::Aapcs64 => {
                let arg_regs = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                let mut zero_regs = Vec::new();
                for idx in 8..=29 {
                    zero_regs.push(get(&format!("x{idx}"))?);
                }
                Ok(Self {
                    kind,
                    arg_regs,
                    ret_reg: get("x0")?,
                    sp_reg: get("sp")?,
                    lr_reg: Some(get("x30")?),
                    zero_regs,
                })
            }
            AbiKind::X86Cdecl => {
                let zero_regs = ["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self {
                    kind,
                    arg_regs: Vec::new(),
                    ret_reg: get("EAX")?,
                    sp_reg: get("ESP")?,
                    lr_reg: None,
                    zero_regs,
                })
            }
            AbiKind::Arm32Aapcs => {
                let arg_regs = ["r0", "r1", "r2", "r3"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                let zero_regs = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12"]
                    .into_iter()
                    .map(get)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Self {
                    kind,
                    arg_regs,
                    ret_reg: get("r0")?,
                    sp_reg: get("sp")?,
                    lr_reg: Some(get("lr")?),
                    zero_regs,
                })
            }
        }
    }

    /// Configure CPU registers and initial stack frame for a call to `entry_va`
    /// with concrete integer/pointer `args`.
    pub fn setup_call(&self, cpu: &mut Cpu, entry_va: u64, args: &[u64]) -> Result<(), String> {
        for &r in &self.zero_regs {
            cpu.write_reg(r, 0);
        }
        for &r in &self.arg_regs {
            cpu.write_reg(r, 0);
        }

        let reg_count = self.arg_regs.len();
        for (i, &val) in args.iter().take(reg_count).enumerate() {
            cpu.write_reg(self.arg_regs[i], val);
        }
        let stack_args = if args.len() > reg_count {
            &args[reg_count..]
        } else {
            &[]
        };

        match self.kind {
            AbiKind::SysVAmd64 => {
                // SysV AMD64 ABI §3.2.2: RSP is 16-byte aligned before `call`,
                // so RSP % 16 == 8 at function entry with return address at [RSP].
                let extra_slots = stack_args.len() as u64;
                let extra_bytes = ((extra_slots * 8) + 15) & !15;
                let sp = STACK_TOP - extra_bytes - 8;
                cpu.mem
                    .write_bytes(sp, &RETURN_SENTINEL_VA.to_le_bytes(), perm::NONE)
                    .map_err(|e| format!("failed to write return address: {e}"))?;
                for (i, &val) in stack_args.iter().enumerate() {
                    let addr = sp + 8 + (i as u64) * 8;
                    cpu.mem
                        .write_bytes(addr, &val.to_le_bytes(), perm::NONE)
                        .map_err(|e| format!("failed to write stack arg: {e}"))?;
                }
                cpu.write_reg(self.sp_reg, sp);
                icicle_vm::x86::set_eflags(cpu, 0x0002);
            }
            AbiKind::Win64 => {
                // Microsoft x64 ABI: 32-byte home space above return address;
                // RSP % 16 == 8 at function entry.
                let extra_slots = stack_args.len() as u64;
                let extra_bytes = ((extra_slots * 8) + 15) & !15;
                let sp = STACK_TOP - 32 - extra_bytes - 8;
                cpu.mem
                    .write_bytes(sp, &RETURN_SENTINEL_VA.to_le_bytes(), perm::NONE)
                    .map_err(|e| format!("failed to write return address: {e}"))?;
                for (i, &val) in stack_args.iter().enumerate() {
                    let addr = sp + 40 + (i as u64) * 8;
                    cpu.mem
                        .write_bytes(addr, &val.to_le_bytes(), perm::NONE)
                        .map_err(|e| format!("failed to write stack arg: {e}"))?;
                }
                cpu.write_reg(self.sp_reg, sp);
                icicle_vm::x86::set_eflags(cpu, 0x0002);
            }
            AbiKind::Aapcs64 => {
                // AAPCS64 §6.2.2: SP is 16-byte aligned at function entry;
                // return address is in x30 (LR).
                let extra_slots = stack_args.len() as u64;
                let extra_bytes = ((extra_slots * 8) + 15) & !15;
                let sp = STACK_TOP - extra_bytes;
                for (i, &val) in stack_args.iter().enumerate() {
                    let addr = sp + (i as u64) * 8;
                    cpu.mem
                        .write_bytes(addr, &val.to_le_bytes(), perm::NONE)
                        .map_err(|e| format!("failed to write stack arg: {e}"))?;
                }
                cpu.write_reg(self.sp_reg, sp);
                if let Some(lr) = self.lr_reg {
                    cpu.write_reg(lr, RETURN_SENTINEL_VA);
                }
            }
            AbiKind::X86Cdecl => {
                // x86 cdecl / i386 SysV ABI: all arguments on the stack starting at [ESP + 4],
                // 4-byte return address at [ESP], (ESP + 4) 16-byte aligned at entry.
                let extra_slots = stack_args.len() as u64;
                let extra_bytes = ((extra_slots * 4) + 15) & !15;
                let sp = STACK_TOP_32 - extra_bytes - 4;
                let sentinel = RETURN_SENTINEL_VA_32 as u32;
                cpu.mem
                    .write_bytes(sp, &sentinel.to_le_bytes(), perm::NONE)
                    .map_err(|e| format!("failed to write return address: {e}"))?;
                for (i, &val) in stack_args.iter().enumerate() {
                    let addr = sp + 4 + (i as u64) * 4;
                    cpu.mem
                        .write_bytes(addr, &(val as u32).to_le_bytes(), perm::NONE)
                        .map_err(|e| format!("failed to write stack arg: {e}"))?;
                }
                cpu.write_reg(self.sp_reg, sp);
                icicle_vm::x86::set_eflags(cpu, 0x0002);
            }
            AbiKind::Arm32Aapcs => {
                // ARM32 AAPCS §6.2.1.2: r0..r3 hold the first 4 arguments, remaining arguments
                // spill onto the 8-byte aligned stack at [SP + 0], [SP + 4], ...; return address
                // is in LR (even VA -> ARM mode return sentinel).
                let extra_slots = stack_args.len() as u64;
                let extra_bytes = ((extra_slots * 4) + 7) & !7;
                let sp = STACK_TOP_32 - extra_bytes;
                for (i, &val) in stack_args.iter().enumerate() {
                    let addr = sp + (i as u64) * 4;
                    cpu.mem
                        .write_bytes(addr, &(val as u32).to_le_bytes(), perm::NONE)
                        .map_err(|e| format!("failed to write stack arg: {e}"))?;
                }
                cpu.write_reg(self.sp_reg, sp);
                if let Some(lr) = self.lr_reg {
                    cpu.write_reg(lr, RETURN_SENTINEL_VA_32);
                }
            }
        }

        match self.kind {
            AbiKind::Arm32Aapcs => {
                // Odd entry VA selects Thumb mode (`isa_mode = 1`) with bit 0 cleared from PC.
                if (entry_va & 1) == 1 {
                    cpu.set_isa_mode(1);
                    cpu.write_pc((entry_va & !1) & 0xffff_ffff);
                } else {
                    cpu.set_isa_mode(0);
                    cpu.write_pc(entry_va & 0xffff_ffff);
                }
            }
            AbiKind::X86Cdecl => {
                cpu.write_pc(entry_va & 0xffff_ffff);
            }
            _ => {
                cpu.write_pc(entry_va);
            }
        }
        Ok(())
    }

    /// Read `arity` ABI arguments upon entering a stubbed external function.
    pub fn read_stub_args(&self, cpu: &mut Cpu, arity: u8) -> Vec<u64> {
        let arity = arity as usize;
        let mut out = Vec::with_capacity(arity);
        let reg_count = self.arg_regs.len();
        for i in 0..arity.min(reg_count) {
            out.push(cpu.read_reg(self.arg_regs[i]));
        }
        if arity > reg_count {
            let sp = cpu.read_reg(self.sp_reg);
            let slot_size = self.kind.ptr_size();
            let stack_base = match self.kind {
                AbiKind::SysVAmd64 => sp.wrapping_add(8),
                AbiKind::Win64 => sp.wrapping_add(40),
                AbiKind::Aapcs64 => sp,
                AbiKind::X86Cdecl => (sp & 0xffff_ffff).wrapping_add(4),
                AbiKind::Arm32Aapcs => sp & 0xffff_ffff,
            };
            for i in 0..(arity - reg_count) {
                let addr = stack_base.wrapping_add((i as u64) * slot_size);
                let val = if slot_size == 4 {
                    let mut buf = [0u8; 4];
                    if cpu.mem.read_bytes(addr, &mut buf, perm::READ).is_ok() {
                        u64::from(u32::from_le_bytes(buf))
                    } else {
                        0
                    }
                } else {
                    let mut buf = [0u8; 8];
                    if cpu.mem.read_bytes(addr, &mut buf, perm::READ).is_ok() {
                        u64::from_le_bytes(buf)
                    } else {
                        0
                    }
                };
                out.push(val);
            }
        }
        out
    }

    /// Write the return value and execute an ABI-compliant return to the caller, returning the
    /// return address.
    pub fn return_from_stub(&self, cpu: &mut Cpu, retval: u64) -> Result<u64, String> {
        cpu.write_reg(self.ret_reg, retval);
        match self.kind {
            AbiKind::SysVAmd64 | AbiKind::Win64 => {
                let sp = cpu.read_reg(self.sp_reg);
                let mut buf = [0u8; 8];
                cpu.mem
                    .read_bytes(sp, &mut buf, perm::READ)
                    .map_err(|e| format!("failed to pop stub return address: {e}"))?;
                let ret_addr = u64::from_le_bytes(buf);
                cpu.write_reg(self.sp_reg, sp.wrapping_add(8));
                cpu.write_pc(ret_addr);
                Ok(ret_addr)
            }
            AbiKind::Aapcs64 => {
                let lr = self.lr_reg.ok_or_else(|| "missing x30".to_string())?;
                let ret_addr = cpu.read_reg(lr);
                cpu.write_pc(ret_addr);
                Ok(ret_addr)
            }
            AbiKind::X86Cdecl => {
                let sp = cpu.read_reg(self.sp_reg) & 0xffff_ffff;
                let mut buf = [0u8; 4];
                cpu.mem
                    .read_bytes(sp, &mut buf, perm::READ)
                    .map_err(|e| format!("failed to pop stub return address: {e}"))?;
                let ret_addr = u64::from(u32::from_le_bytes(buf));
                cpu.write_reg(self.sp_reg, sp.wrapping_add(4) & 0xffff_ffff);
                cpu.write_pc(ret_addr);
                Ok(ret_addr)
            }
            AbiKind::Arm32Aapcs => {
                let lr = self.lr_reg.ok_or_else(|| "missing lr".to_string())?;
                let raw_lr = cpu.read_reg(lr) & 0xffff_ffff;
                let (ret_addr, isa_mode) = if (raw_lr & 1) == 1 {
                    (raw_lr & !1, 1u8)
                } else {
                    (raw_lr, 0u8)
                };
                cpu.set_isa_mode(isa_mode);
                cpu.write_pc(ret_addr);
                Ok(ret_addr)
            }
        }
    }

    /// Read the 64-bit integer return register after execution returns to `RETURN_SENTINEL_VA`.
    pub fn read_return_value(&self, cpu: &mut Cpu) -> u64 {
        cpu.read_reg(self.ret_reg)
    }
}

/// Deterministic `StubBehavior::PureHash` output derived solely from `(stub_index, args)`.
pub fn stub_pure_hash(stub_index: u32, args: &[u64]) -> u64 {
    let mut h = Sha256Hasher::new();
    h.update(b"lyse-stub-purehash-v1");
    h.update(&stub_index.to_le_bytes());
    h.update(&(args.len() as u32).to_le_bytes());
    for &a in args {
        h.update(&a.to_le_bytes());
    }
    let digest = h.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// Canonical, bounded serialization of a concrete `CaseInput` for stingy
/// `FailFeedback::diverging_input` (INV-ATT-5: input bytes only, never outputs or seed).
pub fn encode_diverging_input(input: &CaseInput) -> Vec<u8> {
    let mut out = Vec::new();
    for p in &input.params {
        match p {
            ConcreteParam::Int(v) => {
                out.extend_from_slice(&v.to_le_bytes());
            }
            ConcreteParam::Buf(None) => {
                out.push(0);
            }
            ConcreteParam::Buf(Some(bytes)) => {
                out.push(1);
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        if out.len() >= MAX_FAIL_INPUT_BYTES {
            out.truncate(MAX_FAIL_INPUT_BYTES);
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use icicle_vm::VmExit;
    use icicle_vm::cpu::Config;
    use icicle_vm::cpu::mem::Mapping;

    use crate::coordinator::default_sleigh_processors_dir;

    #[test]
    fn format_isa_maps_32bit_and_64bit_abis() {
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::ElfX86),
            Some(AbiKind::X86Cdecl)
        );
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::PeX86),
            Some(AbiKind::X86Cdecl)
        );
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::ElfArm32),
            Some(AbiKind::Arm32Aapcs)
        );
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::ElfX86_64),
            Some(AbiKind::SysVAmd64)
        );
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::ElfAarch64),
            Some(AbiKind::Aapcs64)
        );
        assert_eq!(
            AbiKind::from_format_isa(TargetFormatIsa::PeX86_64),
            Some(AbiKind::Win64)
        );
        assert_eq!(AbiKind::from_format_isa(TargetFormatIsa::ElfRiscv64), None);
    }

    #[test]
    fn x86_cdecl_executes_stack_args_and_stub_return() {
        let sleigh_dir = default_sleigh_processors_dir();
        let kind = AbiKind::X86Cdecl;
        let mut config = Config::from_target_triple(kind.icicle_triple());
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build i686 vm");
        vm.enable_jit = false;

        let regs = AbiRegs::resolve(&vm.cpu, kind).expect("resolve x86 cdecl regs");

        // Map stack and return sentinel.
        assert!(vm.cpu.mem.map_memory_len(
            kind.stack_base(),
            STACK_SIZE,
            Mapping {
                perm: perm::READ | perm::WRITE | perm::INIT,
                value: 0,
            },
        ));
        let sentinel = kind.return_sentinel_va();
        assert!(vm.cpu.mem.map_memory_len(
            sentinel,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu
            .mem
            .write_bytes(sentinel, kind.sentinel_insn_bytes(), perm::NONE)
            .unwrap();
        vm.add_breakpoint(sentinel);

        // Hand-assembled x86 cdecl function:
        //   mov eax, [esp + 4]
        //   add eax, [esp + 8]
        //   sub eax, [esp + 12]
        //   ret
        let code_va = 0x0010_0000u64;
        let code: &[u8] = &[
            0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4]
            0x03, 0x44, 0x24, 0x08, // add eax, [esp+8]
            0x2b, 0x44, 0x24, 0x0c, // sub eax, [esp+12]
            0xc3, // ret
        ];
        assert!(vm.cpu.mem.map_memory_len(
            code_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu.mem.write_bytes(code_va, code, perm::NONE).unwrap();

        regs.setup_call(&mut vm.cpu, code_va, &[100, 250, 7])
            .expect("setup cdecl call");

        // Verify `read_stub_args` sees all 3 stack arguments cleanly at entry.
        assert_eq!(regs.read_stub_args(&mut vm.cpu, 3), vec![100, 250, 7]);

        let exit = vm.step(100);
        assert_eq!(exit, VmExit::Breakpoint);
        assert_eq!(vm.cpu.read_pc(), sentinel);
        assert_eq!(regs.read_return_value(&mut vm.cpu), 343);

        // Verify `return_from_stub` pops [esp] and writes eax cleanly.
        regs.setup_call(&mut vm.cpu, code_va, &[1, 2]).unwrap();
        let popped = regs.return_from_stub(&mut vm.cpu, 0x1234_5678).unwrap();
        assert_eq!(popped, sentinel);
        assert_eq!(vm.cpu.read_pc(), sentinel);
        assert_eq!(regs.read_return_value(&mut vm.cpu), 0x1234_5678);
    }

    #[test]
    fn arm32_aapcs_executes_arm_stack_spill_and_thumb_entry() {
        let sleigh_dir = default_sleigh_processors_dir();
        let kind = AbiKind::Arm32Aapcs;
        let mut config = Config::from_target_triple(kind.icicle_triple());
        config.enable_jit = false;
        let mut vm = icicle_vm::build_with_path(&config, &sleigh_dir).expect("build armv7 vm");
        vm.enable_jit = false;

        let regs = AbiRegs::resolve(&vm.cpu, kind).expect("resolve arm32 aapcs regs");

        // Map stack and return sentinel.
        assert!(vm.cpu.mem.map_memory_len(
            kind.stack_base(),
            STACK_SIZE,
            Mapping {
                perm: perm::READ | perm::WRITE | perm::INIT,
                value: 0,
            },
        ));
        let sentinel = kind.return_sentinel_va();
        assert!(vm.cpu.mem.map_memory_len(
            sentinel,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu
            .mem
            .write_bytes(sentinel, kind.sentinel_insn_bytes(), perm::NONE)
            .unwrap();
        vm.add_breakpoint(sentinel);

        // 1. ARM mode function taking 5 arguments (r0..r3 + stack spill [sp]):
        //   add r0, r0, r1
        //   add r0, r0, r2
        //   add r0, r0, r3
        //   ldr r1, [sp, #0]
        //   add r0, r0, r1
        //   bx  lr
        let arm_va = 0x0010_0000u64;
        let arm_insns: [u32; 6] = [
            0xe080_0001,
            0xe080_0002,
            0xe080_0003,
            0xe59d_1000,
            0xe080_0001,
            0xe12f_ff1e,
        ];
        let mut arm_bytes = Vec::new();
        for w in arm_insns {
            arm_bytes.extend_from_slice(&w.to_le_bytes());
        }
        assert!(vm.cpu.mem.map_memory_len(
            arm_va,
            0x1000,
            Mapping {
                perm: perm::READ | perm::EXEC | perm::INIT,
                value: 0,
            },
        ));
        vm.cpu
            .mem
            .write_bytes(arm_va, &arm_bytes, perm::NONE)
            .unwrap();

        // 2. Thumb mode function (entered via odd VA `thumb_va | 1`):
        //   adds r0, r0, r1  (0x1840)
        //   bx   lr          (0x4770)
        let thumb_va = 0x0010_0100u64;
        let thumb_bytes: &[u8] = &[0x40, 0x18, 0x70, 0x47];
        vm.cpu
            .mem
            .write_bytes(thumb_va, thumb_bytes, perm::NONE)
            .unwrap();

        // Execute ARM function with 5 arguments.
        regs.setup_call(&mut vm.cpu, arm_va, &[10, 20, 30, 40, 55])
            .expect("setup arm32 call");
        assert_eq!(vm.cpu.isa_mode(), 0);
        assert_eq!(
            regs.read_stub_args(&mut vm.cpu, 5),
            vec![10, 20, 30, 40, 55]
        );
        let exit = vm.step(100);
        assert_eq!(exit, VmExit::Breakpoint);
        assert_eq!(vm.cpu.read_pc(), sentinel);
        assert_eq!(regs.read_return_value(&mut vm.cpu), 155);

        // Execute Thumb function using odd entry VA (`thumb_va | 1`).
        regs.setup_call(&mut vm.cpu, thumb_va | 1, &[17, 25])
            .expect("setup thumb call");
        assert_eq!(vm.cpu.isa_mode(), 1);
        assert_eq!(vm.cpu.read_pc(), thumb_va);
        let exit_t = vm.step(100);
        assert_eq!(exit_t, VmExit::Breakpoint);
        assert_eq!(vm.cpu.read_pc(), sentinel);
        assert_eq!(regs.read_return_value(&mut vm.cpu), 42);

        // Verify `return_from_stub` preserves Thumb bit when returning to a Thumb caller.
        let lr = regs.lr_reg.unwrap();
        vm.cpu.write_reg(lr, (thumb_va + 2) | 1);
        let ret_addr = regs.return_from_stub(&mut vm.cpu, 99).unwrap();
        assert_eq!(ret_addr, thumb_va + 2);
        assert_eq!(vm.cpu.isa_mode(), 1);
        assert_eq!(vm.cpu.read_pc(), thumb_va + 2);
        assert_eq!(regs.read_return_value(&mut vm.cpu), 99);
    }
}
