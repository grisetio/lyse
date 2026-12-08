#![forbid(unsafe_code)]

//! Clean-room ABI setup and stub calling-convention marshalling for `icicle-vm`
//! (SysV AMD64 ABI, AAPCS64, Microsoft x64 ABI subset).
//!
//! See `PROVENANCE.md` for public ABI specifications referenced.

use icicle_vm::cpu::{Cpu, mem::perm};
use lyse_proto::attest::{MAX_FAIL_INPUT_BYTES, TargetArchAbi, TargetTriple};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiKind {
    SysVAmd64,
    Aapcs64,
    Win64,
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

    pub const fn is_aarch64(self) -> bool {
        matches!(self, Self::Aapcs64)
    }

    pub const fn icicle_triple(self) -> &'static str {
        match self {
            Self::SysVAmd64 | Self::Win64 => "x86_64-none",
            Self::Aapcs64 => "aarch64-none",
        }
    }

    /// Minimal single-instruction return encoding placed at stub trampolines.
    pub const fn ret_insn_bytes(self) -> &'static [u8] {
        match self {
            Self::SysVAmd64 | Self::Win64 => &[0xC3],   // ret
            Self::Aapcs64 => &[0xC0, 0x03, 0x5F, 0xD6], // ret (x30)
        }
    }

    /// Minimal halt/trap instruction placed at `RETURN_SENTINEL_VA`.
    pub const fn sentinel_insn_bytes(self) -> &'static [u8] {
        match self {
            Self::SysVAmd64 | Self::Win64 => &[0xF4],   // hlt
            Self::Aapcs64 => &[0x00, 0x00, 0x20, 0xD4], // brk #0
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
        }

        cpu.write_pc(entry_va);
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
            let stack_base = match self.kind {
                AbiKind::SysVAmd64 => sp.wrapping_add(8),
                AbiKind::Win64 => sp.wrapping_add(40),
                AbiKind::Aapcs64 => sp,
            };
            for i in 0..(arity - reg_count) {
                let addr = stack_base.wrapping_add((i as u64) * 8);
                let mut buf = [0u8; 8];
                let val = if cpu.mem.read_bytes(addr, &mut buf, perm::READ).is_ok() {
                    u64::from_le_bytes(buf)
                } else {
                    0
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
