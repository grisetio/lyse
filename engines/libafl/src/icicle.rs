//! icicle-vm target: runs one function of the sample per input (feature
//! `libafl-fuzz`).
//!
//! Harness ABI, modelled on `LLVMFuzzerTestOneInput(data, size)`:
//!
//! - The sample's loadable segments are mapped with their own permissions.
//! - The input is written at the **end** of a read-write region followed by an
//!   unmapped guard page, so any over-read faults.
//! - Argument 0 is the input pointer, argument 1 its length (SysV AMD64,
//!   Microsoft x64 for PE, or AAPCS64). The return address is a sentinel page
//!   with a breakpoint; reaching it is a normal return.
//! - Each block entry is recorded by a block hook and replayed into the edge
//!   map. Exits map onto the closed [`CrashKind`] set.
//!
//! icicle runs as a pure interpreter (`enable_jit = false`), as in
//! `guest/crates/w-verify`. Target code never runs natively.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::rc::Rc;

use icicle_vm::cpu::mem::{Mapping, perm};
use icicle_vm::cpu::{Config, Cpu, ExceptionCode, ShadowStackState};
use icicle_vm::{Snapshot, Vm, VmExit};
use object::{Architecture, BinaryFormat, Object, ObjectSegment, SegmentFlags};

use crate::EngineError;
use crate::executor::{Coverage, Outcome, Target};
use crate::wire::CrashKind;

pub const RETURN_SENTINEL_VA: u64 = 0x0000_5000_0300_0000;
pub const STACK_BASE: u64 = 0x0000_7fff_f000_0000;
pub const STACK_SIZE: u64 = 0x0010_0000;
pub const STACK_TOP: u64 = STACK_BASE + STACK_SIZE - 0x1000;
pub const INPUT_BASE: u64 = 0x0000_7000_0000_0000;
/// Most block entries recorded per execution.
pub const MAX_TRACE: usize = 1 << 20;
const PAGE: u64 = 0x1000;

#[derive(Debug, Clone)]
pub struct IcicleConfig {
    pub sample: PathBuf,
    /// Ghidra `Processors` directory holding the SLEIGH specs.
    pub sleigh_dir: Option<PathBuf>,
    pub entry_va: u64,
    pub max_input_len: u32,
    pub max_insns_per_exec: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Abi {
    SysV,
    Win64,
    Aapcs64,
}

impl Abi {
    const fn triple(self) -> &'static str {
        match self {
            Self::SysV | Self::Win64 => "x86_64-none",
            Self::Aapcs64 => "aarch64-none",
        }
    }

    const fn sentinel(self) -> &'static [u8] {
        match self {
            Self::SysV | Self::Win64 => &[0xF4],        // hlt
            Self::Aapcs64 => &[0x00, 0x00, 0x20, 0xD4], // brk #0
        }
    }

    const fn arg_regs(self) -> (&'static str, &'static str) {
        match self {
            Self::SysV => ("RDI", "RSI"),
            Self::Win64 => ("RCX", "RDX"),
            Self::Aapcs64 => ("x0", "x1"),
        }
    }
}

pub struct IcicleTarget {
    vm: Vm,
    base: Snapshot,
    abi: Abi,
    arg0: pcode::VarNode,
    arg1: pcode::VarNode,
    sp: pcode::VarNode,
    lr: Option<pcode::VarNode>,
    entry_va: u64,
    input_end: u64,
    max_insns: u64,
    trace: Rc<RefCell<Vec<u64>>>,
}

fn round_up(v: u64) -> u64 {
    v.saturating_add(PAGE - 1) & !(PAGE - 1)
}

fn seg_perms(flags: SegmentFlags) -> u8 {
    let (r, w, x) = match flags {
        SegmentFlags::Elf { p_flags, .. } => {
            let p_flags = p_flags.0;
            ((p_flags & 4) != 0, (p_flags & 2) != 0, (p_flags & 1) != 0)
        }
        SegmentFlags::MachO { initprot, .. } => {
            let initprot = initprot.0;
            (
                (initprot & 1) != 0,
                (initprot & 2) != 0,
                (initprot & 4) != 0,
            )
        }
        SegmentFlags::Coff { characteristics } => {
            let c = characteristics.0;
            (
                (c & 0x4000_0000) != 0,
                (c & 0x8000_0000) != 0,
                (c & 0x2000_0000) != 0,
            )
        }
        _ => (true, false, true),
    };
    let mut p = 0u8;
    if r {
        p |= perm::READ;
    }
    if w {
        p |= perm::WRITE;
    }
    if x {
        p |= perm::EXEC;
    }
    p
}

fn map(vm: &mut Vm, start: u64, len: u64, p: u8) -> Result<(), EngineError> {
    if vm.cpu.mem.map_memory_len(
        start,
        len,
        Mapping {
            perm: p | perm::INIT,
            value: 0,
        },
    ) {
        Ok(())
    } else {
        Err(EngineError::LoadFailed)
    }
}

impl IcicleTarget {
    pub fn new(cfg: &IcicleConfig) -> Result<Self, EngineError> {
        let bytes = std::fs::read(&cfg.sample).map_err(|_| EngineError::LoadFailed)?;
        let file = object::File::parse(&*bytes).map_err(|_| EngineError::LoadFailed)?;
        let abi = match (file.architecture(), file.format()) {
            (Architecture::X86_64, BinaryFormat::Pe) => Abi::Win64,
            (Architecture::X86_64, _) => Abi::SysV,
            (Architecture::Aarch64, _) => Abi::Aapcs64,
            _ => return Err(EngineError::UnsupportedArch),
        };

        let sleigh = cfg
            .sleigh_dir
            .as_ref()
            .ok_or(EngineError::SleighUnavailable)?;
        let mut config = Config::from_target_triple(abi.triple());
        config.enable_jit = false;
        config.shadow_stack = ShadowStackState::Disabled;
        config.track_uninitialized = false;
        let mut vm = icicle_vm::build_with_path(&config, sleigh)
            .map_err(|_| EngineError::SleighUnavailable)?;
        vm.enable_jit = false;
        vm.enable_recompilation = false;

        // Union page permissions across segments, then map contiguous runs.
        let mut pages: BTreeMap<u64, u8> = BTreeMap::new();
        let mut entry_exec = false;
        let mut images = Vec::new();
        for seg in file.segments() {
            let p = seg_perms(seg.flags());
            let (va, size) = (seg.address(), seg.size());
            if p == 0 || size == 0 {
                continue; // e.g. __PAGEZERO
            }
            if p & perm::EXEC != 0 && (va..va.saturating_add(size)).contains(&cfg.entry_va) {
                entry_exec = true;
            }
            let mut page = va & !(PAGE - 1);
            while page < round_up(va.saturating_add(size)) {
                *pages.entry(page).or_insert(0) |= p;
                page += PAGE;
            }
            if let Ok(data) = seg.data() {
                images.push((va, data[..data.len().min(size as usize)].to_vec()));
            }
        }
        if !entry_exec {
            return Err(EngineError::EntryUnmapped);
        }
        let mut run: Option<(u64, u64, u8)> = None;
        for (page, p) in pages {
            run = match run {
                Some((s, e, rp)) if e == page && rp == p => Some((s, e + PAGE, rp)),
                Some((s, e, rp)) => {
                    map(&mut vm, s, e - s, rp)?;
                    Some((page, page + PAGE, p))
                }
                None => Some((page, page + PAGE, p)),
            };
        }
        if let Some((s, e, rp)) = run {
            map(&mut vm, s, e - s, rp)?;
        }
        for (va, data) in &images {
            vm.cpu
                .mem
                .write_bytes(*va, data, perm::NONE)
                .map_err(|_| EngineError::LoadFailed)?;
        }

        map(&mut vm, STACK_BASE, STACK_SIZE, perm::READ | perm::WRITE)?;
        map(&mut vm, RETURN_SENTINEL_VA, PAGE, perm::READ | perm::EXEC)?;
        vm.cpu
            .mem
            .write_bytes(RETURN_SENTINEL_VA, abi.sentinel(), perm::NONE)
            .map_err(|_| EngineError::LoadFailed)?;
        vm.add_breakpoint(RETURN_SENTINEL_VA);
        let input_len = round_up(u64::from(cfg.max_input_len.max(1)));
        map(&mut vm, INPUT_BASE, input_len, perm::READ | perm::WRITE)?;

        let get = |cpu: &Cpu, name: &str| {
            cpu.arch
                .sleigh
                .get_varnode(name)
                .ok_or(EngineError::UnsupportedArch)
        };
        let (a0, a1) = abi.arg_regs();
        let arg0 = get(&vm.cpu, a0)?;
        let arg1 = get(&vm.cpu, a1)?;
        let (sp, lr) = match abi {
            Abi::Aapcs64 => (get(&vm.cpu, "sp")?, Some(get(&vm.cpu, "x30")?)),
            _ => (get(&vm.cpu, "RSP")?, None),
        };

        let trace = Rc::new(RefCell::new(Vec::new()));
        let t = Rc::clone(&trace);
        let hook = vm.cpu.add_hook(move |_cpu: &mut Cpu, addr: u64| {
            let mut t = t.borrow_mut();
            if t.len() < MAX_TRACE {
                t.push(addr);
            }
        });
        icicle_vm::injector::register_block_hook_injector(&mut vm, 0, u64::MAX, hook);

        let base = vm.snapshot();
        Ok(Self {
            vm,
            base,
            abi,
            arg0,
            arg1,
            sp,
            lr,
            entry_va: cfg.entry_va,
            input_end: INPUT_BASE + input_len,
            max_insns: cfg.max_insns_per_exec,
            trace,
        })
    }

    fn setup(&mut self, input: &[u8]) -> Result<(), ()> {
        let start = self.input_end - input.len() as u64;
        let cpu = &mut self.vm.cpu;
        cpu.mem
            .write_bytes(start, input, perm::NONE)
            .map_err(|_| ())?;
        cpu.write_reg(self.arg0, start);
        cpu.write_reg(self.arg1, input.len() as u64);
        match self.abi {
            Abi::SysV | Abi::Win64 => {
                // RSP % 16 == 8 at entry, return address at [RSP]; Win64
                // also reserves 32 bytes of home space above it.
                let home = if self.abi == Abi::Win64 { 32 } else { 0 };
                let sp = STACK_TOP - home - 8;
                cpu.mem
                    .write_bytes(sp, &RETURN_SENTINEL_VA.to_le_bytes(), perm::NONE)
                    .map_err(|_| ())?;
                cpu.write_reg(self.sp, sp);
                icicle_vm::x86::set_eflags(cpu, 0x0002);
            }
            Abi::Aapcs64 => {
                cpu.write_reg(self.sp, STACK_TOP);
                if let Some(lr) = self.lr {
                    cpu.write_reg(lr, RETURN_SENTINEL_VA);
                }
            }
        }
        cpu.write_pc(self.entry_va);
        Ok(())
    }

    fn mapped(&mut self, addr: u64) -> bool {
        let mut b = [0u8; 1];
        self.vm.cpu.mem.read_bytes(addr, &mut b, perm::NONE).is_ok()
    }

    fn classify(&mut self, exit: VmExit) -> Outcome {
        let pc = self.vm.cpu.read_pc();
        let crash = |kind, fault_addr| Outcome::Crash {
            kind,
            pc,
            fault_addr,
        };
        let in_stack_guard =
            |a: u64| (STACK_BASE.saturating_sub(16 * PAGE)..STACK_BASE).contains(&a);
        match exit {
            VmExit::Breakpoint if pc == RETURN_SENTINEL_VA => Outcome::Ok,
            VmExit::InstructionLimit => crash(CrashKind::Timeout, None),
            VmExit::UnhandledException((code, addr)) => match code {
                ExceptionCode::ReadUnmapped
                | ExceptionCode::ReadPerm
                | ExceptionCode::ReadUnaligned
                | ExceptionCode::ReadWatch
                | ExceptionCode::ReadUninitialized => {
                    if in_stack_guard(addr) {
                        crash(CrashKind::StackOverflow, Some(addr))
                    } else {
                        crash(CrashKind::SegvRead, Some(addr))
                    }
                }
                ExceptionCode::WriteUnmapped
                | ExceptionCode::WritePerm
                | ExceptionCode::WriteWatch
                | ExceptionCode::WriteUnaligned
                | ExceptionCode::SelfModifyingCode => {
                    if in_stack_guard(addr) {
                        crash(CrashKind::StackOverflow, Some(addr))
                    } else {
                        crash(CrashKind::SegvWrite, Some(addr))
                    }
                }
                ExceptionCode::ExecViolation
                | ExceptionCode::ExecUnaligned
                | ExceptionCode::CodeNotTranslated => {
                    if self.mapped(pc) {
                        crash(CrashKind::SegvExec, Some(pc))
                    } else {
                        crash(CrashKind::UnmappedFetch, Some(pc))
                    }
                }
                ExceptionCode::InvalidInstruction
                | ExceptionCode::UnimplementedOp
                | ExceptionCode::InvalidOpSize
                | ExceptionCode::InvalidFloatSize
                | ExceptionCode::UnknownCpuID
                | ExceptionCode::Unsupported => crash(CrashKind::IllegalInsn, None),
                ExceptionCode::DivisionException => crash(CrashKind::DivByZero, None),
                ExceptionCode::SoftwareBreakpoint | ExceptionCode::Halt => {
                    crash(CrashKind::Breakpoint, None)
                }
                ExceptionCode::ShadowStackOverflow => crash(CrashKind::StackOverflow, None),
                _ => crash(CrashKind::Other, None),
            },
            VmExit::Halt | VmExit::Breakpoint => crash(CrashKind::Breakpoint, None),
            _ => crash(CrashKind::Other, None),
        }
    }
}

impl Target for IcicleTarget {
    fn run(&mut self, input: &[u8], cov: &mut Coverage<'_>) -> Outcome {
        self.vm.restore(&self.base);
        self.trace.borrow_mut().clear();
        let room = self.input_end - INPUT_BASE;
        let input = &input[..input.len().min(room as usize)];
        if self.setup(input).is_err() {
            return Outcome::Crash {
                kind: CrashKind::Other,
                pc: self.entry_va,
                fault_addr: None,
            };
        }
        let exit = self.vm.step(self.max_insns);
        for &va in self.trace.borrow().iter() {
            cov.block(va);
        }
        self.classify(exit)
    }
}
