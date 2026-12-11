#![forbid(unsafe_code)]

//! Resident Zone 2A SLEIGH concrete micro-emulator, gray-box prober, and runtime table capture.
//!
//! [`Z2aEmuSession`] maps one parsed binary slice into a pure-interpreter `icicle-vm`
//! (`enable_jit = false`: no `PROT_EXEC` memory, compatible with the `strict-rust` jail), with
//! the emulated stack, one argument buffer slot per ABI argument, the return sentinel, and the
//! import trampolines, then takes a single base snapshot. Every `EvalFn` run restores that
//! snapshot, so no state leaks from one call into the next.
//!
//! Control flow follows `target-emu`'s closure rule: every in-binary code range runs natively.
//! Import thunks (`.plt`, `__stubs`, ...) may run, because their only job is to jump through a
//! pointer slot. ELF pointer slots of `memcpy`, `memmove`, `memset`, `memcmp`, `bcmp`, `strlen`
//! and their `_chk` forms (by `JUMP_SLOT`, `GLOB_DAT`, or `IRELATIVE` resolver symbol) are bound
//! to trampolines answered by pure-Rust models over emulated memory; every other function slot is
//! bound to a trampoline that ends the run with `UnstubbedCall` at the thunk that reached it.
//! Control reaching any other address outside the closure, and every system call, also ends
//! the run with `UnstubbedCall`.
//!
//! `EvalMode::Probe` reruns the function from the snapshot over deterministic inputs of the
//! first buffer argument and summarizes per-byte influence and the XOR-keystream property.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use icicle_vm::cpu::lifter::BlockGroup;
use icicle_vm::cpu::mem::{Mapping, perm};
use icicle_vm::cpu::{Config, Cpu, Environment, Exception, ExceptionCode, ShadowStackState};
use icicle_vm::{BlockTable, CodeInjector, Snapshot, Vm, VmExit};
use lyse_proto::wire::{
    EvalArg, EvalCaptureRange, EvalFnRequest, EvalFnResult, EvalMemDiff, EvalMode,
    EvalProbeSummary, EvalStatus, EvalTap, EvalTapHit, MAX_EVAL_ARGS, MAX_EVAL_BUF_BYTES,
    MAX_EVAL_MEM_DIFFS, MAX_EVAL_PROBE_BYTES, MAX_EVAL_TAP_HITS,
};
use object::elf;
use object::read::elf::{FileHeader, Rel, Rela, SectionHeader, Sym};
use object::{Endianness, FileKind};

use crate::abi::{AbiKind, AbiRegs, INPUT_BUF_STRIDE, STACK_SIZE};
use crate::binary::ParsedTarget;
use crate::crypto_isa;
use crate::ipc::MappedSegment;

/// `Environment` exception value raised when control reaches code outside the closure.
const EVENT_UNSTUBBED: u64 = 0x5a_0001;
/// `Environment` exception values `EVENT_TRAMPOLINE_BASE + i` enter trampoline `i`.
const EVENT_TRAMPOLINE_BASE: u64 = 0x5a_1000;
/// Bytes between two trampolines in the trampoline pages.
const TRAMPOLINE_STRIDE: u64 = 16;
/// Upper bound on trampolines (bound import slots plus hooked import symbols).
const MAX_TRAMPOLINES: usize = 4096;
/// Largest byte count a libc model touches in one call (larger is reported as a fault).
const MAX_MODEL_BYTES: u64 = 16 << 20;
/// A thunk executed at most this many instructions before an escape is the escape's call site.
const RECENT_THUNK_INSNS: u64 = 8;
/// Single-byte perturbation probes cover the first this-many buffer bytes.
const MAX_PROBE_POSITIONS: usize = 64;
/// Upper bound on instruction addresses carrying the tap hook across a session's requests.
const MAX_HOOKED_TAP_VAS: usize = 256;
const PAGE: u64 = 0x1000;
/// Upper bound on the distinct bytes the target's segments map into one session.
const MAX_TOTAL_MAPPED_BYTES: u64 = 256 * 1024 * 1024;

/// A pure-memory C library function answered by a pure-Rust model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LibcModel {
    Memcpy,
    Memmove,
    Memset,
    Memcmp,
    Bcmp,
    Strlen,
    MemcpyChk,
    MemmoveChk,
    MemsetChk,
}

impl LibcModel {
    /// The model for an import or symbol name: ELF version suffixes (`memcpy@GLIBC_2.14`),
    /// leading underscores (Mach-O `_memcpy`, `__memcpy_chk`), and glibc's internal `__GI_`
    /// prefix are ignored.
    fn from_symbol(name: &str) -> Option<Self> {
        let base = name.split('@').next().unwrap_or(name);
        let base = base.trim_start_matches('_');
        let base = base.strip_prefix("GI_").unwrap_or(base);
        Some(match base {
            "memcpy" => Self::Memcpy,
            "memmove" => Self::Memmove,
            "memset" => Self::Memset,
            "memcmp" => Self::Memcmp,
            "bcmp" => Self::Bcmp,
            "strlen" => Self::Strlen,
            "memcpy_chk" => Self::MemcpyChk,
            "memmove_chk" => Self::MemmoveChk,
            "memset_chk" => Self::MemsetChk,
            _ => return None,
        })
    }

    const fn arity(self) -> u8 {
        match self {
            Self::Strlen => 1,
            Self::Memcpy | Self::Memmove | Self::Memset | Self::Memcmp | Self::Bcmp => 3,
            Self::MemcpyChk | Self::MemmoveChk | Self::MemsetChk => 4,
        }
    }
}

/// How an ELF pointer slot is bound at load time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportSlotKind {
    /// `JUMP_SLOT`: a function called through a PLT entry.
    Call(String),
    /// `GLOB_DAT`: a function or data address loaded from the GOT.
    Data(String),
    /// `IRELATIVE`: the slot holds what the resolver at this VA returns. `None` for `REL`
    /// relocations, whose implicit addend is the slot's initial contents.
    IRelative(Option<u64>),
}

/// One ELF import pointer slot (`r_offset`) and its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSlot {
    pub slot_va: u64,
    pub kind: ImportSlotKind,
}

/// The import pointer slots of an ELF slice, from every `SHT_RELA` / `SHT_REL` section
/// (`.rela.plt`, `.rela.dyn`, and the static `.rela.iplt`). Empty for other formats.
pub fn elf_import_slots(slice: &[u8]) -> Vec<ImportSlot> {
    match FileKind::parse(slice) {
        Ok(FileKind::Elf32) => elf_slots::<elf::FileHeader32<Endianness>>(slice),
        Ok(FileKind::Elf64) => elf_slots::<elf::FileHeader64<Endianness>>(slice),
        _ => None,
    }
    .unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotRelocKind {
    JumpSlot,
    GlobDat,
    IRelative,
}

fn slot_reloc_kind(machine: elf::Machine, r_type: elf::RelocationType) -> Option<SlotRelocKind> {
    let (jump, glob, irel) = match machine {
        elf::EM_X86_64 => (
            elf::R_X86_64_JUMP_SLOT,
            elf::R_X86_64_GLOB_DAT,
            elf::R_X86_64_IRELATIVE,
        ),
        elf::EM_386 => (
            elf::R_386_JMP_SLOT,
            elf::R_386_GLOB_DAT,
            elf::R_386_IRELATIVE,
        ),
        elf::EM_AARCH64 => (
            elf::R_AARCH64_JUMP_SLOT,
            elf::R_AARCH64_GLOB_DAT,
            elf::R_AARCH64_IRELATIVE,
        ),
        elf::EM_ARM => (
            elf::R_ARM_JUMP_SLOT,
            elf::R_ARM_GLOB_DAT,
            elf::R_ARM_IRELATIVE,
        ),
        _ => return None,
    };
    if r_type == jump {
        Some(SlotRelocKind::JumpSlot)
    } else if r_type == glob {
        Some(SlotRelocKind::GlobDat)
    } else if r_type == irel {
        Some(SlotRelocKind::IRelative)
    } else {
        None
    }
}

fn elf_slots<Elf: FileHeader<Endian = Endianness>>(data: &[u8]) -> Option<Vec<ImportSlot>> {
    let header = Elf::parse(data).ok()?;
    let endian = header.endian().ok()?;
    let machine = header.e_machine(endian);
    let sections = header.sections(endian, data).ok()?;
    let mut out = Vec::new();
    for section in sections.iter() {
        let rela = section.rela(endian, data).ok().flatten();
        let rel = section.rel(endian, data).ok().flatten();
        if rela.is_none() && rel.is_none() {
            continue;
        }
        let link = section.link(endian);
        let symbols = (link.0 != 0)
            .then(|| sections.symbol_table_by_index(endian, data, link).ok())
            .flatten();
        let name_of = |sym_idx: u32| -> Option<String> {
            let symbols = symbols.as_ref()?;
            let sym = symbols.symbol(object::SymbolIndex(sym_idx as usize)).ok()?;
            let name = sym.name(endian, symbols.strings()).ok()?;
            std::str::from_utf8(name).ok().map(str::to_owned)
        };
        let mut push = |offset: u64, r_type, sym_idx: u32, addend: Option<u64>| {
            let kind = match slot_reloc_kind(machine, r_type) {
                Some(SlotRelocKind::JumpSlot) => ImportSlotKind::Call(name_of(sym_idx)?),
                Some(SlotRelocKind::GlobDat) => ImportSlotKind::Data(name_of(sym_idx)?),
                Some(SlotRelocKind::IRelative) => ImportSlotKind::IRelative(addend),
                None => return None,
            };
            out.push(ImportSlot {
                slot_va: offset,
                kind,
            });
            Some(())
        };
        if let Some((relas, _)) = rela {
            for r in relas {
                let addend: i64 = r.r_addend(endian).into();
                push(
                    r.r_offset(endian).into(),
                    r.r_type(endian, false),
                    r.r_sym(endian, false),
                    Some(addend as u64),
                );
            }
        }
        if let Some((rels, _)) = rel {
            for r in rels {
                push(
                    r.r_offset(endian).into(),
                    r.r_type(endian),
                    r.r_sym(endian),
                    None,
                );
            }
        }
    }
    Some(out)
}

/// Sorted, merged `[lo, hi)` address ranges.
#[derive(Clone, Debug, Default)]
struct CodeRanges(Vec<(u64, u64)>);

impl CodeRanges {
    fn new(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.retain(|&(lo, hi)| lo < hi);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            match merged.last_mut() {
                Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
                _ => merged.push((lo, hi)),
            }
        }
        Self(merged)
    }

    fn contains(&self, va: u64) -> bool {
        let idx = self.0.partition_point(|&(lo, _)| lo <= va);
        idx > 0 && va < self.0[idx - 1].1
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A trampoline: an address whose execution is answered by a model or ends the run.
#[derive(Debug, Clone, Copy)]
struct Trampoline {
    /// The import slot that points here, or the hooked symbol's own VA.
    origin_va: u64,
    model: Option<LibcModel>,
}

/// Per-run state shared by the hooks and the environment.
#[derive(Default)]
struct RunState {
    unstubbed_va: Option<u64>,
    fault_va: Option<u64>,
    /// The last import thunk entered and the instruction count at that moment.
    last_thunk: Option<(u64, u64)>,
    active_taps: Vec<EvalTap>,
    tap_hits: Vec<EvalTapHit>,
}

impl RunState {
    fn reset(&mut self, taps: &[EvalTap]) {
        self.unstubbed_va = None;
        self.fault_va = None;
        self.last_thunk = None;
        self.active_taps.clear();
        self.active_taps.extend_from_slice(taps);
        self.tap_hits.clear();
    }

    /// The thunk that just ran, if one ran within [`RECENT_THUNK_INSNS`] instructions.
    fn recent_thunk(&self, icount: u64) -> Option<u64> {
        self.last_thunk
            .filter(|&(_, at)| icount.saturating_sub(at) <= RECENT_THUNK_INSNS)
            .map(|(va, _)| va)
    }
}

fn ptr_mask(kind: AbiKind) -> u64 {
    if kind.is_32bit() {
        0xffff_ffff
    } else {
        u64::MAX
    }
}

/// Read up to `len` bytes at `va`, stopping at the first unreadable byte.
fn read_prefix(cpu: &mut Cpu, va: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if cpu.mem.read_bytes(va, &mut out, perm::NONE).is_ok() {
        return out;
    }
    let mut got = 0;
    while got < len {
        let cur = va.wrapping_add(got as u64);
        let chunk = ((PAGE - (cur & (PAGE - 1))) as usize).min(len - got);
        if cpu
            .mem
            .read_bytes(cur, &mut out[got..got + chunk], perm::NONE)
            .is_err()
        {
            break;
        }
        got += chunk;
    }
    out.truncate(got);
    out
}

/// Read `[va, va + len)` as maximal readable runs, page by page.
fn read_mapped_runs(cpu: &mut Cpu, va: u64, len: u64) -> Vec<(u64, Vec<u8>)> {
    let mut whole = vec![0u8; len as usize];
    if cpu.mem.read_bytes(va, &mut whole, perm::NONE).is_ok() {
        return vec![(va, whole)];
    }
    let end = va.saturating_add(len);
    let mut runs: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut cur = va;
    while cur < end {
        let chunk_end = ((cur & !(PAGE - 1)).saturating_add(PAGE)).min(end);
        let mut buf = vec![0u8; (chunk_end - cur) as usize];
        if cpu.mem.read_bytes(cur, &mut buf, perm::NONE).is_ok() {
            match runs.last_mut() {
                Some((start, bytes)) if *start + bytes.len() as u64 == cur => {
                    bytes.extend_from_slice(&buf);
                }
                _ => runs.push((cur, buf)),
            }
        }
        cur = chunk_end;
    }
    runs
}

/// Guest memory access for the libc models, page chunk by page chunk with guest permissions.
fn guest_read(cpu: &mut Cpu, va: u64, len: u64) -> Result<Vec<u8>, ()> {
    if len > MAX_MODEL_BYTES {
        return Err(());
    }
    let mut out = vec![0u8; len as usize];
    let mut off = 0u64;
    while off < len {
        let cur = va.checked_add(off).ok_or(())?;
        let chunk = (PAGE - (cur & (PAGE - 1))).min(len - off);
        cpu.mem
            .read_bytes(
                cur,
                &mut out[off as usize..(off + chunk) as usize],
                perm::READ,
            )
            .map_err(|_| ())?;
        off += chunk;
    }
    Ok(out)
}

fn guest_write(cpu: &mut Cpu, va: u64, bytes: &[u8]) -> Result<(), ()> {
    let len = bytes.len() as u64;
    let mut off = 0u64;
    while off < len {
        let cur = va.checked_add(off).ok_or(())?;
        let chunk = (PAGE - (cur & (PAGE - 1))).min(len - off);
        cpu.mem
            .write_bytes(
                cur,
                &bytes[off as usize..(off + chunk) as usize],
                perm::WRITE,
            )
            .map_err(|_| ())?;
        off += chunk;
    }
    Ok(())
}

fn guest_strlen(cpu: &mut Cpu, va: u64) -> Result<u64, ()> {
    let mut n = 0u64;
    while n <= MAX_MODEL_BYTES {
        let cur = va.checked_add(n).ok_or(())?;
        let chunk = (PAGE - (cur & (PAGE - 1))).min(256);
        let mut buf = vec![0u8; chunk as usize];
        cpu.mem
            .read_bytes(cur, &mut buf, perm::READ)
            .map_err(|_| ())?;
        if let Some(pos) = buf.iter().position(|&b| b == 0) {
            return Ok(n + pos as u64);
        }
        n += chunk;
    }
    Err(())
}

/// The environment: answers trampolines and ends runs on hook events.
struct Z2aEnv {
    abi_regs: AbiRegs,
    trampolines: Vec<Trampoline>,
    state: Rc<RefCell<RunState>>,
}

impl Z2aEnv {
    /// The call site a trampoline was reached from: the thunk that jumped there, else the
    /// return address.
    fn call_site(&self, cpu: &mut Cpu) -> u64 {
        if let Some(va) = self.state.borrow().recent_thunk(cpu.icount()) {
            return va;
        }
        let kind = self.abi_regs.kind;
        match self.abi_regs.lr_reg {
            Some(lr) => cpu.read_reg(lr) & ptr_mask(kind) & !u64::from(kind.is_arm32()),
            None => {
                let sp = cpu.read_reg(self.abi_regs.sp_reg) & ptr_mask(kind);
                let mut buf = [0u8; 8];
                let n = kind.ptr_size() as usize;
                if cpu.mem.read_bytes(sp, &mut buf[..n], perm::NONE).is_ok() {
                    u64::from_le_bytes(buf)
                } else {
                    0
                }
            }
        }
    }

    fn run_model(&self, cpu: &mut Cpu, model: LibcModel) -> Result<u64, ()> {
        let mask = ptr_mask(self.abi_regs.kind);
        let args = self.abi_regs.read_stub_args(cpu, model.arity());
        let arg = |i: usize| args.get(i).copied().unwrap_or(0) & mask;
        match model {
            LibcModel::Memcpy | LibcModel::Memmove => {
                let bytes = guest_read(cpu, arg(1), arg(2))?;
                guest_write(cpu, arg(0), &bytes)?;
                Ok(arg(0))
            }
            LibcModel::MemcpyChk | LibcModel::MemmoveChk => {
                if arg(2) > arg(3) {
                    return Err(());
                }
                let bytes = guest_read(cpu, arg(1), arg(2))?;
                guest_write(cpu, arg(0), &bytes)?;
                Ok(arg(0))
            }
            LibcModel::Memset | LibcModel::MemsetChk => {
                if model == LibcModel::MemsetChk && arg(2) > arg(3) {
                    return Err(());
                }
                if arg(2) > MAX_MODEL_BYTES {
                    return Err(());
                }
                let bytes = vec![arg(1) as u8; arg(2) as usize];
                guest_write(cpu, arg(0), &bytes)?;
                Ok(arg(0))
            }
            LibcModel::Memcmp | LibcModel::Bcmp => {
                let a = guest_read(cpu, arg(0), arg(2))?;
                let b = guest_read(cpu, arg(1), arg(2))?;
                let diff = a
                    .iter()
                    .zip(&b)
                    .find(|(x, y)| x != y)
                    .map_or(0i32, |(&x, &y)| i32::from(x) - i32::from(y));
                Ok(i64::from(diff) as u64 & mask)
            }
            LibcModel::Strlen => guest_strlen(cpu, arg(0)),
        }
    }
}

impl Environment for Z2aEnv {
    fn load(&mut self, _cpu: &mut Cpu, _path: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn handle_exception(&mut self, cpu: &mut Cpu) -> Option<VmExit> {
        if ExceptionCode::from_u32(cpu.exception.code) != ExceptionCode::Environment {
            return None;
        }
        let val = cpu.exception.value;
        if val == EVENT_UNSTUBBED {
            return Some(VmExit::Halt);
        }
        let idx = val.checked_sub(EVENT_TRAMPOLINE_BASE)? as usize;
        let tramp = *self.trampolines.get(idx)?;
        cpu.exception.clear();
        let Some(model) = tramp.model else {
            let site = self
                .state
                .borrow()
                .recent_thunk(cpu.icount())
                .unwrap_or(tramp.origin_va);
            self.state.borrow_mut().unstubbed_va = Some(site);
            return Some(VmExit::Halt);
        };
        match self.run_model(cpu, model) {
            Ok(ret) => match self.abi_regs.return_from_stub(cpu, ret) {
                Ok(_) => Some(VmExit::Running),
                Err(_) => {
                    let site = self.call_site(cpu);
                    self.state.borrow_mut().fault_va = Some(site);
                    Some(VmExit::Halt)
                }
            },
            Err(()) => {
                let site = self.call_site(cpu);
                self.state.borrow_mut().fault_va = Some(site);
                Some(VmExit::Halt)
            }
        }
    }

    fn snapshot(&mut self) -> Box<dyn std::any::Any> {
        Box::new(())
    }

    fn restore(&mut self, _snapshot: &Box<dyn std::any::Any>) {}
}

/// Instruments lifted code: trampolines and hooked import symbols, import thunks, escapes from
/// the closure, and tap addresses.
struct Z2aInjector {
    closure: CodeRanges,
    thunks: CodeRanges,
    return_sentinel_va: u64,
    trampoline_at: Rc<HashMap<u64, usize>>,
    tap_vas: Rc<RefCell<HashSet<u64>>>,
    unstubbed_hook: pcode::HookId,
    thunk_hook: pcode::HookId,
    trampoline_hook: pcode::HookId,
    tap_hook: pcode::HookId,
    tmp_block: pcode::Block,
}

impl CodeInjector for Z2aInjector {
    fn inject(&mut self, _cpu: &mut Cpu, group: &BlockGroup, code: &mut BlockTable) {
        let entry_id = group.blocks.0;
        let start = code.blocks[entry_id].start;
        if start == self.return_sentinel_va {
            return;
        }
        let entry_hook = if self.trampoline_at.contains_key(&start) {
            Some(self.trampoline_hook)
        } else if self.thunks.contains(start) {
            Some(self.thunk_hook)
        } else if !self.closure.is_empty() && !self.closure.contains(start) {
            Some(self.unstubbed_hook)
        } else {
            None
        };
        if let Some(hook) = entry_hook {
            code.blocks[entry_id]
                .pcode
                .instructions
                .insert(0, pcode::Op::Hook(hook).into());
            code.modified.insert(entry_id);
            if hook != self.thunk_hook {
                return;
            }
        }

        let taps = self.tap_vas.borrow();
        if !taps.iter().any(|&va| group.start <= va && va < group.end) {
            return;
        }
        for id in group.range() {
            let block = &mut code.blocks[id];
            self.tmp_block.clear();
            self.tmp_block.next_tmp = block.pcode.next_tmp;
            let mut changed = false;
            for stmt in block.pcode.instructions.drain(..) {
                self.tmp_block.push(stmt);
                if matches!(stmt.op, pcode::Op::InstructionMarker)
                    && taps.contains(&stmt.inputs.first().as_u64())
                {
                    self.tmp_block.push(pcode::Op::Hook(self.tap_hook));
                    changed = true;
                }
            }
            std::mem::swap(
                &mut self.tmp_block.instructions,
                &mut block.pcode.instructions,
            );
            if changed {
                code.modified.insert(id);
            }
        }
    }
}

/// Map segments with page-merged permissions and write their file bytes.
fn map_segments(vm: &mut Vm, segments: &[MappedSegment]) -> Result<(), String> {
    for (start, end, p) in segment_page_runs(segments)? {
        if !vm
            .cpu
            .mem
            .map_memory_len(start, end - start, Mapping { perm: p, value: 0 })
        {
            return Err(format!("failed to map 0x{start:x}..0x{end:x}"));
        }
    }
    for seg in segments.iter().filter(|s| !s.data.is_empty()) {
        let len = seg.data.len().min(seg.mem_size as usize);
        vm.cpu
            .mem
            .write_bytes(seg.va, &seg.data[..len], perm::NONE)
            .map_err(|e| format!("failed to write segment bytes at 0x{:x}: {e}", seg.va))?;
    }
    Ok(())
}

/// The `(start, end, perm)` page runs covering `segments`, with the permissions of pages
/// shared by several segments merged. `Err` once the distinct pages exceed
/// [`MAX_TOTAL_MAPPED_BYTES`], before anything is mapped, so a huge `p_memsz` cannot
/// exhaust host memory.
fn segment_page_runs(segments: &[MappedSegment]) -> Result<Vec<(u64, u64, u8)>, String> {
    const MAX_PAGES: usize = (MAX_TOTAL_MAPPED_BYTES / PAGE) as usize;
    let mut page_perms: BTreeMap<u64, u8> = BTreeMap::new();
    for seg in segments.iter().filter(|s| s.mem_size > 0) {
        let mut p = perm::INIT;
        if seg.read {
            p |= perm::READ;
        }
        if seg.write {
            p |= perm::WRITE;
        }
        if seg.exec {
            p |= perm::EXEC;
        }
        let lo = seg.va & !(PAGE - 1);
        let hi = seg.va.saturating_add(seg.mem_size).saturating_add(PAGE - 1) & !(PAGE - 1);
        let mut page = lo;
        while page < hi {
            *page_perms.entry(page).or_insert(0) |= p;
            if page_perms.len() > MAX_PAGES {
                return Err(format!(
                    "segments map more than {MAX_TOTAL_MAPPED_BYTES} bytes (segment at 0x{:x}, mem_size 0x{:x})",
                    seg.va, seg.mem_size
                ));
            }
            page = page.saturating_add(PAGE);
        }
    }
    let mut runs: Vec<(u64, u64, u8)> = Vec::new();
    for (page, p) in page_perms {
        match runs.last_mut() {
            Some((_, end, cur)) if *end == page && *cur == p => *end += PAGE,
            _ => runs.push((page, page + PAGE, p)),
        }
    }
    Ok(runs)
}

fn map_fresh(vm: &mut Vm, va: u64, len: u64, p: u8, what: &str) -> Result<(), String> {
    if vm.cpu.mem.map_memory_len(
        va,
        len,
        Mapping {
            perm: p | perm::INIT,
            value: 0,
        },
    ) {
        Ok(())
    } else {
        Err(format!("failed to map {what} at 0x{va:x}"))
    }
}

/// The outcome of one emulated call.
struct RunOutcome {
    status: EvalStatus,
    detail_va: u64,
    ret: u64,
    insns: u64,
    /// `(arg_idx, final bytes)` of every `Buf` argument, in argument order.
    bufs: Vec<(u8, Vec<u8>)>,
    mem_diffs: Vec<EvalMemDiff>,
    tap_hits: Vec<EvalTapHit>,
}

/// One probe run: the primary buffer's input and the run's observable outputs.
struct ProbeRun {
    input: Vec<u8>,
    ok: bool,
    ret: u64,
    bufs: Vec<(u8, Vec<u8>)>,
}

/// Snapshot-resettable Zone 2A `icicle-vm` session for a single parsed binary slice.
pub struct Z2aEmuSession {
    vm: Vm,
    base: Snapshot,
    abi_regs: AbiRegs,
    closure: CodeRanges,
    thunks: CodeRanges,
    state: Rc<RefCell<RunState>>,
    tap_vas: Rc<RefCell<HashSet<u64>>>,
}

impl Z2aEmuSession {
    /// Build a session for `target`, binding import pointer slots only through
    /// `target.symbols` (see [`Self::with_import_slots`] for ELF relocation slots).
    pub fn new(target: &ParsedTarget, sleigh_dir: &Path) -> Result<Self, String> {
        Self::with_import_slots(target, sleigh_dir, &[])
    }

    /// Build a session for `target`, binding each ELF import pointer slot in `slots` (see
    /// [`elf_import_slots`]) to a libc model or to an unstubbed-call trampoline.
    pub fn with_import_slots(
        target: &ParsedTarget,
        sleigh_dir: &Path,
        slots: &[ImportSlot],
    ) -> Result<Self, String> {
        let kind = target
            .abi_kind()
            .ok_or_else(|| format!("no emulation ABI for {:?}", target.format_isa))?;
        let mut config = Config::from_target_triple(kind.icicle_triple());
        config.enable_jit = false;
        config.shadow_stack = ShadowStackState::Disabled;
        config.track_uninitialized = false;
        let mut vm = icicle_vm::build_with_path(&config, sleigh_dir)
            .map_err(|e| format!("icicle-vm build failed: {e}"))?;
        vm.enable_jit = false;
        vm.enable_recompilation = false;
        crypto_isa::install_crypto_userops(&mut vm);
        let abi_regs = AbiRegs::resolve(&vm.cpu, kind)?;

        map_segments(&mut vm, &target.target_segments)?;
        map_fresh(
            &mut vm,
            kind.stack_base(),
            STACK_SIZE,
            perm::READ | perm::WRITE,
            "stack",
        )?;
        let return_sentinel_va = kind.return_sentinel_va();
        map_fresh(
            &mut vm,
            return_sentinel_va,
            PAGE,
            perm::READ | perm::EXEC,
            "return sentinel",
        )?;
        vm.cpu
            .mem
            .write_bytes(return_sentinel_va, kind.sentinel_insn_bytes(), perm::NONE)
            .map_err(|e| format!("failed to write return sentinel: {e}"))?;
        vm.add_breakpoint(return_sentinel_va);
        for i in 0..MAX_EVAL_ARGS as u64 {
            map_fresh(
                &mut vm,
                kind.input_buf_base() + i * INPUT_BUF_STRIDE,
                MAX_EVAL_BUF_BYTES as u64,
                perm::READ | perm::WRITE,
                "argument buffer",
            )?;
        }

        let closure = CodeRanges::new(target.closure_code_ranges.clone());
        let thunks = CodeRanges::new(
            target
                .code_regions
                .iter()
                .map(|(va, bytes)| (*va, va.saturating_add(bytes.len() as u64)))
                .filter(|r| !target.closure_code_ranges.contains(r))
                .collect(),
        );

        let (trampolines, trampoline_at) = bind_imports(&mut vm, target, kind, slots, &closure)?;
        let trampoline_at = Rc::new(trampoline_at);
        let state = Rc::new(RefCell::new(RunState::default()));
        let tap_vas: Rc<RefCell<HashSet<u64>>> = Rc::default();

        let st = Rc::clone(&state);
        let unstubbed_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            st.borrow_mut().unstubbed_va = Some(addr);
            cpu.exception = Exception::new(ExceptionCode::Environment, EVENT_UNSTUBBED);
        });
        let st = Rc::clone(&state);
        let thunk_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            st.borrow_mut().last_thunk = Some((addr, cpu.icount()));
        });
        let tramp_index = Rc::clone(&trampoline_at);
        let trampoline_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            if let Some(&idx) = tramp_index.get(&addr) {
                cpu.exception = Exception::new(
                    ExceptionCode::Environment,
                    EVENT_TRAMPOLINE_BASE + idx as u64,
                );
            }
        });
        let st = Rc::clone(&state);
        let tap_regs = abi_regs.clone();
        let tap_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            record_taps(&st, &tap_regs, cpu, addr);
        });

        vm.add_injector(Z2aInjector {
            closure: closure.clone(),
            thunks: thunks.clone(),
            return_sentinel_va,
            trampoline_at,
            tap_vas: Rc::clone(&tap_vas),
            unstubbed_hook,
            thunk_hook,
            trampoline_hook,
            tap_hook,
            tmp_block: pcode::Block::new(),
        });
        vm.set_env(Z2aEnv {
            abi_regs: abi_regs.clone(),
            trampolines,
            state: Rc::clone(&state),
        });

        let base = vm.snapshot();
        Ok(Self {
            vm,
            base,
            abi_regs,
            closure,
            thunks,
            state,
            tap_vas,
        })
    }

    /// Answer one `EvalFn` request. The result always validates and answers `req`.
    pub fn eval_fn(&mut self, req: &EvalFnRequest) -> EvalFnResult {
        if req.validate().is_err() {
            return unsupported_eval_result();
        }
        let base = self.run(
            req.entry_va,
            &req.args,
            &req.taps,
            &req.captures,
            req.max_insns,
        );
        // The probe runs only after a clean base call, and all its runs share what is left
        // of the one `max_insns` budget.
        let probe = (req.mode == EvalMode::Probe && base.status == EvalStatus::Ok).then(|| {
            let mut remaining = req.max_insns.saturating_sub(base.insns);
            self.probe(req, &mut remaining)
        });
        EvalFnResult {
            status: base.status,
            detail_va: base.detail_va,
            ret: base.ret,
            insns: base.insns,
            out_bufs: base.bufs,
            mem_diffs: base.mem_diffs,
            tap_hits: base.tap_hits,
            probe,
        }
    }

    fn arg_slot_va(&self, idx: usize) -> u64 {
        self.abi_regs.kind.input_buf_base() + idx as u64 * INPUT_BUF_STRIDE
    }

    /// Normalize a code VA to the form lifted instruction markers carry.
    fn code_va(&self, va: u64) -> u64 {
        if self.abi_regs.kind.is_arm32() {
            va & 0xffff_fffe
        } else {
            va & ptr_mask(self.abi_regs.kind)
        }
    }

    /// Make sure every tap address carries the tap hook; new addresses flush the code cache so
    /// already lifted blocks are lifted again with the hook. Addresses from earlier requests
    /// stay hooked (their hook does nothing without an active tap) until the set outgrows
    /// [`MAX_HOOKED_TAP_VAS`], when it restarts from this request's taps.
    fn ensure_tap_hooks(&mut self, taps: &[EvalTap]) {
        let vas: Vec<u64> = taps.iter().map(|t| self.code_va(t.va)).collect();
        let mut set = self.tap_vas.borrow_mut();
        let mut added = false;
        if set.len() + vas.len() > MAX_HOOKED_TAP_VAS {
            set.clear();
            added = true;
        }
        for va in vas {
            added |= set.insert(va);
        }
        drop(set);
        if added {
            self.vm.code.flush_code();
        }
    }

    /// One snapshot-reset call of `entry_va`.
    fn run(
        &mut self,
        entry_va: u64,
        args: &[EvalArg],
        taps: &[EvalTap],
        captures: &[EvalCaptureRange],
        max_insns: u64,
    ) -> RunOutcome {
        self.vm.restore(&self.base);
        self.ensure_tap_hooks(taps);
        self.state.borrow_mut().reset(taps);

        let mut vals = Vec::with_capacity(args.len());
        for (i, arg) in args.iter().enumerate() {
            match arg {
                EvalArg::U64(v) => vals.push(*v),
                EvalArg::Buf(bytes) => {
                    let va = self.arg_slot_va(i);
                    if !bytes.is_empty() {
                        let _ = self.vm.cpu.mem.write_bytes(va, bytes, perm::NONE);
                    }
                    vals.push(va);
                }
            }
        }
        let start_icount = self.vm.cpu.icount();
        let (status, detail_va) = match self.abi_regs.setup_call(&mut self.vm.cpu, entry_va, &vals)
        {
            Err(_) => (EvalStatus::Fault, entry_va),
            Ok(()) => {
                let exit = self.vm.step(max_insns);
                self.classify(exit)
            }
        };
        let insns = self.vm.cpu.icount().saturating_sub(start_icount);
        let ret = if status == EvalStatus::Ok {
            self.abi_regs.read_return_value(&mut self.vm.cpu) & ptr_mask(self.abi_regs.kind)
        } else {
            0
        };

        let mut bufs = Vec::new();
        for (i, arg) in args.iter().enumerate() {
            if let EvalArg::Buf(bytes) = arg {
                let mut out = vec![0u8; bytes.len()];
                let _ = self
                    .vm
                    .cpu
                    .mem
                    .read_bytes(self.arg_slot_va(i), &mut out, perm::NONE);
                bufs.push((i as u8, out));
            }
        }

        let mut mem_diffs = Vec::new();
        'captures: for cap in captures {
            for (va, bytes) in read_mapped_runs(&mut self.vm.cpu, cap.va, u64::from(cap.len)) {
                if mem_diffs.len() == MAX_EVAL_MEM_DIFFS {
                    break 'captures;
                }
                mem_diffs.push(EvalMemDiff { va, bytes });
            }
        }

        let tap_hits = std::mem::take(&mut self.state.borrow_mut().tap_hits);
        RunOutcome {
            status,
            detail_va,
            ret,
            insns,
            bufs,
            mem_diffs,
            tap_hits,
        }
    }

    fn classify(&mut self, exit: VmExit) -> (EvalStatus, u64) {
        let pc = self.vm.cpu.read_pc();
        let icount = self.vm.cpu.icount();
        let st = self.state.borrow();
        if let Some(va) = st.unstubbed_va {
            return (EvalStatus::UnstubbedCall, va);
        }
        if let Some(va) = st.fault_va {
            return (EvalStatus::Fault, va);
        }
        let sentinel = self.abi_regs.kind.return_sentinel_va();
        match exit {
            VmExit::Breakpoint if pc == sentinel => (EvalStatus::Ok, 0),
            VmExit::InstructionLimit => (EvalStatus::BudgetExceeded, pc),
            VmExit::UnhandledException((code, _)) => {
                let fetch_fault = matches!(
                    code,
                    ExceptionCode::ExecViolation
                        | ExceptionCode::ExecUnaligned
                        | ExceptionCode::ReadUnmapped
                        | ExceptionCode::ReadPerm
                        | ExceptionCode::InvalidInstruction
                );
                let outside = !self.closure.is_empty()
                    && !self.closure.contains(pc)
                    && !self.thunks.contains(pc)
                    && pc != sentinel;
                if code == ExceptionCode::Syscall {
                    (EvalStatus::UnstubbedCall, pc)
                } else if fetch_fault && outside {
                    (
                        EvalStatus::UnstubbedCall,
                        st.recent_thunk(icount).unwrap_or(pc),
                    )
                } else {
                    (EvalStatus::Fault, pc)
                }
            }
            _ => (EvalStatus::Fault, pc),
        }
    }

    /// The gray-box probe over the first non-empty `Buf` argument, spending at most
    /// `remaining` instructions over all of its runs. When the budget runs out the summary
    /// keeps only the positions measured in full and never claims `is_affine_xor`.
    fn probe(&mut self, req: &EvalFnRequest, remaining: &mut u64) -> EvalProbeSummary {
        let empty = EvalProbeSummary {
            is_affine_xor: false,
            keystream: Vec::new(),
            byte_influence_counts: Vec::new(),
        };
        let Some((p, full_len)) = req.args.iter().enumerate().find_map(|(i, a)| match a {
            EvalArg::Buf(b) if !b.is_empty() => Some((i, b.len())),
            EvalArg::Buf(_) | EvalArg::U64(_) => None,
        }) else {
            return empty;
        };
        let probed = full_len.min(MAX_EVAL_PROBE_BYTES);
        let positions = probed.min(MAX_PROBE_POSITIONS);
        let mut args = req.args.clone();

        let Some(y0) = self.probe_run(req, &mut args, p, vec![0u8; full_len], remaining) else {
            return empty;
        };
        if !y0.ok {
            return empty;
        }
        let mut singles: Vec<(ProbeRun, ProbeRun)> = Vec::new();
        for i in 0..positions {
            let with_byte = |v: u8| {
                let mut x = vec![0u8; full_len];
                x[i] = v;
                x
            };
            let Some(a) = self.probe_run(req, &mut args, p, with_byte(0x55), remaining) else {
                break;
            };
            let Some(b) = self.probe_run(req, &mut args, p, with_byte(0xaa), remaining) else {
                break;
            };
            singles.push((a, b));
        }
        let mut fulls: Vec<ProbeRun> = Vec::new();
        if singles.len() == positions {
            for x in [
                vec![0x55u8; full_len],
                (0..full_len).map(|j| (j as u8).wrapping_add(1)).collect(),
            ] {
                let Some(run) = self.probe_run(req, &mut args, p, x, remaining) else {
                    break;
                };
                fulls.push(run);
            }
        }
        let complete = singles.len() == positions && fulls.len() == 2;

        // A buffer argument is an output when some run changed it.
        let pre = |run: &ProbeRun, k: u8| -> Vec<u8> {
            if usize::from(k) == p {
                run.input.clone()
            } else {
                match &req.args[usize::from(k)] {
                    EvalArg::Buf(b) => b.clone(),
                    EvalArg::U64(_) => Vec::new(),
                }
            }
        };
        let all_runs: Vec<&ProbeRun> = std::iter::once(&y0)
            .chain(singles.iter().flat_map(|(a, b)| [a, b]))
            .chain(fulls.iter())
            .collect();
        let written: Vec<u8> = y0
            .bufs
            .iter()
            .map(|(k, _)| *k)
            .filter(|&k| {
                all_runs.iter().any(|run| {
                    run.ok
                        && run
                            .bufs
                            .iter()
                            .find(|(i, _)| *i == k)
                            .is_some_and(|(_, post)| *post != pre(run, k))
                })
            })
            .collect();
        let ptr_size = self.abi_regs.kind.ptr_size() as usize;
        let observe = |run: &ProbeRun| -> Vec<u8> {
            if written.is_empty() {
                return run.ret.to_le_bytes()[..ptr_size].to_vec();
            }
            run.bufs
                .iter()
                .filter(|(k, _)| written.contains(k))
                .flat_map(|(_, b)| b.iter().copied())
                .collect()
        };
        let o0 = observe(&y0);
        let byte_influence_counts = singles
            .iter()
            .map(|(a, b)| {
                let (oa, ob) = (observe(a), observe(b));
                let count = if a.ok && b.ok {
                    (0..o0.len())
                        .filter(|&j| oa.get(j) != o0.get(j) || ob.get(j) != o0.get(j))
                        .count()
                } else {
                    o0.len()
                };
                u8::try_from(count).unwrap_or(u8::MAX)
            })
            .collect();

        // XOR-keystream property on the first output buffer: out = in ^ f(0) for every
        // probe, over the whole probed input. It needs every planned run, and an output
        // exactly as long as the probed input, so no output byte is compared against a
        // missing input byte.
        let keystream = written.first().filter(|_| complete).and_then(|&k| {
            let out_of = |run: &ProbeRun| {
                run.bufs
                    .iter()
                    .find(|(i, _)| *i == k)
                    .map(|(_, b)| b.clone())
            };
            let ks = out_of(&y0)?;
            if ks.len() != full_len {
                return None;
            }
            let affine = all_runs.iter().skip(1).all(|run| {
                run.ok
                    && run.input.len() == full_len
                    && out_of(run).is_some_and(|out| {
                        out.len() == full_len
                            && (0..full_len).all(|j| out[j] == run.input[j] ^ ks[j])
                    })
            });
            affine.then(|| ks[..probed].to_vec())
        });
        EvalProbeSummary {
            is_affine_xor: keystream.is_some(),
            keystream: keystream.unwrap_or_default(),
            byte_influence_counts,
        }
    }

    /// One probe call with `input` as argument `p`, charged to the shared `remaining`
    /// budget. `None` when the budget is spent before or during the call.
    fn probe_run(
        &mut self,
        req: &EvalFnRequest,
        args: &mut [EvalArg],
        p: usize,
        input: Vec<u8>,
        remaining: &mut u64,
    ) -> Option<ProbeRun> {
        if *remaining == 0 {
            return None;
        }
        args[p] = EvalArg::Buf(input);
        let out = self.run(req.entry_va, args, &[], &[], *remaining);
        *remaining = remaining.saturating_sub(out.insns);
        if out.status == EvalStatus::BudgetExceeded {
            *remaining = 0;
            return None;
        }
        let input = match &mut args[p] {
            EvalArg::Buf(b) => std::mem::take(b),
            EvalArg::U64(_) => Vec::new(),
        };
        Some(ProbeRun {
            input,
            ok: out.status == EvalStatus::Ok,
            ret: out.ret,
            bufs: out.bufs,
        })
    }
}

/// Record the hits of every active tap at `addr`.
fn record_taps(state: &Rc<RefCell<RunState>>, abi_regs: &AbiRegs, cpu: &mut Cpu, addr: u64) {
    let mut st = state.borrow_mut();
    let kind = abi_regs.kind;
    let norm = |va: u64| {
        if kind.is_arm32() {
            va & 0xffff_fffe
        } else {
            va & ptr_mask(kind)
        }
    };
    for i in 0..st.active_taps.len() {
        if st.tap_hits.len() >= MAX_EVAL_TAP_HITS {
            return;
        }
        let tap = st.active_taps[i];
        if norm(tap.va) != norm(addr) {
            continue;
        }
        let args = abi_regs.read_stub_args(cpu, tap.arg_idx.saturating_add(1));
        let ptr = args.get(usize::from(tap.arg_idx)).copied().unwrap_or(0) & ptr_mask(kind);
        let bytes = read_prefix(cpu, ptr, usize::from(tap.len));
        st.tap_hits.push(EvalTapHit {
            va: tap.va,
            arg_idx: tap.arg_idx,
            bytes,
        });
    }
}

/// Map the trampoline pages and point import slots and hooked import symbols at them.
fn bind_imports(
    vm: &mut Vm,
    target: &ParsedTarget,
    kind: AbiKind,
    slots: &[ImportSlot],
    closure: &CodeRanges,
) -> Result<(Vec<Trampoline>, HashMap<u64, usize>), String> {
    let mut trampolines: Vec<Trampoline> = Vec::new();
    let mut slot_binds: Vec<(u64, usize)> = Vec::new();
    let mut at: HashMap<u64, usize> = HashMap::new();
    let mut by_va: HashMap<u64, Vec<&str>> = HashMap::new();
    for (name, &va) in &target.symbols {
        by_va.entry(va).or_default().push(name.as_str());
    }
    let tramp_base = kind.stub_trampoline_base();

    for slot in slots {
        if trampolines.len() >= MAX_TRAMPOLINES {
            break;
        }
        let model = match &slot.kind {
            ImportSlotKind::Call(name) => LibcModel::from_symbol(name),
            ImportSlotKind::Data(name) => match LibcModel::from_symbol(name) {
                Some(m) => Some(m),
                // A GLOB_DAT slot may be a data import: leave it untouched.
                None => continue,
            },
            ImportSlotKind::IRelative(resolver) => {
                let resolver = match resolver {
                    Some(va) => *va,
                    None => {
                        let n = kind.ptr_size() as u32;
                        let Ok(bytes) = target.read_va_bytes(slot.slot_va, n) else {
                            continue;
                        };
                        let mut buf = [0u8; 8];
                        buf[..bytes.len()].copy_from_slice(&bytes);
                        u64::from_le_bytes(buf)
                    }
                };
                by_va
                    .get(&resolver)
                    .and_then(|names| names.iter().find_map(|n| LibcModel::from_symbol(n)))
            }
        };
        let idx = trampolines.len();
        trampolines.push(Trampoline {
            origin_va: slot.slot_va,
            model,
        });
        at.insert(tramp_base + idx as u64 * TRAMPOLINE_STRIDE, idx);
        slot_binds.push((slot.slot_va, idx));
    }

    // Import symbols whose address lies outside the closure (thunks, stub entries): answer
    // them in place. Definitions inside the closure run natively.
    let mut symbol_hooks: Vec<(u64, LibcModel)> = target
        .symbols
        .iter()
        .filter(|&(_, &va)| va != 0 && !closure.contains(va))
        .filter_map(|(name, &va)| Some((va, LibcModel::from_symbol(name)?)))
        .collect();
    symbol_hooks.sort_unstable_by_key(|&(va, _)| va);
    symbol_hooks.dedup_by_key(|&mut (va, _)| va);
    for (va, model) in symbol_hooks {
        if trampolines.len() >= MAX_TRAMPOLINES {
            break;
        }
        let va = if kind.is_arm32() { va & !1 } else { va };
        if at.contains_key(&va) {
            continue;
        }
        at.insert(va, trampolines.len());
        trampolines.push(Trampoline {
            origin_va: va,
            model: Some(model),
        });
    }

    if !slot_binds.is_empty() {
        let len = (slot_binds.len() as u64 * TRAMPOLINE_STRIDE).next_multiple_of(PAGE);
        map_fresh(vm, tramp_base, len, perm::READ | perm::EXEC, "trampolines")?;
        let ptr_size = kind.ptr_size() as usize;
        for (slot_va, idx) in slot_binds {
            let tramp_va = tramp_base + idx as u64 * TRAMPOLINE_STRIDE;
            let _ = vm
                .cpu
                .mem
                .write_bytes(tramp_va, kind.ret_insn_bytes(), perm::NONE);
            let _ =
                vm.cpu
                    .mem
                    .write_bytes(slot_va, &tramp_va.to_le_bytes()[..ptr_size], perm::NONE);
        }
    }
    Ok((trampolines, at))
}

/// The reply for a request that cannot be emulated: no ABI for the slice, `icicle-vm` cannot
/// load it, or the request itself is invalid.
pub fn unsupported_eval_result() -> EvalFnResult {
    EvalFnResult {
        status: EvalStatus::Unsupported,
        detail_va: 0,
        ret: 0,
        insns: 0,
        out_bufs: Vec::new(),
        mem_diffs: Vec::new(),
        tap_hits: Vec::new(),
        probe: None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    use lyse_proto::id::{SliceId, SliceSha256};
    use object::{Object, ObjectSection};

    use super::*;
    use crate::binary::parse_target_slice;
    use crate::compile::{resolve_clang_path, resolve_lld_path};
    use crate::coordinator::default_sleigh_processors_dir;

    static FIXTURE_ID: AtomicU64 = AtomicU64::new(1);

    const CANARY_FLAG: &[u8; 16] = b"FLAG{fc_sbox_7a}";
    const CANARY_CHECK_VA: u64 = 0x40_1000;
    const CANARY_ROUND_VA: u64 = 0x40_1100;
    /// `pcmpeqb 0xfb9(%rip)` at `0x40104f` compares against `FC_TARGET` here.
    const CANARY_TARGET_VA: u64 = 0x40_2010;

    fn canary() -> Option<Vec<u8>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/eval/fast-canary/canary-crypto-flag");
        match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(_) => {
                eprintln!(
                    "skipping: {} not built (python3 -I tests/eval/fast_canary/build.py build)",
                    path.display()
                );
                None
            }
        }
    }

    fn session_for(bytes: &[u8]) -> (ParsedTarget, Z2aEmuSession) {
        let target = parse_target_slice(bytes, SliceId::Thin).expect("parse slice");
        let session = Z2aEmuSession::with_import_slots(
            &target,
            &default_sleigh_processors_dir(),
            &elf_import_slots(bytes),
        )
        .expect("build session");
        (target, session)
    }

    fn request(entry_va: u64, mode: EvalMode, args: Vec<EvalArg>) -> EvalFnRequest {
        EvalFnRequest {
            slice_sha256: SliceSha256::from_bytes([0; 32]),
            entry_va,
            mode,
            args,
            taps: Vec::new(),
            captures: Vec::new(),
            max_insns: 1_000_000,
        }
    }

    fn eval(session: &mut Z2aEmuSession, req: &EvalFnRequest) -> EvalFnResult {
        assert!(req.validate().is_ok(), "request must validate");
        let res = session.eval_fn(req);
        assert!(res.validate().is_ok(), "result must validate: {res:?}");
        assert!(res.answers(req), "result must answer its request: {res:?}");
        res
    }

    fn tmp_path(tag: &str, ext: &str) -> PathBuf {
        let id = FIXTURE_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("lyse-z2a-{}-{id}-{tag}.{ext}", std::process::id()))
    }

    fn clang(triple: &str, extra: &[&str], src: &str) -> PathBuf {
        let c = tmp_path("src", "c");
        let o = tmp_path("obj", "o");
        std::fs::write(&c, src).expect("write C fixture");
        let status = Command::new(resolve_clang_path(None))
            .env_remove("NIX_CFLAGS_COMPILE")
            .env_remove("NIX_LDFLAGS")
            .args([
                &format!("--target={triple}"),
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-fcf-protection=none",
                "-c",
            ])
            .args(extra)
            .arg(&c)
            .arg("-o")
            .arg(&o)
            .status()
            .expect("invoke clang");
        assert!(status.success(), "clang failed for {triple}");
        let _ = std::fs::remove_file(&c);
        o
    }

    fn lld(args: &[&std::ffi::OsStr], out: &Path) {
        let status = Command::new(resolve_lld_path(None))
            .args(args)
            .arg("-o")
            .arg(out)
            .status()
            .expect("invoke ld.lld");
        assert!(status.success(), "ld.lld failed");
    }

    /// A static ELF with `entry` as its entry symbol.
    fn build_static(triple: &str, entry: &str, src: &str) -> Vec<u8> {
        let o = clang(triple, &["-fno-pic"], src);
        let exe = tmp_path("exe", "elf");
        lld(
            &[
                "-static".as_ref(),
                "-e".as_ref(),
                entry.as_ref(),
                "--image-base=0x400000".as_ref(),
                o.as_os_str(),
            ],
            &exe,
        );
        let bytes = std::fs::read(&exe).expect("read ELF");
        let _ = std::fs::remove_file(&o);
        let _ = std::fs::remove_file(&exe);
        bytes
    }

    const PRELUDE: &str = "typedef unsigned char u8; typedef unsigned long size_t;\n";

    const XOR_SRC: &str = r"
static const u8 KS[64] = {
  0x3a,0x91,0x5c,0xe7,0x08,0xb4,0x6f,0x21,0xd2,0x7e,0x13,0xa9,0x44,0xfb,0x86,0x0d,
  0x59,0xc3,0x2e,0x70,0x9f,0x14,0xeb,0x67,0xb8,0x05,0xda,0x31,0x8c,0x46,0xf1,0x7a,
  0x23,0xbe,0x68,0x9d,0x02,0xcf,0x54,0xe1,0x1b,0x76,0xa4,0x3f,0xc8,0x81,0x6d,0x10,
  0xf6,0x4b,0x97,0x2c,0xe5,0x58,0x0e,0xb3,0x7f,0xd4,0x29,0x62,0x9a,0xcd,0x35,0x88 };
void xor_ks(u8 *buf, size_t n) { for (size_t i = 0; i < n; i++) buf[i] ^= KS[i & 63]; }
void widen(const u8 *in, u8 *out) {
  for (size_t i = 0; i < 32; i++) out[i] = (u8)((i < 16 ? in[i] : 0) ^ KS[i]);
}
";

    const TABLE_SRC: &str = r"
u8 g_table[256];
int g_counter;
long init_table(u8 seed) {
  u8 x = seed;
  for (int i = 0; i < 256; i++) { x = (u8)(x * 5u + 0x3bu); g_table[i] = (u8)(x ^ (u8)(i * 7u)); }
  return g_table[255];
}
int bump(void) { return ++g_counter; }
";

    fn expected_table(seed: u8) -> Vec<u8> {
        let mut x = seed;
        (0..256u32)
            .map(|i| {
                x = x.wrapping_mul(5).wrapping_add(0x3b);
                x ^ (i.wrapping_mul(7) as u8)
            })
            .collect()
    }

    fn sym(target: &ParsedTarget, name: &str) -> u64 {
        *target
            .symbols
            .get(name)
            .unwrap_or_else(|| panic!("symbol {name}"))
    }

    #[test]
    fn libc_model_names_normalize() {
        assert_eq!(LibcModel::from_symbol("_memcpy"), Some(LibcModel::Memcpy));
        assert_eq!(
            LibcModel::from_symbol("__memcpy_chk"),
            Some(LibcModel::MemcpyChk)
        );
        assert_eq!(
            LibcModel::from_symbol("memset@GLIBC_2.2.5"),
            Some(LibcModel::Memset)
        );
        assert_eq!(
            LibcModel::from_symbol("__GI_strlen"),
            Some(LibcModel::Strlen)
        );
        assert_eq!(LibcModel::from_symbol("puts"), None);
        assert_eq!(LibcModel::from_symbol("memcpyx"), None);
    }

    #[test]
    fn canary_flag_check_returns_one_for_flag_and_zero_otherwise() {
        let Some(bytes) = canary() else { return };
        let (_, mut session) = session_for(&bytes);
        let good = eval(
            &mut session,
            &request(
                CANARY_CHECK_VA,
                EvalMode::Call,
                vec![EvalArg::Buf(CANARY_FLAG.to_vec())],
            ),
        );
        assert_eq!(good.status, EvalStatus::Ok);
        assert_eq!(good.ret, 1);
        assert!(good.insns > 0);
        assert_eq!(good.out_bufs, vec![(0, CANARY_FLAG.to_vec())]);

        let bad = eval(
            &mut session,
            &request(
                CANARY_CHECK_VA,
                EvalMode::Call,
                vec![EvalArg::Buf(b"FLAG{wrong_0000}".to_vec())],
            ),
        );
        assert_eq!(bad.status, EvalStatus::Ok);
        assert_eq!(bad.ret, 0);

        // The snapshot reset makes repeated calls identical.
        let again = eval(
            &mut session,
            &request(
                CANARY_CHECK_VA,
                EvalMode::Call,
                vec![EvalArg::Buf(CANARY_FLAG.to_vec())],
            ),
        );
        assert_eq!(again, good);

        // A budget too small to finish ends cleanly.
        let mut tiny = request(
            CANARY_CHECK_VA,
            EvalMode::Call,
            vec![EvalArg::Buf(CANARY_FLAG.to_vec())],
        );
        tiny.max_insns = 5;
        let res = eval(&mut session, &tiny);
        assert_eq!(res.status, EvalStatus::BudgetExceeded);
        assert_eq!(res.ret, 0);
        assert!(res.insns <= 6, "insns {}", res.insns);
    }

    #[test]
    fn canary_round_taps_capture_every_round_entry_state() {
        let Some(bytes) = canary() else { return };
        let (target, mut session) = session_for(&bytes);
        let mut req = request(
            CANARY_CHECK_VA,
            EvalMode::Call,
            vec![EvalArg::Buf(CANARY_FLAG.to_vec())],
        );
        req.taps = vec![EvalTap {
            va: CANARY_ROUND_VA,
            arg_idx: 0,
            len: 16,
        }];
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::Ok);
        assert_eq!(res.ret, 1);
        assert_eq!(res.tap_hits.len(), 4, "one hit per round: {res:?}");
        assert!(
            res.tap_hits
                .iter()
                .all(|h| h.va == CANARY_ROUND_VA && h.arg_idx == 0 && h.bytes.len() == 16)
        );
        assert_eq!(res.tap_hits[0].bytes, CANARY_FLAG.to_vec());

        // Each tapped state, run through the round function directly, gives the next tapped
        // state; the last round lands on the binary's target block.
        let target_block = target
            .read_va_bytes(CANARY_TARGET_VA, 16)
            .expect("FC_TARGET");
        for r in 0..4usize {
            let round = eval(
                &mut session,
                &request(
                    CANARY_ROUND_VA,
                    EvalMode::Call,
                    vec![
                        EvalArg::Buf(res.tap_hits[r].bytes.clone()),
                        EvalArg::U64(r as u64),
                    ],
                ),
            );
            assert_eq!(round.status, EvalStatus::Ok);
            let next = res
                .tap_hits
                .get(r + 1)
                .map_or(target_block.clone(), |h| h.bytes.clone());
            assert_eq!(round.out_bufs, vec![(0, next)], "round {r}");
        }

        // Taps on an already lifted address are hooked by flushing the code cache, and a run
        // without taps records nothing.
        let plain = eval(
            &mut session,
            &request(
                CANARY_CHECK_VA,
                EvalMode::Call,
                vec![EvalArg::Buf(CANARY_FLAG.to_vec())],
            ),
        );
        assert!(plain.tap_hits.is_empty());
        let mut two = req.clone();
        two.taps.push(EvalTap {
            va: 0x40_101e,
            arg_idx: 0,
            len: 4,
        });
        let res2 = eval(&mut session, &two);
        assert_eq!(res2.tap_hits.len(), 5);
        assert_eq!(res2.tap_hits[0].va, 0x40_101e);
        assert_eq!(res2.tap_hits[0].bytes, CANARY_FLAG[..4].to_vec());
    }

    #[test]
    fn canary_round_probe_reports_diffusion_not_xor() {
        let Some(bytes) = canary() else { return };
        let (_, mut session) = session_for(&bytes);
        let req = request(
            CANARY_ROUND_VA,
            EvalMode::Probe,
            vec![EvalArg::Buf(vec![0u8; 16]), EvalArg::U64(0)],
        );
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::Ok);
        let probe = res.probe.expect("probe summary");
        assert!(!probe.is_affine_xor);
        assert!(probe.keystream.is_empty());
        assert_eq!(probe.byte_influence_counts.len(), 16);
        // S-box, byte permutation (i * 5 + 3) mod 16, then a prefix XOR: input byte j lands at
        // output position k with 5k + 3 = j (mod 16) and influences positions k..16.
        let expected: Vec<u8> = (0..16u8)
            .map(|j| {
                let k = (0..16u8).find(|k| (k * 5 + 3) % 16 == j).unwrap_or(0);
                16 - k
            })
            .collect();
        assert_eq!(probe.byte_influence_counts, expected);
    }

    #[test]
    fn xor_keystream_probe_recovers_keystream_x86_64_and_aarch64() {
        let ks_bytes: Vec<u8> = {
            // KS from XOR_SRC, first 32 bytes.
            let hex = XOR_SRC
                .split('{')
                .nth(1)
                .and_then(|s| s.split('}').next())
                .unwrap_or("");
            hex.split(',')
                .map(|t| u8::from_str_radix(t.trim().trim_start_matches("0x"), 16).unwrap())
                .collect()
        };
        assert_eq!(ks_bytes.len(), 64);
        for triple in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
            let bytes = build_static(triple, "xor_ks", &format!("{PRELUDE}{XOR_SRC}"));
            let (target, mut session) = session_for(&bytes);
            let entry = sym(&target, "xor_ks");
            let input: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37)).collect();
            let req = request(
                entry,
                EvalMode::Probe,
                vec![EvalArg::Buf(input.clone()), EvalArg::U64(32)],
            );
            let res = eval(&mut session, &req);
            assert_eq!(res.status, EvalStatus::Ok, "{triple}");
            let want: Vec<u8> = input.iter().zip(&ks_bytes).map(|(a, b)| a ^ b).collect();
            assert_eq!(res.out_bufs, vec![(0, want)], "{triple}");
            let probe = res.probe.expect("probe summary");
            assert!(probe.is_affine_xor, "{triple}: {probe:?}");
            assert_eq!(probe.keystream, ks_bytes[..32].to_vec(), "{triple}");
            assert_eq!(probe.byte_influence_counts, vec![1u8; 32], "{triple}");
        }
    }

    #[test]
    fn probe_shares_one_budget_and_skips_failed_base_calls() {
        let bytes = build_static(
            "x86_64-unknown-linux-gnu",
            "xor_ks",
            &format!("{PRELUDE}{XOR_SRC}"),
        );
        let (target, mut session) = session_for(&bytes);
        let entry = sym(&target, "xor_ks");
        let args = vec![EvalArg::Buf(vec![0u8; 32]), EvalArg::U64(32)];
        // `xor_ks` runs the same instruction count for every input.
        let one = eval(&mut session, &request(entry, EvalMode::Call, args.clone())).insns;
        assert!(one > 2, "{one}");

        // Base call, `y0`, and four position pairs fit; the fifth pair runs out of budget.
        let mut req = request(entry, EvalMode::Probe, args.clone());
        req.max_insns = 10 * one + one / 2;
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::Ok);
        assert_eq!(res.insns, one);
        let probe = res.probe.expect("probe summary");
        assert_eq!(probe.byte_influence_counts, vec![1u8; 4]);
        assert!(!probe.is_affine_xor && probe.keystream.is_empty());

        // Too little budget left after the base call for one probe run: an empty summary.
        // (A call that reports `one` instructions needs one more step to reach its return
        // breakpoint.)
        req.max_insns = one + 1;
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::Ok);
        let probe = res.probe.expect("probe summary");
        assert!(probe.byte_influence_counts.is_empty() && !probe.is_affine_xor);

        // A base call over budget is not probed.
        req.max_insns = one / 2;
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::BudgetExceeded);
        assert_eq!(res.probe, None);

        // A base call that escapes the closure is not probed.
        let res = eval(&mut session, &request(0x1234_5000, EvalMode::Probe, args));
        assert_eq!(res.status, EvalStatus::UnstubbedCall);
        assert_eq!(res.probe, None);
    }

    #[test]
    fn probe_never_claims_xor_without_input_bytes() {
        let bytes = build_static(
            "x86_64-unknown-linux-gnu",
            "xor_ks",
            &format!("{PRELUDE}{XOR_SRC}"),
        );
        let (target, mut session) = session_for(&bytes);

        // The output is longer than the probed input: bytes 16..32 are not `in ^ ks`.
        let widen = request(
            sym(&target, "widen"),
            EvalMode::Probe,
            vec![EvalArg::Buf(vec![0u8; 16]), EvalArg::Buf(vec![0u8; 32])],
        );
        let res = eval(&mut session, &widen);
        assert_eq!(res.status, EvalStatus::Ok);
        let probe = res.probe.expect("probe summary");
        assert!(!probe.is_affine_xor, "{probe:?}");
        assert!(probe.keystream.is_empty());
        assert_eq!(probe.byte_influence_counts, vec![1u8; 16]);

        // An empty leading buffer is skipped: the probe perturbs `out`, which `widen`
        // overwrites without reading, so no input byte influences the output.
        let skip = request(
            sym(&target, "widen"),
            EvalMode::Probe,
            vec![EvalArg::Buf(Vec::new()), EvalArg::Buf(vec![0u8; 32])],
        );
        let probe = eval(&mut session, &skip).probe.expect("probe summary");
        assert!(!probe.is_affine_xor, "{probe:?}");
        assert_eq!(probe.byte_influence_counts, vec![0u8; 32]);

        // Equal input and output lengths still recover the keystream.
        let xor = request(
            sym(&target, "xor_ks"),
            EvalMode::Probe,
            vec![EvalArg::Buf(vec![0u8; 8]), EvalArg::U64(8)],
        );
        let probe = eval(&mut session, &xor).probe.expect("probe summary");
        assert!(probe.is_affine_xor);
        assert_eq!(probe.keystream.len(), 8);

        // A probe with only empty buffers is invalid and answered `Unsupported`.
        let empty = request(
            sym(&target, "xor_ks"),
            EvalMode::Probe,
            vec![EvalArg::Buf(Vec::new()), EvalArg::U64(0)],
        );
        let res = session.eval_fn(&empty);
        assert_eq!(res.status, EvalStatus::Unsupported);
        assert!(res.validate().is_ok() && res.answers(&empty));
    }

    #[test]
    fn segment_page_runs_cap_total_mapped_bytes() {
        let seg = |va: u64, mem_size: u64| MappedSegment {
            va,
            mem_size,
            data: Vec::new(),
            read: true,
            write: true,
            exec: false,
        };
        let rw = perm::INIT | perm::READ | perm::WRITE;
        assert_eq!(
            segment_page_runs(&[seg(0x40_0010, 0x1ff0)]).unwrap(),
            vec![(0x40_0000, 0x40_2000, rw)]
        );
        // Exactly the cap maps; one page past it, a multi-GiB `p_memsz`, or the sum of two
        // segments past it fails before anything is mapped.
        assert!(segment_page_runs(&[seg(0, MAX_TOTAL_MAPPED_BYTES)]).is_ok());
        for segs in [
            vec![seg(0, MAX_TOTAL_MAPPED_BYTES + 1)],
            vec![seg(0x1000_0000, 8 << 30)],
            vec![seg(0x10_0000, u64::MAX)],
            vec![
                seg(0, MAX_TOTAL_MAPPED_BYTES / 2),
                seg(1 << 40, MAX_TOTAL_MAPPED_BYTES / 2 + PAGE),
            ],
        ] {
            assert!(segment_page_runs(&segs).is_err(), "{segs:?}");
        }
    }

    #[test]
    fn bss_table_capture_returns_runtime_table_and_resets_between_calls() {
        let bytes = build_static(
            "x86_64-unknown-linux-gnu",
            "init_table",
            &format!("{PRELUDE}{TABLE_SRC}"),
        );
        let (target, mut session) = session_for(&bytes);
        let table_va = sym(&target, "g_table");
        let mut req = request(
            sym(&target, "init_table"),
            EvalMode::Call,
            vec![EvalArg::U64(0x42)],
        );
        req.captures = vec![EvalCaptureRange {
            va: table_va,
            len: 256,
        }];
        for seed in [0x42u8, 0x07] {
            req.args = vec![EvalArg::U64(u64::from(seed))];
            let res = eval(&mut session, &req);
            assert_eq!(res.status, EvalStatus::Ok);
            let want = expected_table(seed);
            assert_eq!(res.ret, u64::from(want[255]));
            assert_eq!(
                res.mem_diffs,
                vec![EvalMemDiff {
                    va: table_va,
                    bytes: want
                }]
            );
        }

        // A capture straddling the end of the mapping returns only the mapped part.
        let data_end = target
            .target_segments
            .iter()
            .filter(|s| s.write)
            .map(|s| (s.va + s.mem_size).next_multiple_of(PAGE))
            .max()
            .expect("writable segment");
        req.captures = vec![EvalCaptureRange {
            va: data_end - 8,
            len: 64,
        }];
        let res = eval(&mut session, &req);
        assert_eq!(res.mem_diffs.len(), 1);
        assert_eq!(res.mem_diffs[0].va, data_end - 8);
        assert_eq!(res.mem_diffs[0].bytes.len(), 8);

        // Globals start from the snapshot on every call.
        let bump = request(sym(&target, "bump"), EvalMode::Call, Vec::new());
        assert_eq!(eval(&mut session, &bump).ret, 1);
        assert_eq!(eval(&mut session, &bump).ret, 1);
    }

    const LIBC_USER_SRC: &str = r#"
extern void *memcpy(void *, const void *, size_t);
extern void *memset(void *, int, size_t);
extern int memcmp(const void *, const void *, size_t);
extern size_t strlen(const char *);
extern int ext_unknown(int);
long use_libc(u8 *out, const u8 *in, size_t n) {
  u8 tmp[64];
  memset(tmp, 0xa5, sizeof tmp);
  memcpy(tmp, in, n);
  memcpy(out, tmp, 64);
  return memcmp(out, in, n) == 0 ? (long)strlen((const char *)in) : -1;
}
int call_unknown(int x) { return ext_unknown(x) + 1; }
long do_sys(long nr) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(nr) : "rcx", "r11", "memory");
  return r;
}
"#;

    const FAKE_LIBC_SRC: &str = r"
void *memcpy(void *d, const void *s, size_t n) { return d; }
void *memset(void *d, int c, size_t n) { return d; }
int memcmp(const void *a, const void *b, size_t n) { return 7; }
size_t strlen(const char *s) { return 99; }
int ext_unknown(int x) { return x; }
";

    #[test]
    fn plt_imports_run_libc_models_and_stop_at_unmodelled_calls() {
        let triple = "x86_64-unknown-linux-gnu";
        let lib_o = clang(triple, &["-fPIC"], &format!("{PRELUDE}{FAKE_LIBC_SRC}"));
        let lib_so = tmp_path("libfakec", "so");
        lld(
            &[
                "-shared".as_ref(),
                "-soname".as_ref(),
                "libfakec.so".as_ref(),
                lib_o.as_os_str(),
            ],
            &lib_so,
        );
        let src = format!("{PRELUDE}{LIBC_USER_SRC}");
        let main_o = clang(triple, &["-fno-pic"], &src);
        let exe = tmp_path("dyn", "elf");
        lld(
            &[
                "-e".as_ref(),
                "use_libc".as_ref(),
                "--image-base=0x400000".as_ref(),
                main_o.as_os_str(),
                lib_so.as_os_str(),
            ],
            &exe,
        );
        let bytes = std::fs::read(&exe).expect("read dynamic ELF");
        for p in [&lib_o, &lib_so, &main_o, &exe] {
            let _ = std::fs::remove_file(p);
        }

        let slots = elf_import_slots(&bytes);
        for name in ["memcpy", "memset", "memcmp", "strlen", "ext_unknown"] {
            assert!(
                slots
                    .iter()
                    .any(|s| s.kind == ImportSlotKind::Call(name.to_string())),
                "missing JUMP_SLOT for {name}: {slots:?}"
            );
        }
        let (target, mut session) = session_for(&bytes);

        // The fake library is never loaded: these results come from the pure-Rust models.
        let mut input = b"hello world".to_vec();
        input.push(0);
        let req = request(
            sym(&target, "use_libc"),
            EvalMode::Call,
            vec![
                EvalArg::Buf(vec![0u8; 64]),
                EvalArg::Buf(input.clone()),
                EvalArg::U64(input.len() as u64),
            ],
        );
        let res = eval(&mut session, &req);
        assert_eq!(res.status, EvalStatus::Ok, "{res:?}");
        assert_eq!(res.ret, 11);
        let mut want = input.clone();
        want.resize(64, 0xa5);
        assert_eq!(res.out_bufs, vec![(0, want), (1, input)]);

        // An unmodelled import ends at its PLT entry.
        let file = object::File::parse(bytes.as_slice()).expect("parse");
        let plt = file.section_by_name(".plt").expect(".plt");
        let plt_range = plt.address()..plt.address() + plt.size();
        let res = eval(
            &mut session,
            &request(
                sym(&target, "call_unknown"),
                EvalMode::Call,
                vec![EvalArg::U64(5)],
            ),
        );
        assert_eq!(res.status, EvalStatus::UnstubbedCall);
        assert!(
            plt_range.contains(&res.detail_va),
            "detail 0x{:x} not in .plt {plt_range:x?}",
            res.detail_va
        );

        // A system call ends at the `syscall` instruction.
        let sys_va = sym(&target, "do_sys");
        let res = eval(
            &mut session,
            &request(sys_va, EvalMode::Call, vec![EvalArg::U64(60)]),
        );
        assert_eq!(res.status, EvalStatus::UnstubbedCall);
        assert!(
            (sys_va..sys_va + 16).contains(&res.detail_va),
            "detail 0x{:x}",
            res.detail_va
        );
    }

    #[test]
    fn faults_and_invalid_requests_answer_cleanly() {
        let bytes = build_static(
            "x86_64-unknown-linux-gnu",
            "init_table",
            &format!("{PRELUDE}{TABLE_SRC}"),
        );
        let (target, mut session) = session_for(&bytes);
        // An entry outside the binary escapes the closure at once.
        let res = eval(
            &mut session,
            &request(0x1234_5000, EvalMode::Call, Vec::new()),
        );
        assert_eq!(res.status, EvalStatus::UnstubbedCall);
        assert_eq!(res.detail_va, 0x1234_5000);

        // An invalid request is answered `Unsupported` rather than run.
        let mut bad = request(sym(&target, "bump"), EvalMode::Call, Vec::new());
        bad.max_insns = 0;
        let res = session.eval_fn(&bad);
        assert_eq!(res.status, EvalStatus::Unsupported);
        assert!(res.validate().is_ok());
        assert!(res.answers(&bad));
    }

    #[test]
    fn rejects_formats_without_an_emulation_abi() {
        let mut target = parse_target_slice(
            &build_static(
                "x86_64-unknown-linux-gnu",
                "bump",
                &format!("{PRELUDE}{TABLE_SRC}"),
            ),
            SliceId::Thin,
        )
        .expect("parse");
        target.format_isa = lyse_proto::caps::TargetFormatIsa::ElfMips;
        assert!(Z2aEmuSession::new(&target, &default_sleigh_processors_dir()).is_err());
        let res = unsupported_eval_result();
        assert!(res.validate().is_ok());
    }
}
