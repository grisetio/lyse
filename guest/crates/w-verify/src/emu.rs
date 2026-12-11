#![forbid(unsafe_code)]

//! Isolated `icicle-vm` execution engine for `--role target-emu` and
//! `--role candidate-emu` (INV-2B-5, INV-2B-6, §7.3).
//!
//! Runs `icicle-vm` in pure-Rust interpreter mode (`enable_jit = false`) so
//! neither emulator process ever maps `PROT_EXEC` memory and both can lock down
//! under `lyse-jail`'s `strict-rust` profile on Linux.
//!
//! `target-emu` runs in closure mode: every in-binary code range
//! ([`EmuInit::closure_code_ranges`]) executes natively, so the root function's internal callees
//! run without stubs, under one shared instruction budget and a bounded call depth (tracked on
//! `icicle-vm`'s shadow stack). Control that leaves the closure (an import thunk, an unresolved
//! GOT/IAT slot, unmapped memory) or a system call ends the case as an unstubbed call; a
//! `--stub` address is answered by its stub wherever it lies.
//!
//! Integer SIMD (SSE/AVX/NEON loads, stores, shuffles, and lane arithmetic, as emitted by
//! `clang -O2` vectorized loops and struct copies) executes under its SLEIGH semantics. Only
//! floating-point p-code (`FloatAdd`, `IntToFloat`, ...) ends a target case as `FpSimd`: the
//! integer-only harness ABI passes no floating-point arguments, and rounding of compiled
//! floating-point code depends on contraction and evaluation choices the candidate need not
//! share.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, BufReader, BufWriter};
use std::path::Path;
use std::rc::Rc;

use icicle_vm::cpu::lifter::BlockGroup;
use icicle_vm::cpu::mem::{Mapping, perm};
use icicle_vm::cpu::{Config, Cpu, Environment, Exception, ExceptionCode, ShadowStackState};
use icicle_vm::{BlockTable, CodeInjector, Vm, VmExit};
use lyse_proto::claim::{DomainParamType, StubBehavior};
use lyse_proto::hash::Sha256Hasher;
use pcode::Op;

use crate::abi::{AbiKind, AbiRegs, INPUT_BUF_STRIDE, STACK_SIZE, stub_pure_hash};
use crate::crypto_isa;
use crate::ipc::{
    CaseExecStatus, CaseInput, CaseTrace, ConcreteParam, EmuInit, EmuReady, EmuRole, FaultKind,
    LoadedStub, MappedSegment, StubCall, read_ipc_frame, write_ipc_frame,
};

const EVENT_FP_SIMD: u64 = 1;
const EVENT_UNSTUBBED_CALL: u64 = 2;
const EVENT_CALL_DEPTH: u64 = 3;
const EVENT_STUB_BASE: u64 = 0x1000;

/// Per-case mutable state shared between `icicle-vm` hooks and `VerifyEnv`.
#[derive(Default)]
struct CaseRunState {
    hit_blocks: BTreeSet<u32>,
    stub_calls: Vec<StubCall>,
    written_pages: BTreeSet<u64>,
    fp_simd_pc: Option<u64>,
    unstubbed_pc: Option<u64>,
    stub_trap_pc: Option<u64>,
    call_depth_pc: Option<u64>,
    last_target_pc: u64,
}

impl CaseRunState {
    fn reset(&mut self, entry_va: u64) {
        self.hit_blocks.clear();
        self.stub_calls.clear();
        self.written_pages.clear();
        self.fp_simd_pc = None;
        self.unstubbed_pc = None;
        self.stub_trap_pc = None;
        self.call_depth_pc = None;
        self.last_target_pc = entry_va;
    }
}

struct VerifyEnv {
    abi_regs: AbiRegs,
    stubs: Vec<LoadedStub>,
    state: Rc<RefCell<CaseRunState>>,
}

impl Environment for VerifyEnv {
    fn load(&mut self, _cpu: &mut Cpu, _path: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn handle_exception(&mut self, cpu: &mut Cpu) -> Option<VmExit> {
        let code = ExceptionCode::from_u32(cpu.exception.code);
        if code != ExceptionCode::Environment {
            return None;
        }
        let val = cpu.exception.value;
        match val {
            EVENT_FP_SIMD | EVENT_UNSTUBBED_CALL | EVENT_CALL_DEPTH => Some(VmExit::Halt),
            v if v >= EVENT_STUB_BASE => {
                let idx = (v - EVENT_STUB_BASE) as usize;
                let Some(stub) = self.stubs.get(idx).cloned() else {
                    return Some(VmExit::UnhandledException((code, val)));
                };
                cpu.exception.clear();
                let args = self.abi_regs.read_stub_args(cpu, stub.arity);
                self.state.borrow_mut().stub_calls.push(StubCall {
                    stub_index: idx as u32,
                    args: args.clone(),
                });
                let retval = match stub.behavior {
                    StubBehavior::ReturnConst(c) => c,
                    StubBehavior::ReturnArg(i) => args.get(i as usize).copied().unwrap_or(0),
                    StubBehavior::PureHash => stub_pure_hash(idx as u32, &args),
                    StubBehavior::Trap => {
                        self.state.borrow_mut().stub_trap_pc = Some(cpu.read_pc());
                        return Some(VmExit::Halt);
                    }
                };
                match self.abi_regs.return_from_stub(cpu, retval) {
                    // The stub returned without a `ret`: drop the shadow-stack entry its call
                    // pushed, so call depth stays exact across repeated stub calls.
                    Ok(ret_addr) => cpu.pop_shadow_stack(ret_addr),
                    Err(_) => {
                        return Some(VmExit::UnhandledException((
                            ExceptionCode::ReadUnmapped,
                            cpu.read_reg(self.abi_regs.sp_reg),
                        )));
                    }
                }
                Some(VmExit::Running)
            }
            _ => None,
        }
    }

    fn snapshot(&mut self) -> Box<dyn std::any::Any> {
        Box::new(())
    }

    fn restore(&mut self, _snapshot: &Box<dyn std::any::Any>) {}
}

fn is_float_pcode_op(op: Op) -> bool {
    matches!(
        op,
        Op::FloatNegate
            | Op::FloatAbs
            | Op::FloatSqrt
            | Op::FloatCeil
            | Op::FloatFloor
            | Op::FloatRound
            | Op::FloatIsNan
            | Op::FloatAdd
            | Op::FloatSub
            | Op::FloatMul
            | Op::FloatDiv
            | Op::FloatEqual
            | Op::FloatNotEqual
            | Op::FloatLess
            | Op::FloatLessEqual
            | Op::IntToFloat
            | Op::UintToFloat
            | Op::FloatToInt
            | Op::FloatToFloat
    )
}

/// `[lo, hi)` code ranges with a sorted binary-search lookup.
#[derive(Clone, Debug, Default)]
struct CodeRanges(Vec<(u64, u64)>);

impl CodeRanges {
    fn new(mut ranges: Vec<(u64, u64)>) -> Self {
        ranges.retain(|&(lo, hi)| lo < hi);
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut()
                && lo <= last.1
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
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

/// Code injector for `target-emu`:
/// - Tracks executed root-function basic blocks (`hit_blocks`)
/// - Tracks the last executed instruction PC inside the target (every lifted block's final
///   instruction, including internal callees and return continuations) for accurate mismatch PCs
/// - Flags executed floating-point p-code (`FpSimd`); integer SIMD and Crypto-ISA userops run
///   natively
/// - Flags control reaching code outside the closure that is not a stub or the return sentinel
///   (`UnstubbedCall`)
/// - Checks the call depth at every lifted block group entry inside the closure
struct TargetCodeInjector {
    return_sentinel_va: u64,
    block_va_set: HashSet<u64>,
    stub_vas: HashSet<u64>,
    closure: CodeRanges,
    block_hook: pcode::HookId,
    last_pc_hook: pcode::HookId,
    fp_hook: pcode::HookId,
    unstubbed_hook: pcode::HookId,
    depth_hook: Option<pcode::HookId>,
    tmp_block: pcode::Block,
}

impl CodeInjector for TargetCodeInjector {
    fn inject(&mut self, _cpu: &mut Cpu, group: &BlockGroup, code: &mut BlockTable) {
        let entry_block = &mut code.blocks[group.blocks.0];
        let start = entry_block.start;

        // Stubs and the return sentinel are handled by their own hooks/breakpoints and must not
        // overwrite `last_target_pc` or run target instrumentation.
        if start == self.return_sentinel_va || self.stub_vas.contains(&start) {
            return;
        }

        // Control left the binary's own code: an import thunk, an unresolved pointer slot, or a
        // non-code address -> UnstubbedCall.
        if !self.closure.is_empty() && !self.closure.contains(start) {
            entry_block
                .pcode
                .instructions
                .insert(0, pcode::Op::Hook(self.unstubbed_hook).into());
            code.modified.insert(group.blocks.0);
            return;
        }

        for id in group.range() {
            let block = &mut code.blocks[id];
            let last_marker_idx = block
                .pcode
                .instructions
                .iter()
                .rposition(|stmt| matches!(stmt.op, Op::InstructionMarker));

            let mut changed = false;
            self.tmp_block.clear();
            self.tmp_block.next_tmp = block.pcode.next_tmp;

            let mut fp_injected_for_insn = false;
            let mut first_insn = id == group.blocks.0;

            for (idx, stmt) in block.pcode.instructions.drain(..).enumerate() {
                if let Op::InstructionMarker = stmt.op {
                    let current_insn_va = stmt.inputs.first().as_u64();
                    fp_injected_for_insn = false;
                    self.tmp_block.push(stmt);

                    if first_insn {
                        first_insn = false;
                        if let Some(depth_hook) = self.depth_hook {
                            self.tmp_block.push(Op::Hook(depth_hook));
                            changed = true;
                        }
                    }
                    if self.block_va_set.contains(&current_insn_va) {
                        self.tmp_block.push(Op::Hook(self.block_hook));
                        changed = true;
                    } else if Some(idx) == last_marker_idx {
                        self.tmp_block.push(Op::Hook(self.last_pc_hook));
                        changed = true;
                    }
                    continue;
                }

                if !fp_injected_for_insn && is_float_pcode_op(stmt.op) {
                    self.tmp_block.push(Op::Hook(self.fp_hook));
                    fp_injected_for_insn = true;
                    changed = true;
                }
                self.tmp_block.push(stmt);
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

/// Map all segments into `vm.cpu.mem` with page-aligned merging and exact permissions.
fn map_segments(vm: &mut Vm, segments: &[MappedSegment]) -> Result<(), String> {
    // Collect page permissions across all segments.
    let mut page_perms: BTreeMap<u64, u8> = BTreeMap::new();
    for seg in segments {
        if seg.mem_size == 0 {
            continue;
        }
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
        let lo = seg.va & !0xfff;
        let hi = (seg.va.saturating_add(seg.mem_size).saturating_add(0xfff)) & !0xfff;
        let mut page = lo;
        while page < hi {
            page_perms
                .entry(page)
                .and_modify(|cur| *cur |= p)
                .or_insert(p);
            page = page.saturating_add(0x1000);
        }
    }

    // Coalesce contiguous pages with identical permissions and map them.
    let mut run_start: Option<(u64, u64, u8)> = None;
    for (page, p) in page_perms {
        match run_start {
            Some((start, end, cur_p)) if end == page && cur_p == p => {
                run_start = Some((start, end + 0x1000, cur_p));
            }
            Some((start, end, cur_p)) => {
                if !vm.cpu.mem.map_memory_len(
                    start,
                    end - start,
                    Mapping {
                        perm: cur_p,
                        value: 0,
                    },
                ) {
                    return Err(format!(
                        "failed to map segment range 0x{start:x}..0x{end:x}"
                    ));
                }
                run_start = Some((page, page + 0x1000, p));
            }
            None => {
                run_start = Some((page, page + 0x1000, p));
            }
        }
    }
    if let Some((start, end, cur_p)) = run_start
        && !vm.cpu.mem.map_memory_len(
            start,
            end - start,
            Mapping {
                perm: cur_p,
                value: 0,
            },
        )
    {
        return Err(format!(
            "failed to map segment range 0x{start:x}..0x{end:x}"
        ));
    }

    // Write initialized segment data (using perm::NONE to bypass guest write protection).
    for seg in segments {
        if !seg.data.is_empty() {
            let len = seg.data.len().min(seg.mem_size as usize);
            vm.cpu
                .mem
                .write_bytes(seg.va, &seg.data[..len], perm::NONE)
                .map_err(|e| format!("failed to write segment bytes at 0x{:x}: {e}", seg.va))?;
        }
    }

    Ok(())
}

fn is_excluded_written_page(page_va: u64, role: EmuRole, abi_kind: AbiKind) -> bool {
    let stack_base = abi_kind.stack_base();
    // Stack pages are function-local scratch.
    if (stack_base..stack_base + STACK_SIZE).contains(&page_va) {
        return true;
    }
    // Input/out buffers are compared explicitly byte-for-byte in `out_buffers`.
    let input_buf_base = abi_kind.input_buf_base();
    let buf_end = input_buf_base + 64 * INPUT_BUF_STRIDE;
    if (input_buf_base..buf_end).contains(&page_va) {
        return true;
    }
    // Candidate's private relocated data/GOT pages live at candidate_code_base..stub_trampoline_base.
    let cand_base = abi_kind.candidate_code_base();
    let stub_base = abi_kind.stub_trampoline_base();
    if role == EmuRole::Candidate && (cand_base..stub_base).contains(&page_va) {
        return true;
    }
    false
}

fn read_page_digest(vm: &mut Vm, page_va: u64) -> Option<[u8; 32]> {
    let mut page = [0u8; 4096];
    if vm
        .cpu
        .mem
        .read_bytes(page_va, &mut page, perm::NONE)
        .is_ok()
    {
        let mut h = Sha256Hasher::new();
        h.update(&page);
        return Some(h.finalize());
    }
    // Partial page mapping fallback (byte-by-byte).
    let mut any = false;
    for (i, slot) in page.iter_mut().enumerate() {
        let mut b = [0u8; 1];
        if vm
            .cpu
            .mem
            .read_bytes(page_va + i as u64, &mut b, perm::NONE)
            .is_ok()
        {
            *slot = b[0];
            any = true;
        }
    }
    if any {
        let mut h = Sha256Hasher::new();
        h.update(&page);
        Some(h.finalize())
    } else {
        None
    }
}

/// Apply `lyse-jail` `strict-rust` lockdown on Linux (`INV-2A-5`, `INV-2B-5`).
pub fn apply_strict_rust_jail(no_jail_for_test: bool) -> Result<(), String> {
    if no_jail_for_test {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        lyse_jail::lock_down_no_exec().map_err(|e| format!("lyse-jail lockdown failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        // On macOS development/test hosts, Linux seccomp/Landlock do not exist.
        let _ = lyse_jail::lock_down_no_exec();
        Ok(())
    }
}

/// Main loop for `--role target-emu` and `--role candidate-emu`.
pub fn run_emulator_role(expected_role: EmuRole, no_jail_for_test: bool) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    let Some(init_bytes) = read_ipc_frame(&mut reader)? else {
        return Ok(());
    };
    let init = EmuInit::decode(&init_bytes)?;
    if init.role != expected_role {
        let resp = EmuReady::Err("emulator role mismatch".into());
        write_ipc_frame(&mut writer, &resp.encode())?;
        return Ok(());
    }

    let setup_result = build_emulator_session(&init);
    let mut session = match setup_result {
        Ok(s) => s,
        Err(msg) => {
            let resp = EmuReady::Err(msg);
            write_ipc_frame(&mut writer, &resp.encode())?;
            return Ok(());
        }
    };

    // Seal this emulator process with `strict-rust` BEFORE executing any target or
    // candidate machine code (INV-2B-5). Because `enable_jit = false`, `icicle-vm`
    // runs purely in its Rust p-code interpreter and never maps `PROT_EXEC`.
    if let Err(msg) = apply_strict_rust_jail(no_jail_for_test) {
        let resp = EmuReady::Err(msg);
        write_ipc_frame(&mut writer, &resp.encode())?;
        return Ok(());
    }

    write_ipc_frame(&mut writer, &EmuReady::Ok.encode())?;

    while let Some(case_bytes) = read_ipc_frame(&mut reader)? {
        let case = CaseInput::decode(&case_bytes)?;
        let trace = session.run_case(&case);
        write_ipc_frame(&mut writer, &trace.encode())?;
    }

    Ok(())
}

struct EmulatorSession {
    role: EmuRole,
    /// `target-emu` closure ranges (empty for `candidate-emu`).
    closure: CodeRanges,
    /// Addresses outside the closure that are not escapes: stubs and the return sentinel.
    escape_exempt: HashSet<u64>,
    entry_va: u64,
    insn_budget: u64,
    param_types: Vec<DomainParamType>,
    abi_regs: AbiRegs,
    vm: Vm,
    base_snapshot: icicle_vm::Snapshot,
    state: Rc<RefCell<CaseRunState>>,
}

fn build_emulator_session(init: &EmuInit) -> Result<EmulatorSession, String> {
    let abi_kind = AbiKind::from_arch_abi(init.target_arch_abi);
    build_emulator_session_for_abi(init, abi_kind)
}

fn build_emulator_session_for_abi(
    init: &EmuInit,
    abi_kind: AbiKind,
) -> Result<EmulatorSession, String> {
    let mut config = Config::from_target_triple(abi_kind.icicle_triple());
    // Pure-Rust interpreter mode: compatible with `lyse-jail` `strict-rust` (no PROT_EXEC).
    config.enable_jit = false;
    // `target-emu` keeps a shadow stack of return addresses (pushed by lifted calls, popped by
    // returns, never checked) whose depth bounds closure recursion.
    let track_depth = init.role == EmuRole::Target && init.max_call_depth > 0;
    config.shadow_stack = if track_depth {
        ShadowStackState::Debug
    } else {
        ShadowStackState::Disabled
    };
    config.track_uninitialized = false;

    let mut vm = icicle_vm::build_with_path(&config, Path::new(&init.sleigh_processors_dir))
        .map_err(|e| format!("icicle-vm build failed: {e}"))?;
    vm.enable_jit = false;
    vm.enable_recompilation = false;

    // Install pure-Rust Crypto-ISA SLEIGH `CALLOTHER` handlers (AES-NI/VAES, PCLMUL/PMULL,
    // CRC32/CRC32C, SHA-NI/ARMv8 SHA-256) so hardware crypto executes natively.
    crypto_isa::install_crypto_userops(&mut vm);

    let abi_regs = AbiRegs::resolve(&vm.cpu, abi_kind)?;
    let state = Rc::new(RefCell::new(CaseRunState::default()));

    // Map target / candidate segments.
    map_segments(&mut vm, &init.segments)?;

    // Install write hooks on every writable shared data segment so `written_pages`
    // captures every global `.data`/`.bss` write reliably across snapshot restores.
    for seg in &init.segments {
        if !seg.write || seg.mem_size == 0 {
            continue;
        }
        let page_lo = seg.va & !0xfff;
        if is_excluded_written_page(page_lo, init.role, abi_kind) {
            continue;
        }
        let state_w = Rc::clone(&state);
        let seg_end = seg.va.saturating_add(seg.mem_size);
        vm.cpu.mem.add_write_hook(
            seg.va,
            seg_end,
            Box::new(
                move |_mem: &mut icicle_vm::cpu::Mmu, addr: u64, _val: &[u8]| {
                    state_w.borrow_mut().written_pages.insert(addr & !0xfff);
                },
            ),
        );
    }

    // Map stack (1 MiB with unmapped guard pages above and below).
    let stack_base = abi_kind.stack_base();
    if !vm.cpu.mem.map_memory_len(
        stack_base,
        STACK_SIZE,
        Mapping {
            perm: perm::READ | perm::WRITE | perm::INIT,
            value: 0,
        },
    ) {
        return Err("failed to map emulated stack".into());
    }

    // Map return sentinel page and place a breakpoint on it.
    let return_sentinel_va = abi_kind.return_sentinel_va();
    if !vm.cpu.mem.map_memory_len(
        return_sentinel_va,
        0x1000,
        Mapping {
            perm: perm::READ | perm::EXEC | perm::INIT,
            value: 0,
        },
    ) {
        return Err("failed to map return sentinel".into());
    }
    vm.cpu
        .mem
        .write_bytes(
            return_sentinel_va,
            abi_kind.sentinel_insn_bytes(),
            perm::NONE,
        )
        .map_err(|e| format!("failed to write return sentinel: {e}"))?;
    vm.add_breakpoint(return_sentinel_va);

    // Map stub trampolines (if not already mapped) and register stub hooks.
    let mut stub_vas = HashSet::new();
    for (idx, stub) in init.stubs.iter().enumerate() {
        stub_vas.insert(stub.va);
        let page = stub.va & !0xfff;
        // Map page if not already mapped (e.g., STUB_TRAMPOLINE_BASE or unmapped PLT slot).
        let mut probe = [0u8; 1];
        if vm
            .cpu
            .mem
            .read_bytes(stub.va, &mut probe, perm::NONE)
            .is_err()
        {
            let _ = vm.cpu.mem.map_memory_len(
                page,
                0x1000,
                Mapping {
                    perm: perm::READ | perm::EXEC | perm::INIT,
                    value: 0,
                },
            );
            let _ = vm
                .cpu
                .mem
                .write_bytes(stub.va, abi_kind.ret_insn_bytes(), perm::NONE);
        }
        let event_val = EVENT_STUB_BASE + idx as u64;
        vm.hook_address(stub.va, move |cpu: &mut Cpu, _pc: u64| {
            cpu.exception = Exception::new(ExceptionCode::Environment, event_val);
        });
    }

    // Install Target-role instrumentation: basic-block coverage, last-executed PC tracking,
    // FP/SIMD detection, and unstubbed external call detection.
    if init.role == EmuRole::Target {
        let block_index: HashMap<u64, u32> = init
            .target_blocks
            .iter()
            .enumerate()
            .map(|(i, &va)| (va, i as u32))
            .collect();
        let state_blk = Rc::clone(&state);
        let block_hook = vm.cpu.add_hook(move |_cpu: &mut Cpu, addr: u64| {
            let mut st = state_blk.borrow_mut();
            st.last_target_pc = addr;
            if let Some(&idx) = block_index.get(&addr) {
                st.hit_blocks.insert(idx);
            }
        });

        let state_pc = Rc::clone(&state);
        let last_pc_hook = vm.cpu.add_hook(move |_cpu: &mut Cpu, addr: u64| {
            state_pc.borrow_mut().last_target_pc = addr;
        });

        let state_fp = Rc::clone(&state);
        let fp_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            let mut st = state_fp.borrow_mut();
            st.fp_simd_pc = Some(addr);
            st.last_target_pc = addr;
            cpu.exception = Exception::new(ExceptionCode::Environment, EVENT_FP_SIMD);
        });

        let state_unstub = Rc::clone(&state);
        let unstubbed_hook = vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
            let mut st = state_unstub.borrow_mut();
            st.unstubbed_pc = Some(addr);
            st.last_target_pc = addr;
            cpu.exception = Exception::new(ExceptionCode::Environment, EVENT_UNSTUBBED_CALL);
        });

        let depth_hook = track_depth.then(|| {
            let max_depth = init.max_call_depth as usize;
            let state_depth = Rc::clone(&state);
            vm.cpu.add_hook(move |cpu: &mut Cpu, addr: u64| {
                if cpu.shadow_stack.depth() > max_depth {
                    let mut st = state_depth.borrow_mut();
                    st.call_depth_pc = Some(addr);
                    st.last_target_pc = addr;
                    cpu.exception = Exception::new(ExceptionCode::Environment, EVENT_CALL_DEPTH);
                }
            })
        });

        let injector = TargetCodeInjector {
            return_sentinel_va,
            block_va_set: init.target_blocks.iter().copied().collect(),
            stub_vas,
            closure: CodeRanges::new(init.closure_code_ranges.clone()),
            block_hook,
            last_pc_hook,
            fp_hook,
            unstubbed_hook,
            depth_hook,
            tmp_block: pcode::Block::new(),
        };
        vm.add_injector(injector);
    }

    vm.set_env(VerifyEnv {
        abi_regs: abi_regs.clone(),
        stubs: init.stubs.clone(),
        state: Rc::clone(&state),
    });

    let base_snapshot = vm.snapshot();

    let mut escape_exempt: HashSet<u64> = init.stubs.iter().map(|s| s.va).collect();
    escape_exempt.insert(return_sentinel_va);

    Ok(EmulatorSession {
        role: init.role,
        closure: CodeRanges::new(init.closure_code_ranges.clone()),
        escape_exempt,
        entry_va: init.entry_va,
        insn_budget: init.insn_budget,
        param_types: init.input_param_types.clone(),
        abi_regs,
        vm,
        base_snapshot,
        state,
    })
}

impl EmulatorSession {
    fn run_case(&mut self, case: &CaseInput) -> CaseTrace {
        self.vm.restore(&self.base_snapshot);
        self.state.borrow_mut().reset(self.entry_va);

        let mut arg_vals: Vec<u64> = Vec::with_capacity(case.params.len());
        let mut mut_bufs: Vec<Option<(u64, usize)>> = Vec::new();

        for (idx, param) in case.params.iter().enumerate() {
            let ptype = self
                .param_types
                .get(idx)
                .copied()
                .unwrap_or(DomainParamType::U64);
            match param {
                ConcreteParam::Int(v) => {
                    arg_vals.push(*v);
                }
                ConcreteParam::Buf(None) => {
                    arg_vals.push(0);
                    if ptype == DomainParamType::PtrMutBuf {
                        mut_bufs.push(None);
                    }
                }
                ConcreteParam::Buf(Some(bytes)) => {
                    let buf_va =
                        self.abi_regs.kind.input_buf_base() + (idx as u64) * INPUT_BUF_STRIDE;
                    let is_mut = ptype == DomainParamType::PtrMutBuf;
                    if !bytes.is_empty() {
                        let p = if is_mut {
                            perm::READ | perm::WRITE | perm::INIT
                        } else {
                            perm::READ | perm::INIT
                        };
                        let _ = self.vm.cpu.mem.map_memory_len(
                            buf_va,
                            bytes.len() as u64,
                            Mapping { perm: p, value: 0 },
                        );
                        let _ = self.vm.cpu.mem.write_bytes(buf_va, bytes, perm::NONE);
                    }
                    arg_vals.push(buf_va);
                    if is_mut {
                        mut_bufs.push(Some((buf_va, bytes.len())));
                    }
                }
            }
        }

        if let Err(_e) = self
            .abi_regs
            .setup_call(&mut self.vm.cpu, self.entry_va, &arg_vals)
        {
            return CaseTrace {
                status: CaseExecStatus::Fault {
                    kind: FaultKind::OtherFault,
                    pc: self.entry_va,
                },
                return_value: 0,
                out_buffers: Vec::new(),
                written_pages: Vec::new(),
                stub_calls: Vec::new(),
                hit_blocks: Vec::new(),
                last_pc: self.entry_va,
            };
        }

        // Clear dirty-page tracking AFTER input/stack setup so only writes performed
        // by the emulated function are recorded in `written_pages`.
        self.vm.cpu.mem.clear_page_modification_log();
        self.state.borrow_mut().written_pages.clear();

        let exit = self.vm.step(self.insn_budget);
        let cur_pc = self.vm.cpu.read_pc();

        let (
            fp_pc,
            unstub_pc,
            trap_pc,
            depth_pc,
            hit_blocks,
            stub_calls,
            hooked_written,
            last_target_pc,
        ) = {
            let st = self.state.borrow();
            (
                st.fp_simd_pc,
                st.unstubbed_pc,
                st.stub_trap_pc,
                st.call_depth_pc,
                st.hit_blocks.iter().copied().collect::<Vec<_>>(),
                st.stub_calls.clone(),
                st.written_pages.iter().copied().collect::<Vec<_>>(),
                st.last_target_pc,
            )
        };

        // In closure mode, a fault while fetching from outside the binary's code (a call
        // through an unresolved GOT/IAT slot into unmapped or non-executable memory) is a call
        // that left the binary, and a system call is an external effect: both are unstubbed.
        let escaped_pc = match exit {
            VmExit::UnhandledException((code, _))
                if self.role == EmuRole::Target && !self.closure.is_empty() =>
            {
                let fetch_fault = matches!(
                    code,
                    ExceptionCode::ExecViolation
                        | ExceptionCode::ExecUnaligned
                        | ExceptionCode::ReadUnmapped
                        | ExceptionCode::ReadPerm
                        | ExceptionCode::InvalidInstruction
                );
                let outside =
                    !self.closure.contains(cur_pc) && !self.escape_exempt.contains(&cur_pc);
                (code == ExceptionCode::Syscall || (fetch_fault && outside)).then_some(cur_pc)
            }
            _ => None,
        };

        let status = if let Some(pc) = fp_pc {
            CaseExecStatus::FpSimd { pc }
        } else if let Some(pc) = unstub_pc.or(escaped_pc) {
            CaseExecStatus::UnstubbedCall { pc }
        } else if let Some(pc) = depth_pc {
            CaseExecStatus::BudgetExhausted { pc }
        } else if let Some(pc) = trap_pc {
            CaseExecStatus::Fault {
                kind: FaultKind::Trap,
                pc,
            }
        } else {
            match exit {
                VmExit::Breakpoint if cur_pc == self.abi_regs.kind.return_sentinel_va() => {
                    CaseExecStatus::Ok
                }
                VmExit::InstructionLimit => CaseExecStatus::BudgetExhausted { pc: cur_pc },
                VmExit::UnhandledException((code, _)) => match code {
                    ExceptionCode::InvalidInstruction
                    | ExceptionCode::UnimplementedOp
                    | ExceptionCode::InvalidOpSize
                    | ExceptionCode::InvalidFloatSize
                    | ExceptionCode::UnknownCpuID
                    | ExceptionCode::Unsupported => CaseExecStatus::UnsupportedInsn { pc: cur_pc },
                    ExceptionCode::ReadUnmapped
                    | ExceptionCode::ReadPerm
                    | ExceptionCode::ReadUnaligned
                    | ExceptionCode::ReadWatch
                    | ExceptionCode::ReadUninitialized => CaseExecStatus::Fault {
                        kind: FaultKind::ReadFault,
                        pc: cur_pc,
                    },
                    ExceptionCode::WriteUnmapped
                    | ExceptionCode::WritePerm
                    | ExceptionCode::WriteWatch
                    | ExceptionCode::WriteUnaligned
                    | ExceptionCode::SelfModifyingCode => CaseExecStatus::Fault {
                        kind: FaultKind::WriteFault,
                        pc: cur_pc,
                    },
                    ExceptionCode::ExecViolation | ExceptionCode::ExecUnaligned => {
                        CaseExecStatus::Fault {
                            kind: FaultKind::ExecFault,
                            pc: cur_pc,
                        }
                    }
                    ExceptionCode::DivisionException => CaseExecStatus::Fault {
                        kind: FaultKind::DivByZero,
                        pc: cur_pc,
                    },
                    ExceptionCode::SoftwareBreakpoint | ExceptionCode::Halt => {
                        CaseExecStatus::Fault {
                            kind: FaultKind::Trap,
                            pc: cur_pc,
                        }
                    }
                    _ => CaseExecStatus::Fault {
                        kind: FaultKind::OtherFault,
                        pc: cur_pc,
                    },
                },
                VmExit::Halt | VmExit::Breakpoint => CaseExecStatus::Fault {
                    kind: FaultKind::Trap,
                    pc: cur_pc,
                },
                _ => CaseExecStatus::Fault {
                    kind: FaultKind::OtherFault,
                    pc: cur_pc,
                },
            }
        };

        let return_value = if status == CaseExecStatus::Ok {
            self.abi_regs.read_return_value(&mut self.vm.cpu)
        } else {
            0
        };

        let mut out_buffers = Vec::with_capacity(mut_bufs.len());
        for mb in mut_bufs {
            match mb {
                None => out_buffers.push(None),
                Some((va, len)) => {
                    let mut buf = vec![0u8; len];
                    if len > 0 {
                        let _ = self.vm.cpu.mem.read_bytes(va, &mut buf, perm::NONE);
                    }
                    out_buffers.push(Some(buf));
                }
            }
        }

        let mut modified_set: BTreeSet<u64> = self.vm.cpu.mem.modified.iter().copied().collect();
        modified_set.extend(hooked_written);
        let mut written_pages = Vec::new();
        for page_va in modified_set {
            if is_excluded_written_page(page_va, self.role, self.abi_regs.kind) {
                continue;
            }
            if let Some(digest) = read_page_digest(&mut self.vm, page_va) {
                written_pages.push((page_va, digest));
            }
        }
        written_pages.sort_unstable_by_key(|&(va, _)| va);

        let last_pc = match status {
            CaseExecStatus::Ok => last_target_pc,
            CaseExecStatus::Fault { pc, .. }
            | CaseExecStatus::FpSimd { pc }
            | CaseExecStatus::UnsupportedInsn { pc }
            | CaseExecStatus::UnstubbedCall { pc }
            | CaseExecStatus::BudgetExhausted { pc } => pc,
        };

        CaseTrace {
            status,
            return_value,
            out_buffers,
            written_pages,
            stub_calls,
            hit_blocks,
            last_pc,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lyse_proto::attest::{DataModel, TargetArchAbi, TargetTriple};

    use crate::coordinator::default_sleigh_processors_dir;
    use crate::crypto_isa::{aesenc, arm_aese, arm_aesmc, arm_crc32cw, crc32_u32};

    fn make_init(
        triple: TargetTriple,
        entry_va: u64,
        segments: Vec<MappedSegment>,
        target_blocks: Vec<u64>,
        closure_code_ranges: Vec<(u64, u64)>,
        input_param_types: Vec<DomainParamType>,
    ) -> EmuInit {
        EmuInit {
            role: EmuRole::Target,
            target_arch_abi: TargetArchAbi {
                triple,
                data_model: DataModel::Lp64,
            },
            sleigh_processors_dir: default_sleigh_processors_dir()
                .to_string_lossy()
                .into_owned(),
            entry_va,
            segments,
            stubs: Vec::new(),
            target_blocks,
            closure_code_ranges,
            max_call_depth: 16,
            input_param_types,
            insn_budget: 10_000,
        }
    }

    #[test]
    fn target_emu_runs_x86_64_aesenc_and_crc32_without_fpsimd_or_unsupported() {
        let code_va = 0x0010_0000u64;
        // Function: (rdi = u32 data, rsi = const u8* state16, rdx = const u8* key16) -> u64
        //   f3 0f 6f 06        movdqu xmm0, [rsi]
        //   f3 0f 6f 0a        movdqu xmm1, [rdx]
        //   66 0f 38 dc c1     aesenc xmm0, xmm1
        //   66 0f 7e c0        movd   eax, xmm0
        //   f2 0f 38 f1 c7     crc32  eax, edi
        //   c3                 ret
        let code: &[u8] = &[
            0xf3, 0x0f, 0x6f, 0x06, // movdqu xmm0, [rsi]
            0xf3, 0x0f, 0x6f, 0x0a, // movdqu xmm1, [rdx]
            0x66, 0x0f, 0x38, 0xdc, 0xc1, // aesenc xmm0, xmm1
            0x66, 0x0f, 0x7e, 0xc0, // movd eax, xmm0
            0xf2, 0x0f, 0x38, 0xf1, 0xc7, // crc32 eax, edi
            0xc3, // ret (at code_va + 22)
        ];
        let init = make_init(
            TargetTriple::X86_64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: code.len() as u64,
                data: code.to_vec(),
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va],
            vec![(code_va, code_va + code.len() as u64)],
            vec![
                DomainParamType::U64,
                DomainParamType::PtrConstBuf,
                DomainParamType::PtrConstBuf,
            ],
        );
        let mut session = build_emulator_session(&init).expect("build target session");

        let state = [
            0x19u8, 0x3d, 0xe3, 0xbe, 0xa0, 0xf4, 0xe2, 0x2b, 0x9a, 0xc6, 0x8d, 0x2a, 0xe9, 0xf8,
            0x48, 0x08,
        ];
        let key = [
            0xa0u8, 0xfa, 0xfe, 0x17, 0x88, 0x54, 0x2c, 0xb1, 0x23, 0xa3, 0x39, 0x39, 0x2a, 0x6c,
            0x76, 0x05,
        ];
        let word = u32::from_le_bytes(*b"1234");
        let trace = session.run_case(&CaseInput {
            params: vec![
                ConcreteParam::Int(u64::from(word)),
                ConcreteParam::Buf(Some(state.to_vec())),
                ConcreteParam::Buf(Some(key.to_vec())),
            ],
        });

        assert_eq!(trace.status, CaseExecStatus::Ok);
        let aes_out = aesenc(state, key);
        let low32 = u32::from_le_bytes([aes_out[0], aes_out[1], aes_out[2], aes_out[3]]);
        assert_eq!(trace.return_value, u64::from(crc32_u32(low32, word)));
        // Returning instruction PC (ret at code_va + 22), not root block entry!
        assert_eq!(trace.last_pc, code_va + 22);
    }

    #[test]
    fn target_emu_runs_aarch64_aese_aesmc_crc32_without_fpsimd_or_unsupported() {
        let code_va = 0x0010_0000u64;
        // Function: (w0 = u32 data, x1 = const u8* state16, x2 = const u8* key16) -> u64
        //   3dc00020  ldr     q0, [x1]
        //   3dc00041  ldr     q1, [x2]
        //   4e284820  aese    v0.16b, v1.16b
        //   4e286800  aesmc   v0.16b, v0.16b
        //   0e043c03  umov    w3, v0.s[0]
        //   1ac05860  crc32cw w0, w3, w0
        //   d65f03c0  ret
        let insns: [u32; 7] = [
            0x3dc0_0020,
            0x3dc0_0041,
            0x4e28_4820,
            0x4e28_6800,
            0x0e04_3c03,
            0x1ac0_5860,
            0xd65f_03c0,
        ];
        let mut code = Vec::with_capacity(insns.len() * 4);
        for w in insns {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let init = make_init(
            TargetTriple::Aarch64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: code.len() as u64,
                data: code.clone(),
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va],
            vec![(code_va, code_va + code.len() as u64)],
            vec![
                DomainParamType::U64,
                DomainParamType::PtrConstBuf,
                DomainParamType::PtrConstBuf,
            ],
        );
        let mut session = build_emulator_session(&init).expect("build aarch64 target session");

        let state = [
            0x32u8, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let key = [
            0x2bu8, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let word = u32::from_le_bytes(*b"5678");
        let trace = session.run_case(&CaseInput {
            params: vec![
                ConcreteParam::Int(u64::from(word)),
                ConcreteParam::Buf(Some(state.to_vec())),
                ConcreteParam::Buf(Some(key.to_vec())),
            ],
        });

        assert_eq!(trace.status, CaseExecStatus::Ok);
        let aes_out = arm_aesmc(arm_aese(state, key));
        let low32 = u32::from_le_bytes([aes_out[0], aes_out[1], aes_out[2], aes_out[3]]);
        assert_eq!(trace.return_value, u64::from(arm_crc32cw(low32, word)));
        // Returning `ret` at code_va + 24.
        assert_eq!(trace.last_pc, code_va + 24);
    }

    #[test]
    fn last_target_pc_tracks_internal_call_return_and_tail_call_return() {
        // Case 1: root calls internal helper, helper returns to root mid-block, root returns.
        //   0x100000: e8 1b 00 00 00   call 0x100020
        //   0x100005: 48 83 c0 01      add  rax, 1
        //   0x100009: c3               ret           <-- expected last_pc!
        //   0x100020: 48 8d 47 0a      lea  rax, [rdi + 10]
        //   0x100024: c3               ret
        let code_va = 0x0010_0000u64;
        let mut buf = vec![0x90u8; 0x40];
        buf[0x00..0x0a].copy_from_slice(&[
            0xe8, 0x1b, 0x00, 0x00, 0x00, // call +0x1b (target = 0x100020)
            0x48, 0x83, 0xc0, 0x01, // add rax, 1
            0xc3, // ret at 0x100009
        ]);
        buf[0x20..0x25].copy_from_slice(&[
            0x48, 0x8d, 0x47, 0x0a, // lea rax, [rdi + 10]
            0xc3, // ret at 0x100024
        ]);

        let init = make_init(
            TargetTriple::X86_64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: buf.len() as u64,
                data: buf,
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va], // ONLY root entry is in `target_blocks`!
            vec![(code_va, code_va + 0x40)],
            vec![DomainParamType::U64],
        );
        let mut session = build_emulator_session(&init).expect("build internal-call session");
        let trace = session.run_case(&CaseInput {
            params: vec![ConcreteParam::Int(5)],
        });
        assert_eq!(trace.status, CaseExecStatus::Ok);
        assert_eq!(trace.return_value, 16);
        assert_eq!(trace.last_pc, code_va + 0x09);

        // Case 2: root tail-calls internal helper; helper returns directly to sentinel.
        //   0x100000: e9 1b 00 00 00   jmp  0x100020
        //   0x100020: 48 8d 47 2a      lea  rax, [rdi + 42]
        //   0x100024: c3               ret           <-- expected last_pc!
        let mut tail_buf = vec![0x90u8; 0x40];
        tail_buf[0x00..0x05].copy_from_slice(&[0xe9, 0x1b, 0x00, 0x00, 0x00]);
        tail_buf[0x20..0x25].copy_from_slice(&[0x48, 0x8d, 0x47, 0x2a, 0xc3]);

        let tail_init = make_init(
            TargetTriple::X86_64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: tail_buf.len() as u64,
                data: tail_buf,
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va],
            vec![(code_va, code_va + 0x40)],
            vec![DomainParamType::U64],
        );
        let mut tail_session = build_emulator_session(&tail_init).expect("build tail-call session");
        let tail_trace = tail_session.run_case(&CaseInput {
            params: vec![ConcreteParam::Int(8)],
        });
        assert_eq!(tail_trace.status, CaseExecStatus::Ok);
        assert_eq!(tail_trace.return_value, 50);
        assert_eq!(tail_trace.last_pc, code_va + 0x24);
    }

    #[test]
    fn emulator_session_executes_32bit_x86_cdecl_and_arm32_aapcs() {
        // x86-32 cdecl: return [esp+4] + [esp+8]
        let code_va = 0x0010_0000u64;
        let x86_code: &[u8] = &[
            0x8b, 0x44, 0x24, 0x04, // mov eax, [esp+4]
            0x03, 0x44, 0x24, 0x08, // add eax, [esp+8]
            0xc3, // ret (code_va + 8)
        ];
        let x86_init = make_init(
            TargetTriple::X86_64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: x86_code.len() as u64,
                data: x86_code.to_vec(),
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va],
            vec![(code_va, code_va + x86_code.len() as u64)],
            vec![DomainParamType::U32, DomainParamType::U32],
        );
        let mut x86_sess =
            build_emulator_session_for_abi(&x86_init, AbiKind::X86Cdecl).expect("x86 session");
        let x86_trace = x86_sess.run_case(&CaseInput {
            params: vec![ConcreteParam::Int(19), ConcreteParam::Int(23)],
        });
        assert_eq!(x86_trace.status, CaseExecStatus::Ok);
        assert_eq!(x86_trace.return_value, 42);
        assert_eq!(x86_trace.last_pc, code_va + 8);

        // ARM32 AAPCS: return r0 + r1
        let arm_insns: [u32; 2] = [0xe080_0001, 0xe12f_ff1e]; // add r0, r0, r1; bx lr
        let mut arm_code = Vec::new();
        for w in arm_insns {
            arm_code.extend_from_slice(&w.to_le_bytes());
        }
        let arm_init = make_init(
            TargetTriple::Aarch64LinuxGnu,
            code_va,
            vec![MappedSegment {
                va: code_va,
                mem_size: arm_code.len() as u64,
                data: arm_code.clone(),
                read: true,
                write: false,
                exec: true,
            }],
            vec![code_va],
            vec![(code_va, code_va + arm_code.len() as u64)],
            vec![DomainParamType::U32, DomainParamType::U32],
        );
        let mut arm_sess =
            build_emulator_session_for_abi(&arm_init, AbiKind::Arm32Aapcs).expect("arm32 session");
        let arm_trace = arm_sess.run_case(&CaseInput {
            params: vec![ConcreteParam::Int(100), ConcreteParam::Int(234)],
        });
        assert_eq!(arm_trace.status, CaseExecStatus::Ok);
        assert_eq!(arm_trace.return_value, 334);
        assert_eq!(arm_trace.last_pc, code_va + 4);
    }
}
