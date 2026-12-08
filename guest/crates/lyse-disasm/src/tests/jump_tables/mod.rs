//! Jump-table recovery on code compiled by clang 21 (`switch.c`) and on hand-written copies of
//! gcc, MSVC, Apple arm64e, and rustc switch idioms (`gcc_*.s`), linked by ld.lld (see
//! `gen_fixtures.py`), checked against the case labels of the assembly and `llvm-objdump`
//! instruction boundaries.

mod fixtures;

use std::collections::HashSet;

use crate::{
    Analysis, AnalysisInput, CodeRegion, Function, Isa, MemRefKind, Seed, SeedKind, analyze,
    decoder_for,
};

/// A jump table of the compiler output.
pub(super) struct Table {
    pub function: &'static str,
    pub table_va: u64,
    /// Case targets in table order.
    pub targets: &'static [u64],
}

/// One linked fixture binary.
pub(super) struct Fixture {
    pub name: &'static str,
    pub isa: Isa,
    pub text_va: u64,
    pub text: &'static str,
    pub rodata_va: u64,
    pub rodata: &'static str,
    /// `(name, st_value, st_size)`; Thumb functions have the low bit set.
    pub functions: &'static [(&'static str, u64, u64)],
    pub tables: &'static [Table],
    /// Instruction start addresses reported by `llvm-objdump`.
    pub insn_starts: &'static [u64],
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn run(fx: &Fixture, text: &[u8], rodata: &[u8], with_rodata: bool) -> Analysis {
    let mut input = AnalysisInput::new(fx.isa, fx.text_va, text);
    if with_rodata {
        input.data_regions.push(CodeRegion {
            va: fx.rodata_va,
            bytes: rodata,
        });
    }
    input.seeds = fx
        .functions
        .iter()
        .map(|&(_, va, _)| Seed {
            va,
            kind: SeedKind::Symbol,
        })
        .collect();
    analyze(&input)
}

fn function<'a>(fx: &Fixture, a: &'a Analysis, name: &str) -> (&'a Function, u64, u64) {
    let &(_, value, size) = fx
        .functions
        .iter()
        .find(|f| f.0 == name)
        .unwrap_or_else(|| panic!("{}: no symbol {name}", fx.name));
    let entry = if fx.isa.is_aarch32() {
        value & !1
    } else {
        value
    };
    let f = a
        .function(entry)
        .unwrap_or_else(|| panic!("{}: {name} not recovered", fx.name));
    (f, entry, size)
}

/// Check one compiled table; returns the mismatches.
fn check_table(
    fx: &Fixture,
    a: &Analysis,
    text: &[u8],
    t: &Table,
    starts: &HashSet<u64>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let (f, entry, size) = function(fx, a, t.function);
    let ctx = format!("{} {} table {:#x}", fx.name, t.function, t.table_va);
    let Some(jt) = f.jump_tables.iter().find(|j| j.table_va == t.table_va) else {
        errors.push(format!("{ctx}: not recovered; got {:x?}", f.jump_tables));
        return errors;
    };
    if !jt.bounded {
        errors.push(format!("{ctx}: bounds check not found"));
    }
    if jt.targets != t.targets {
        errors.push(format!(
            "{ctx}: case targets {:x?}, expected {:x?}",
            jt.targets, t.targets
        ));
    }
    if f.has_unresolved_indirect {
        errors.push(format!(
            "{ctx}: function still has an unresolved indirect jump"
        ));
    }
    // Every case starts a block that is a successor of the dispatch block.
    let Some(dispatch) = f.block_containing(jt.jump_va) else {
        errors.push(format!("{ctx}: no dispatch block"));
        return errors;
    };
    for &target in t.targets {
        if !f.blocks.iter().any(|b| b.start_va == target) {
            errors.push(format!("{ctx}: no block at case {target:#x}"));
        }
        if !dispatch.succs.contains(&target) {
            errors.push(format!("{ctx}: no edge to case {target:#x}"));
        }
    }
    // Data tables get a jump-table reference from the dispatch.
    if jt.is_data
        && !f.xrefs.iter().any(|x| {
            x.kind == MemRefKind::JumpTable && x.from_va == jt.jump_va && x.to_va == t.table_va
        })
    {
        errors.push(format!("{ctx}: no jump-table xref"));
    }
    // No false targets: every recovered instruction is a real one inside the symbol.
    for insn in f.insns() {
        if !starts.contains(&insn.va) {
            errors.push(format!("{ctx}: bogus instruction at {:#x}", insn.va));
        }
        if insn.va < entry || insn.end_va() > entry + size {
            errors.push(format!(
                "{ctx}: instruction {:#x} outside the symbol",
                insn.va
            ));
        }
    }
    // Every instruction of the symbol is recovered (all switch arms reached), except alignment
    // padding in front of a table placed inside the function.
    let covered: HashSet<u64> = f.insns().map(|i| i.va).collect();
    let padding =
        |va: u64| decoder_for(fx.isa).padding_len(&text[(va - fx.text_va) as usize..]) > 0;
    let missing: Vec<u64> = fx
        .insn_starts
        .iter()
        .copied()
        .filter(|&va| entry <= va && va < entry + size && !covered.contains(&va) && !padding(va))
        .collect();
    if !missing.is_empty() {
        errors.push(format!("{ctx}: unreached instructions {missing:#x?}"));
    }
    errors
}

#[test]
fn compiled_switch_tables_are_recovered_exactly() {
    let mut errors = Vec::new();
    let mut checked = 0;
    for fx in fixtures::ALL {
        let text = hex(fx.text);
        let rodata = hex(fx.rodata);
        let a = run(fx, &text, &rodata, true);
        let starts: HashSet<u64> = fx.insn_starts.iter().copied().collect();
        for t in fx.tables {
            errors.extend(check_table(fx, &a, &text, t, &starts));
            checked += 1;
        }
        // No function anywhere in the binary contains a bogus instruction.
        for f in &a.functions {
            for insn in f.insns().filter(|i| !starts.contains(&i.va)) {
                errors.push(format!(
                    "{}: function {:#x} has bogus instruction {:#x}",
                    fx.name, f.entry_va, insn.va
                ));
            }
        }
    }
    assert!(checked >= 40, "only {checked} tables in the fixtures");
    assert!(
        errors.is_empty(),
        "{} problems:\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[test]
fn every_switch_function_is_recovered_with_one_function_per_symbol() {
    for fx in fixtures::ALL {
        let text = hex(fx.text);
        let rodata = hex(fx.rodata);
        let a = run(fx, &text, &rodata, true);
        let symbols: HashSet<u64> = fx
            .functions
            .iter()
            .map(|&(_, va, _)| if fx.isa.is_aarch32() { va & !1 } else { va })
            .collect();
        let entries: HashSet<u64> = a.entries().into_iter().collect();
        assert_eq!(entries, symbols, "{}: function entries", fx.name);
        for &(name, value, _) in fx.functions {
            let (f, _, _) = function(fx, &a, name);
            let expect = match fx.isa {
                Isa::Arm32 if value & 1 == 1 => Isa::Thumb,
                isa => isa,
            };
            assert_eq!(f.isa, expect, "{}: {name} instruction set", fx.name);
        }
    }
}

#[test]
fn tables_in_unreadable_data_stay_unresolved() {
    for fx in fixtures::ALL {
        let text = hex(fx.text);
        let a = run(fx, &text, &[], false);
        for t in fx.tables {
            let in_text = {
                let lo = fx.text_va;
                let hi = lo + text.len() as u64;
                lo <= t.table_va && t.table_va < hi
            };
            let (f, _, _) = function(fx, &a, t.function);
            if in_text {
                // Inline tables (A32, T32) live in the code region and stay readable.
                assert!(f.jump_tables.iter().any(|j| j.table_va == t.table_va));
            } else {
                assert!(
                    f.jump_tables.iter().all(|j| j.table_va != t.table_va),
                    "{} {}: table read without its data region",
                    fx.name,
                    t.function
                );
                assert!(f.has_unresolved_indirect);
            }
        }
    }
}

#[test]
fn recovered_tables_change_hashes_deterministically() {
    for fx in fixtures::ALL {
        let text = hex(fx.text);
        let rodata = hex(fx.rodata);
        let a = run(fx, &text, &rodata, true);
        let b = run(fx, &text, &rodata, true);
        for (fa, fb) in a.functions.iter().zip(&b.functions) {
            assert_eq!(fa, fb, "{}: analysis is not deterministic", fx.name);
        }
    }
}
