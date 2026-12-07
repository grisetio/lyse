//! Live icicle-vm smoke test (feature `libafl-fuzz`).
//!
//! Needs two inputs the default build cannot assume, so it skips unless both
//! are set:
//!
//! - `LYSE_SLEIGH_DIR`: a Ghidra `Processors` directory (the repository builds
//!   one as `ghidra-sleigh-specs` in `nix/images.nix`).
//! - `LYSE_ICICLE_FIXTURE`: an x86-64 ELF whose entry point is
//!   `void fuzz(const uint8_t *d, size_t n)` that writes to address 0x10 when
//!   the input starts with `BUG`. See README.md for the two-line build.

#![cfg(feature = "libafl-fuzz")]

use lyse_engine_libafl::driver_config;
use lyse_engine_libafl::executor::{Coverage, Driver, Event, Outcome, Target};
use lyse_engine_libafl::fuzz::run_libafl;
use lyse_engine_libafl::icicle::{IcicleConfig, IcicleTarget};
use lyse_engine_libafl::wire::{CampaignSpec, CrashKind, InputId, LoopKind};
use lyse_proto::claim::SubmittableClaimTier;
use lyse_proto::id::SliceSha256;
use object::{Object, ObjectSymbol};

fn setup() -> Option<(IcicleConfig, CampaignSpec)> {
    let sleigh = std::env::var_os("LYSE_SLEIGH_DIR")?;
    let sample = std::path::PathBuf::from(std::env::var_os("LYSE_ICICLE_FIXTURE")?);
    let bytes = std::fs::read(&sample).ok()?;
    let file = object::File::parse(&*bytes).ok()?;
    let entry = file
        .symbols()
        .find(|s| s.name() == Ok("fuzz"))
        .map(|s| s.address())
        .unwrap_or(file.entry());
    let cfg = IcicleConfig {
        sample,
        sleigh_dir: Some(sleigh.into()),
        entry_va: entry,
        max_input_len: 16,
        max_insns_per_exec: 10_000,
    };
    let spec = CampaignSpec {
        slice_sha256: SliceSha256::digest(&bytes),
        entry_va: entry,
        seed: [1; 32],
        loop_kind: LoopKind::Driver,
        max_execs: 50_000,
        max_secs: 0,
        max_input_len: 16,
        max_insns_per_exec: 10_000,
        max_findings: 4,
        progress_every: 0,
        seeds: Vec::new(),
    };
    Some((cfg, spec))
}

#[test]
fn icicle_target_runs_and_faults() {
    let Some((cfg, _)) = setup() else {
        eprintln!("skipped: LYSE_SLEIGH_DIR or LYSE_ICICLE_FIXTURE not set");
        return;
    };
    let mut t = IcicleTarget::new(&cfg).expect("icicle target");
    let mut map = vec![0u8; 1 << 16];
    assert_eq!(t.run(b"hello", &mut Coverage::new(&mut map)), Outcome::Ok);
    let hit = map.iter().filter(|b| **b != 0).count();
    assert!(hit > 0, "no block coverage recorded");
    match t.run(b"BUG", &mut Coverage::new(&mut map)) {
        Outcome::Crash {
            kind, fault_addr, ..
        } => {
            assert_eq!(kind, CrashKind::SegvWrite);
            assert_eq!(fault_addr, Some(0x10));
        }
        Outcome::Ok => panic!("BUG input did not fault"),
    }
}

#[test]
fn both_loops_find_the_icicle_crash() {
    let Some((cfg, spec)) = setup() else {
        eprintln!("skipped: LYSE_SLEIGH_DIR or LYSE_ICICLE_FIXTURE not set");
        return;
    };
    let mut results = Vec::new();
    for kind in [LoopKind::Driver, LoopKind::LibAfl] {
        let mut t = IcicleTarget::new(&cfg).expect("icicle target");
        let mut found = Vec::new();
        let mut sink = |e: Event| {
            if let Event::Finding(f) = e {
                found.push(f);
            }
            true
        };
        let seeds = vec![b"BUX".to_vec()];
        match kind {
            LoopKind::Driver => {
                Driver::new(driver_config(&spec)).run(&mut t, &seeds, None, &mut sink);
            }
            LoopKind::LibAfl => {
                run_libafl(&mut t, driver_config(&spec), &seeds, None, &mut sink).unwrap();
            }
        }
        let f = found
            .iter()
            .find(|f| f.kind == CrashKind::SegvWrite)
            .unwrap_or_else(|| panic!("{kind:?} found no crash"))
            .to_owned();
        assert_eq!(f.minimized, InputId::of(b"BUG"));
        assert_eq!(f.tier, SubmittableClaimTier::Evidenced);
        results.push((f.kind, f.pc, f.fault_addr, f.minimized));
    }
    assert_eq!(results[0], results[1]);
}
