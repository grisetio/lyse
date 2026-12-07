# `engines/libafl`: coverage-guided fuzzing engine for lyse

`w-libafl` fuzzes one function of a sample under
[`icicle-vm`](https://github.com/icicle-emu/icicle-emu) and reports unique
crashes as closed, `Evidenced`-capped findings. It is the Wave 2 fuzzing
engine of `docs/ARCHITECTURE.md` §9.4, built on
[LibAFL](https://github.com/AFLplusplus/LibAFL) `0.16.1` (MIT OR Apache-2.0)
with a custom Icicle executor (`docs/SOTA-STACK.md`).

Target code never runs natively: icicle interprets it (`enable_jit = false`),
the same mode `guest/crates/w-verify` uses.

## Protocol

`w-libafl` reads closed `FuzzRequest` frames on stdin and writes closed
`FuzzResponse` frames on stdout. `lyse-proto` has no fuzzing messages yet, so
the message set and its strict codec live in `src/wire.rs`. They reuse only
`lyse-proto` value types: `SliceSha256`, `Sha256`, `TypedError`, and
`SubmittableClaimTier`.

| Request | Responses, in order |
|---|---|
| `Campaign { slice_sha256, entry_va, seed, loop_kind, max_execs, max_secs, max_input_len, max_insns_per_exec, max_findings, progress_every, seeds }` | zero or more `Finding` and `Progress`, then exactly one `Done(stats)` or `Error(TypedError)` |

A `Finding` holds numbers and content addresses only:

| Field | Meaning |
|---|---|
| `entry_va` | the fuzzed function |
| `kind` | closed `CrashKind`: `segv_read`, `segv_write`, `segv_exec`, `unmapped_fetch`, `illegal_insn`, `div_by_zero`, `breakpoint`, `stack_overflow`, `timeout`, `abort`, `other` |
| `pc`, `fault_addr` | fault location |
| `input`, `minimized` | `InputId { sha256, len }` of the first crashing input and of its ddmin-minimized form |
| `edges_hit`, `execs_to_find` | coverage of the crashing run, executions before it |
| `tier` | `Evidenced` when the minimized input replays to the same `(kind, pc)`, else `Guess` |

`tier` is a `SubmittableClaimTier`, which cannot represent `Verified` or
`Human`; the decoder rejects those bytes (INV-AUTH-1).

The codec rejects unknown tags, out-of-range enum values and limits, lengths
above `MAX_MSG_LEN` (64 KiB), and trailing bytes. A malformed but well-framed
request gets `E_INVALID_REQUEST` and the stream continues. An oversized length
prefix gets `E_SIZE_LIMIT_EXCEEDED` and the worker exits, because framing is
lost. Error details are the numeric constants in `lyse_engine_libafl::detail`.

### No input bytes on the wire (INV-RED-1 to INV-RED-7)

Fuzz inputs can mirror target data (magic strings, embedded paths), so they
never cross the wire. The `--corpus` directory is a content-addressed store:
each file is named by the lowercase hex SHA-256 of its bytes. Seeds are named
in the request by `InputId` and loaded from the store; a missing or corrupt
seed is counted in `seeds_rejected`, never echoed. Crash inputs and their
minimized forms are written back to the store. lyse reads them only through an
explicit, framed dereference.

`tests/leak.rs` plants a unique marker in seeds (UTF-8 and UTF-16LE), in the
target's memory, in every crash input, in a corrupt store file, in malformed
frames, and in the sample bytes. It then checks every response frame, the
`Debug` form of every finding and stats record, and the binary's stdout and
stderr.

## Layout

| File | Content |
|---|---|
| `src/wire.rs` | Closed messages and strict codec |
| `src/executor.rs` | `Target` trait, AFL-style edge `Coverage`, xoshiro256** PRNG, havoc mutator, bucketed novelty, `CrashCollector`, and the deterministic `Driver` |
| `src/corpus.rs` | In-memory deduplicated `Corpus`, `DiskStore` (SHA-256 names, verified on read), ddmin `minimize` |
| `src/icicle.rs` | `IcicleTarget` (feature `libafl-fuzz`) |
| `src/fuzz.rs` | LibAFL 0.16.1 loop (feature `libafl-fuzz`) |
| `src/lib.rs` | `Service`, frame reader, `serve` |
| `src/main.rs` | `w-libafl` CLI |

### Two loops, one findings contract

- `loop_kind = Driver`: a pure-Rust, seeded, coverage-guided havoc fuzzer. The
  same seed and target give the same findings and stats. It runs with
  in-process targets in the default build.
- `loop_kind = LibAfl`: `StdFuzzer` with a `QueueScheduler`,
  `MaxMapFeedback` over a `StdMapObserver` edge map, a
  `CrashFeedback || TimeoutFeedback` objective, and a
  `StdMutationalStage(HavocScheduledMutator(havoc_mutations()))`. A custom
  `Executor` wraps the same `Target`.

Both loops send crashes through the same `CrashCollector`: dedup by
`(kind, pc)`, ddmin minimization (at most 2048 oracle runs), one replay to
set the tier, and store writes. `tests/protocol.rs` and `tests/icicle.rs`
check that both loops report the same `(kind, pc, minimized, tier)`.

### Icicle harness ABI

Modelled on `LLVMFuzzerTestOneInput(data, size)`:

- Loadable segments of the ELF, Mach-O, or PE sample are mapped with their
  own permissions (`object` 0.41). `entry_va` must be in an executable one.
- The input is written at the end of a read-write region followed by an
  unmapped guard page, so over-reads fault.
- Argument 0 is the input pointer and argument 1 its length, per SysV AMD64,
  Microsoft x64 (PE), or AAPCS64. The return address is a sentinel page with
  a breakpoint.
- A block hook records each block entry into the edge map.
- `max_insns_per_exec` bounds each run; hitting it is a `timeout` finding.
  Faults in the 64 KiB below the stack are `stack_overflow`.

## Build and test (default, no LibAFL)

The default build links neither LibAFL nor icicle. It speaks the full
protocol and answers every campaign with `E_TIER_UNAVAILABLE` (detail `1`,
`BACKEND_NOT_BUILT`; detail `10`, `LOOP_NOT_BUILT`, for `loop_kind = LibAfl`).
Unit, protocol, and leak tests run against in-process targets:

```sh
cd engines/libafl
CARGO_TARGET_DIR=../../target/engines cargo test
CARGO_TARGET_DIR=../../target/engines cargo clippy --all-targets -- -D warnings
```

## Build with LibAFL and icicle (`libafl-fuzz` feature)

Pure Rust. Needs Rust 1.93.1 or newer (LibAFL's MSRV) and network access for
the first fetch of LibAFL and the pinned icicle-emu revision
`ee87d6c09ea525b8fb3a18d1524dc0604bbe243a` (the same pin as
`guest/crates/w-verify`).

```sh
cd engines/libafl
CARGO_TARGET_DIR=../../target/engines cargo build --release --features libafl-fuzz
CARGO_TARGET_DIR=../../target/engines cargo test --features libafl-fuzz
```

At run time icicle needs the Ghidra SLEIGH language sources (`x86` and
`AARCH64`). `nix/images.nix` copies them from the nixpkgs Ghidra source into
`ghidra-sleigh-specs`; the source itself works too, as does any Ghidra
checkout:

```sh
SLEIGH="$(nix build --no-link --print-out-paths nixpkgs#ghidra.src)/Ghidra/Processors"
# or: SLEIGH="$GHIDRA_SRC/Ghidra/Processors"
```

### Live icicle smoke test

`tests/icicle.rs` skips unless both variables are set:

```sh
cat > /path/to/fixture/t.c <<'C'
void fuzz(const unsigned char *d, unsigned long n) {
    if (n >= 3 && d[0] == 'B' && d[1] == 'U' && d[2] == 'G') *(volatile int *)0x10 = 1;
}
C
clang --target=x86_64-unknown-linux-gnu -O1 -ffreestanding -nostdlib -fno-pic \
      -fno-stack-protector -c t.c -o t.o
ld.lld -e fuzz -static t.o -o t.elf

LYSE_SLEIGH_DIR="$SLEIGH" LYSE_ICICLE_FIXTURE=/path/to/fixture/t.elf \
  CARGO_TARGET_DIR=../../target/engines cargo test --features libafl-fuzz --test icicle
```

## Run

```sh
../../target/engines/release/w-libafl \
    --sample /path/to/sample --corpus /path/to/corpus-dir \
    --sleigh "$SLEIGH" [--slice <64-hex slice_sha256>]
```

`--sleigh` defaults to `$GHIDRA_SRC/Ghidra/Processors`. `lysed` (or a Zone 3
runner) spawns `w-libafl` and talks to it over stdin and stdout.

## Known gaps

- `lyse-proto` has no fuzzing message types and keeps its `Encoder`/`Decoder`
  primitives private, so this crate carries its own closed codec
  (`src/wire.rs`). Moving `FuzzRequest`/`FuzzResponse`/`Finding` into
  `lyse-proto` would let the host decode them with its shared, fuzzed decoder.
- No claim kind in `lyse-proto` describes a dynamic crash yet; findings carry a
  `SubmittableClaimTier` but are not `ClaimValue`s.
- The harness passes `(ptr, len)` only. Functions with other signatures need a
  caller-provided harness entry, and calls out of the function run unstubbed
  (an unmapped call target is an `unmapped_fetch` finding).
- The target factory reloads the sample and recompiles SLEIGH for every
  campaign; there is no cross-campaign cache.
