# Phase 1 single-core engine benchmark (zword vs kuna vs ghidra)

These scripts produced the Phase 1 evidence behind `docs/zword-evaluation.md`
(Council 3-0 Option C and re-entry criteria R1 to R10). Their CSV output is
committed as `docs/benchmarks/csv/phase1-engine-*.csv`.

| Script | Output (under `$OUT_DIR`) | Published CSV |
| :--- | :--- | :--- |
| `bench_tiny.py` | `suite1_tiny.{json,csv}` | `phase1-engine-suite1_tiny.csv` |
| `bench_lua.py` | `suite2_lua.json`, `suite2_lua_{ondemand,sweep}.csv` | `phase1-engine-suite2_lua_{ondemand,sweep}.csv` |
| `bench_verify.py` | `suite3_verify{,_code}.json`, `suite3_verify.csv` | `phase1-engine-suite3_verify.csv` |
| `bench_decbench.py` | `suite4_decbench{,_code}.json`, `suite4_decbench.csv` | `phase1-engine-suite4_decbench.csv` |
| `inspect_all.py` | stdout only (reads the suite JSON above) | none |

`bench_common.py` holds the shared timing (`/usr/bin/time -l`), the single-core
environment, and the Ghidra headless runner. `ghidra-scripts/BenchDecompile.java`
is the Ghidra post-script. The pre-script is w-ghidra's own
`guest/crates/w-ghidra/java/LysePreAnalysis.java`, so both engines analyze with
the same filter. `data/corpus_symbols.json` (ground-truth symbols of the pinned
`.#corpus`) and `data/decbench_selected.json` (the 25 sampled DecBench
functions) are the fixed inputs.

## Configuration

Every path comes from the environment:

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `LYSE_REPO` | two directories above this one | Repository root |
| `OUT_DIR` | `$LYSE_REPO/target/zword-bench` | Results and Ghidra scratch files |
| `LYSE_EVAL_CORPUS_DIR` | `bin/` of `nix build .#corpus` | Corpus binaries |
| `ZWORD_BIN` | `zword` on `PATH` | zword release binary |
| `KUNA_BIN` | `kuna` on `PATH` | kuna release binary |
| `KUNA_SPECS` | unset | Compiled SLEIGH specs for kuna (x86, AARCH64, ARM) |
| `GHIDRA_DIR` | none, required for Ghidra rows | Ghidra 12.2 install root (holds `Ghidra/`) |
| `JDK_HOME` or `JAVA_HOME` | none, required for Ghidra rows | JDK 25 home |
| `DECBENCH_KIT` | `$LYSE_EVAL_EXT_DIR/decbench-evalkit-sample-set` | DecBench evalkit (from `scripts/eval-benchmarks/prepare-external.py`) |

Pins used for the published numbers:

- zword `sai2fast/zword@28de3719f6673b11afad25a8e797c59bdc89a2a8`, `cargo build --release --locked`.
- kuna `Noelo-Lab/kuna@2331e627edfe3a80e27e4bb3233ca55231ed50c8` (v1.1013),
  `cargo build --release --offline --locked -p kuna-cli`, with SLEIGH specs
  compiled for `x86`, `AARCH64`, and `ARM`. `nix/kuna.nix` ships only `x86`
  and `AARCH64`, so the DecBench ARM32 rows need `KUNA_SPECS`.
- Ghidra 12.2 (`20261016`) on Zulu OpenJDK 25.0.3, with the native
  `decompile` built from the 12.2 C++ source.

## Running

Run the suites one at a time on an idle host. They pin every engine to one
core and measure peak RSS with `/usr/bin/time -l` (macOS):

```sh
export ZWORD_BIN=... KUNA_BIN=... KUNA_SPECS=... GHIDRA_DIR=... JDK_HOME=...
export DECBENCH_KIT=...   # or LYSE_EVAL_EXT_DIR=...
cd scripts/zword-bench
python3 bench_tiny.py
python3 bench_lua.py
python3 bench_verify.py
python3 bench_decbench.py
python3 inspect_all.py
```

`docs/benchmarks/reproduce.sh phase1` runs the four suites with the same
environment.
