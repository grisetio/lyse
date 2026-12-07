# zword evaluation: Phase 1.4 adoption decision

| | |
|---|---|
| Decision | **Do not adopt `w-zword` into Zone 2A at `sai2fast/zword` commit `28de3719`.** Keep `w-kuna` (T2) and `w-ghidra` (T3). |
| Status | Decided 2026-12-07. Council vote 3-0. |
| Subject | `sai2fast/zword` `28de3719f6673b11afad25a8e797c59bdc89a2a8` |
| Baselines | `kuna` v1.1013 (`2331e627edfe3a80e27e4bb3233ca55231ed50c8`, `nix/kuna.nix`), Ghidra 12.2 (`20261016`, `nix/ghidra.nix`) |
| lyse base | `cc5df00` |
| Scope | License and supply chain, security, Zone 2A compatibility, single-core decompiler quality and cost |
| Still in use | `zword` CLI and `zword-mcp` stay paired baseline arms in the `lyse-bench` evaluation harness. |

This record explains the decision, lists the evidence it rests on, and states what a future zword commit must show before it is evaluated again (section 9). It does not change a numbered invariant.

## 1. Summary

zword is fast and lean. On one core it indexes stripped Lua 5.4.8 in 36 to 38 ms, answers a single-function request in 27 to 39 ms, and sweeps a whole binary in about 1.25 s, using under 40 MiB. kuna takes 5 to 16 times longer and 5 to 6 times more memory for the same work.

zword is not adopted, for three reasons:

1. **It is less accurate than the engine it would replace, and some of its errors are silent.** On AArch64 it inferred `void` for `parity` and `gcd`, deleted their return values, and still marked both results `complete`. It recovered 22 lines of Lua's `luaV_execute` where kuna recovered 2,685. It writes non-C syntax (`?` for unknown arity, `rax=` named arguments) that a C compiler rejects.
2. **It cannot run in Zone 2A as pinned.** It does not compile for musl. It refuses the `/dev/vdb` block device. Its mandatory on-disk store needs `rename`, `linkat`, `fchmod` and `flock`, which the `strict-rust` seccomp profile denies.
3. **Its redistribution is not settled.** Upstream's own review of the embedded prototype tables is still open, and its lockfile carries two open `serde_json` advisories.

Two T2 engines side by side were considered and rejected. `WorkerRequest::DecompileT2` routes to exactly one worker (`WorkerKind::for_request`), and the supervisor checks that every T2 answer comes from kuna. Running both would need a new wire field and a routing policy, for a fast path whose output cannot be trusted without the slow path. The decisive weakness is accuracy, not speed.

## 2. Pinned subject

| Item | Value |
|---|---|
| Commit | `28de3719f6673b11afad25a8e797c59bdc89a2a8` ("Fuzz harness: half-close only the raw transport case", 2026-12-07). The public history is one squashed commit. |
| Archive | `https://github.com/sai2fast/zword/archive/28de3719f6673b11afad25a8e797c59bdc89a2a8.tar.gz` |
| Nix hash, unpacked (`fetchzip`) | `sha256-6uxInhd2hUjSN0rW6DMjR7zUUZPDPHH5f6KHVjnwPEQ=` |
| Nix hash, flat tarball | `sha256-O0YaSVcrgvTfFirWVAkTh0wpA+uk6lZ+RClXe5rrNTQ=` |
| License | `Apache-2.0` (`Cargo.toml:13`). No `NOTICE` file. |
| `LICENSE` SHA-256 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` (11,358 bytes, Apache 2.0 with the appendix left unfilled) |
| Size | 551 `.rs` files, 606,966 lines under `src/`; 116 MB unpacked. 154 CLI subcommands; `zword-mcp` exposes 166 tools plus 3 meta tools. |
| Provenance defect | `build-commit.txt` holds `4d673c9e6231…`, a commit that is not in the public history, so a Nix build reports the wrong commit unless `ZWORD_BUILD_COMMIT` is set. The benchmark binary printed `zword 0.1.0 (commit 4d673c9e6231, aarch64-apple-darwin)`. |

## 3. Method

| Track | Work | Evidence |
|---|---|---|
| 1A | License, supply chain, `unsafe`, build, jail and CLI audit. Read-only. `cargo deny` 0.20.2 under lyse's `deny.toml`, `cargo metadata --locked`, `nix store prefetch-file`. | Sections 2, 4, 5 and 6, with upstream file and line references |
| 1B | Single-core head-to-head benchmark of zword, kuna and Ghidra on the same host. | Section 7. Scripts in `scripts/zword-bench/` (`bench_common.py`, `bench_tiny.py`, `bench_lua.py`, `bench_verify.py`, `bench_decbench.py`, `inspect_all.py`, `ghidra-scripts/BenchDecompile.java`); per-run results in `docs/benchmarks/csv/phase1-engine-*.csv`; `docs/benchmarks/reproduce.sh phase1` reruns them |
| 1C | Integration design for both outcomes (adopt or keep kuna). | Sections 9 and 10 |
| Council | Three reviewers from three model families (GPT-6.2 Astra, Claude Fable 5.2, Gemini 4 Neon) read 1A to 1C and voted. All three chose Option C: do not adopt zword at `28de3719`, keep `w-kuna` and `w-ghidra`, and benchmark the zword CLI and `zword-mcp` as paired arms. | Section 8 |

Benchmark host: Apple M4 Pro (8P + 4E cores, 24 GiB), macOS, `aarch64-darwin`. Every engine was built from source and pinned to one core:

- zword: `cargo build --release --locked`, default allocator, `--workers 1`.
- kuna: `cargo build --release --offline --locked -p kuna-cli`, `--jobs 1`. It was built with x86, AArch64 and ARM SLEIGH specs; `nix/kuna.nix` ships only x86 and AArch64.
- Ghidra: OpenJDK 25.0.3 and a native `decompile` built from the 12.2 sources, with `w-ghidra`'s `LysePreAnalysis.java` filter, `-XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:CICompilerCount=2 -Xmx2G -max-cpu 1`.
- Shared: `RAYON_NUM_THREADS=1`, `TOKIO_WORKER_THREADS=1`, `KUNA_DECODE_JOBS=1`, `OMP_NUM_THREADS=1`, `OPENBLAS_NUM_THREADS=1`.

Wall time is measured with `time.perf_counter()` around `/usr/bin/time -l`; peak RSS is macOS "maximum resident set size". Suites ran one at a time. The corpus is the pinned `.#corpus` output. `scripts/zword-bench/README.md` lists the environment variables (`ZWORD_BIN`, `KUNA_BIN`, `KUNA_SPECS`, `GHIDRA_DIR`, `JDK_HOME`, `OUT_DIR`) that point the scripts at these builds. These are native host numbers. Inside the Linux guest VM, kuna's per-request cost has been measured at about 888 ms on Lua.

## 4. License and supply chain

### 4.1 `cargo deny` under lyse's policy

Command, run on a copy outside the lyse tree (in place, cargo treats the clone as an undeclared member of the lyse workspace and stops before any check):

```
cargo deny --manifest-path /tmp/zword-audit/zword-src/Cargo.toml --config deny.toml --locked check --show-stats licenses bans sources
```

| Check | Result |
|---|---|
| bans | ok: 0 errors, 10 duplicate-version warnings (`block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `hashbrown`, `hkdf`, `hmac`, `rustc-hash`, `sha2`, `syn`). No crate is on lyse's ban list. |
| licenses | ok: 0 errors, 0 warnings, 219 notes |
| sources | ok: 0 errors. All 234 non-root crates come from crates.io; zword has no git dependency. |

Every crate's declared license resolves inside the nine licenses of INV-LIC-2. Of the 217 crates in the `x86_64-unknown-linux-musl` graph, none needs a copyleft-only, MPL, LGPL-only, CC-BY or non-OSI license. Licenses outside the nine (`BSL-1.0`, `CC0-1.0`, `MIT-0`, `Unlicense`) appear only as alternatives inside OR expressions that also offer an allowed license.

The audit recommends integrating zword, if ever, the way kuna is integrated: as a static CLI artifact built by a `nix/zword.nix` and listed in `licenses/artifacts.toml` (INV-LIC-5). Linking it as a crate into `guest/` would need about 150 new `licenses/audit.tsv` rows and would bring tokio, axum, hyper, rmcp and crypto crates into the guest lockfile.

### 4.2 Open advisories

zword's own `cargo deny check advisories` fails with two errors, both in `serde_json 1.0.154`:

| ID | Problem | Fixed in |
|---|---|---|
| RUSTSEC-2026-0649 | Deserializing `RawValue` from a `Map` skips JSON validation. | 1.0.157 |
| RUSTSEC-2026-0650 | Parsing `Value` from untrusted input can overflow the stack; the nesting limit is bypassed through `"$serde_json::private::RawValue"`. | 1.0.157 |

Upstream's `SECURITY.md:134` says a release cannot be built while any check fails, so upstream `main` cannot release as pinned. lyse's own `guest/Cargo.lock` pinned the same `serde_json 1.0.154`. It now pins 1.0.157 (section 10).

### 4.3 Redistribution of the embedded prototype tables

The binary embeds generated prototype tables (`src/decompile/protos/win32.rs` and `libc.rs`, 18,793 rows). Their sources are MinGW-w64 headers (public domain, ZPL-2.1 and MIT-style rows), Microsoft API documentation (404 rows, code MIT and prose CC-BY-4.0; upstream says only names and types were copied), musl, FreeBSD, expat, zlib and libselinux. Upstream removed its LGPL-derived rows.

**Upstream states that the redistribution determination for this data "remains open"** (`docs/release-prototype-provenance.md:93-107`, `licenses/prototypes/README.md:3-6`). lyse redistributes guest images, so it cannot ship zword until that review closes. An `[[artifact]]` entry would also have to declare `ZPL-2.1` and `LicenseRef-PublicDomain` and must not list `CC-BY-4.0`, which `scripts/license-audit.py` rejects as non-OSI.

## 5. Security

### 5.1 `unsafe`

zword sets `unsafe_code = "deny"` with module-level `allow`s, which is weaker than the `#![forbid(unsafe_code)]` every lyse worker uses. Its documented claim that `unsafe` is limited to five modules and `isolation::os_limits` is out of date: there are 27 `allow(unsafe_code)` attributes in 15 files, and four of them open whole module trees (`capsule`, `source_index`, `store/*`, `patch/*`).

| Finding | Value |
|---|---|
| Production `unsafe` sites (blocks, `unsafe extern`, `unsafe impl`), tests excluded | **147 in 15 files** |
| Sites in parsers, loaders, lifters, SSA, the decompiler or the emulator | **0** |
| What the 147 sites do | OS FFI: Windows ACLs and Job Objects (35 + part of 19), Unix `openat`/`linkat`/`fchmod` store and patch publication (31 + 13), `setrlimit`/`prctl`/`sysconf` (19), macOS ownership checks (16 + 9), `geteuid` identity checks, one `write_volatile` key wipe |
| Reachable on Linux from a CLI decompile | `geteuid` plus `renameat2` and `openat` in store and capsule publication. None takes a pointer derived from file contents. |
| `clippy::undocumented_unsafe_blocks` | not enforced; upstream notes that the FFI modules lack SAFETY comments |

The hostile-input surface is free of first-party `unsafe`. That is a real strength, and it is not the reason for this decision.

### 5.2 Limits and robustness

- Per-function decompiler caps (`src/decompile/limits.rs:7-24`): 4,096 blocks, 65,536 instructions, 131,072 effects, 1,000,000 values, expression depth 64, 4,000,000 frontier entries, 50,000,000 work steps. When a cap is hit, zword falls back to an earlier stage and records it.
- Only the MCP server isolates calls in worker processes, and it says "it is not a sandbox". **The CLI has no memory, CPU or wall-clock limit of its own.** In lyse, `lyse-jail` rlimits and the pool's wall-clock kill would have to supply them, as they do for kuna.
- Fuzz targets and hostile-input suites exist. **"No independent third-party security audit has been done"** (`SECURITY.md:128`), and the security contact is still a placeholder.
- `ZWORD_BENCH_*` store modes are compiled into release binaries and switched by environment, so a worker must clear the environment.
- MCP mode re-executes itself (`execve`) and HTTP mode opens sockets. Both are incompatible with `strict-rust` by construction. lyse could use the CLI only.

## 6. Zone 2A compatibility

| # | Blocker | Evidence | What a fix needs |
|---|---|---|---|
| B1 | **Does not compile for musl.** `fn set(resource: libc::__rlimit_resource_t, …)` names a type that libc 0.2.191 defines for glibc only; musl's `setrlimit` takes `c_int`. `isolation` is compiled unconditionally, so `--target *-linux-musl` fails with E0412. Upstream builds no musl target in CI or release. | `src/isolation/os_limits.rs:387` | A `cfg(target_env = "musl")` type alias, upstream or as a `postPatch`; then `cargo check --target {x86_64,aarch64}-unknown-linux-musl --bin zword` to confirm it is the only error |
| B2 | **Refuses `/dev/vdb`.** `validate_bounded_input` bails with "input must be a regular file". The Zone 2A sample is the read-only block device `/dev/vdb`. | `src/store.rs:424-437` (check at `:430`); `guest/crates/lyse-guest/src/config.rs` | Stage the sample to `/scratch/input/`, as `w-ghidra`'s `stage_sample()` does |
| B3 | **Two copies on `/scratch`.** Every one-call command imports (copies and hashes) its input into the content-addressed store. With B2's staged copy, the sample occupies `/scratch` twice, inside the 1 GiB tmpfs quota of INV-2A-4. There is no in-memory decompile mode. | `src/main.rs:348-349`, `docs/cli-reference.md:162-176` | A store-free decompile mode, or a sample size cap of under half the scratch quota |
| B4 | **Denied by `strict-rust`.** Store publication on every decompile uses `fs::hard_link` (`linkat`), `fs::rename` (`rename*`, 72 sites), `fs::set_permissions` (`fchmod*`, 91 sites) and `File::lock` (`flock`). `strict-rust` is an allowlist with `EPERM` as default; none of these syscalls is on it. The decompile fails at the first publish. | `src/store.rs:1051`, `:1078`, `:1197`, `:3044`; `guest/crates/lyse-jail/src/profile.rs:287-367` | A new `strict-rust-store` profile (an ADR, a change to the INV-2A-5 table and per-profile denial tests), or an upstream store-free mode |
| B5 | `diff` and `diff_binaries` need two binaries in one store, which INV-2A-1 (one sample per VM) forbids. | `DiffArgs`, `src/main.rs:4632-4660` | Not needed for T2; recorded for completeness |

zword already meets the other `strict-rust` requirements: no `execve` after start, no sockets and no `PROT_EXEC` on the CLI path, threads created only with thread clone flags, no external spec files, no SQLite, and no network access at build time.

## 7. Benchmarks

All numbers are single-core and native on the host in section 3. "c" and "p" count zword results whose provenance status is `complete` and `partial`. Each suite's per-run rows are committed: Suite 1 (`scripts/zword-bench/bench_tiny.py`) in `docs/benchmarks/csv/phase1-engine-suite1_tiny.csv`, Suite 2 (`bench_lua.py`) in `phase1-engine-suite2_lua_ondemand.csv` and `phase1-engine-suite2_lua_sweep.csv`, Suite 3 (`bench_verify.py`) in `phase1-engine-suite3_verify.csv`, and Suite 4 (`bench_decbench.py`) in `phase1-engine-suite4_decbench.csv`. Suite 4 reads the 25 sampled functions from `scripts/zword-bench/data/decbench_selected.json`; Suites 1 to 3 take ground truth from `scripts/zword-bench/data/corpus_symbols.json`.

### 7.1 Suite 1: `tiny` on six format and ISA targets

Whole-binary sweep (cold, then median and p95 after warm-up) and peak RSS:

| Target (ground-truth functions) | Engine | Recovered | Recall | Cold (ms) | Median (ms) | p95 (ms) | Peak RSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| `elf-x86_64-tiny-debug` (11) | zword | 11/11 (10c, 1p) | 100% | 151.3 | 76.2 | 79.3 | 19.1 |
| | kuna | 11/11 | 100% | 57.4 | 53.4 | 54.8 | 68.3 |
| | Ghidra | 11/11 | 100% | 5,894.5 | 5,301.3 | 5,451.8 | 447.7 |
| `elf-aarch64-tiny-debug` (11) | zword | 11/11 (10c, 1p) | 100% | 146.8 | 75.3 | 81.4 | 17.4 |
| | kuna | 11/11 | 100% | 158.6 | 53.0 | 54.1 | 65.4 |
| | Ghidra | 11/11 | 100% | 5,356.4 | 5,295.5 | 5,342.1 | 477.3 |
| `macho-x86_64-tiny-debug` (10) | zword | 11/11 (9c, 2p) | 100% | 163.7 | 81.7 | 92.4 | 18.6 |
| | kuna | 11/11 | 100% | 146.4 | 60.8 | 64.2 | 70.9 |
| | Ghidra | 11/11 | 100% | 5,501.2 | 5,562.1 | 5,647.2 | 469.8 |
| `macho-arm64-tiny-debug` (10) | zword | 11/11 (10c, 1p) | 100% | 93.7 | 83.0 | 86.2 | 17.6 |
| | kuna | 11/11 | 100% | 64.6 | 60.4 | 63.1 | 65.3 |
| | Ghidra | 11/11 | 100% | 5,442.4 | 5,240.1 | 5,274.5 | 453.1 |
| `macho-arm64e-tiny-debug` (10, PAC) | zword | 11/11 (10c, 1p) | 100% | 172.9 | 86.5 | 90.4 | 17.9 |
| | kuna | 11/11 | 100% | 138.7 | 60.2 | 61.8 | 65.5 |
| | Ghidra | 11/11 | 100% | 5,136.5 | 5,278.3 | 5,392.4 | 453.8 |
| `pe-x86_64-tiny-debug` (10) | zword | 10/10 (9c, 1p) | 100% | 109.9 | 82.8 | 87.3 | 19.2 |
| | kuna | 10/10 | 100% | 53.0 | 51.8 | 54.0 | 68.1 |
| | Ghidra | 10/10 | 100% | 8,091.6 | 7,262.4 | 7,309.5 | 979.3 |

Single function `tiny_switch` (12-case jump table), median of 5 runs after warm-up, in ms:

| Target | zword cold | zword cold `--assume-entry` | zword warm store | kuna cold CLI | Ghidra cold ready | Ghidra warm RPC |
|---|---:|---:|---:|---:|---:|---:|
| `elf-x86_64-tiny-debug` | 36.9 | 36.2 | 7.6 | 46.1 | 5,442.9 | 11.6 |
| `elf-aarch64-tiny-debug` | 36.2 | 36.9 | 9.2 | 46.8 | 4,968.5 | 11.4 |
| `macho-x86_64-tiny-debug` | 37.0 | 40.9 | 7.2 | 46.8 | 5,060.8 | 11.8 |
| `macho-arm64-tiny-debug` | 38.9 | 38.8 | 8.4 | 45.1 | 4,972.2 | 14.5 |
| `macho-arm64e-tiny-debug` | 38.3 | 38.1 | 9.0 | 45.2 | 4,707.8 | 12.6 |
| `pe-x86_64-tiny-debug` | 48.7 | 48.8 | 7.9 | 45.3 | 7,643.4 | 11.2 |

All three engines reach 100% recall and 100% decompilation success on all six targets. On these 10-function binaries kuna sweeps faster than zword, because `zword sweep-export` persists store files and TSV rows. zword uses about a quarter of kuna's memory. For the universal Mach-O container, `zword inspect` listed both slices in 16.3 ms; kuna recovered 11 functions from the arm64 slice in 80.8 to 103.8 ms.

### 7.2 Suite 2: Lua 5.4.8

Cold T0 index (functions, quick xrefs and strings):

| Target | zword `prepare --wait` cold / median (ms) | zword `--no-strings` median (ms) | zword RSS (MiB) | kuna `functions --jobs 1` cold / median (ms) | kuna RSS (MiB) | Ghidra cold ready (ms) | Ghidra RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `elf-x86_64-lua-debug` | 57.7 / 45.8 | 26.1 | 15.8 | 57.3 / 56.3 | 65.6 | 12,896.5 | 561.6 |
| `elf-x86_64-lua-stripped` | 41.0 / 38.1 | 24.9 | 14.5 | 212.4 / 210.4 | 79.2 | 13,736.5 | 547.2 |
| `elf-aarch64-lua-debug` | 108.2 / 45.1 | 26.6 | 14.7 | 234.8 / 170.8 | 83.0 | not run | not run |
| `elf-aarch64-lua-stripped` | 38.0 / 35.6 | 24.1 | 13.4 | 216.2 / 215.9 | 78.0 | 11,567.4 | 821.8 |
| `macho-arm64-lua-debug` | 100.3 / 39.6 | 25.2 | 14.9 | 284.3 / 217.3 | 81.8 | not run | not run |
| `macho-arm64-lua-stripped` | 38.1 / 35.7 | 23.8 | 13.9 | 215.1 / 216.8 | 79.1 | 81,168.0 | 2,261.9 |

Single-function latency over 25 stratified Lua functions (`lua_checkstack` … `luaV_execute`, `luaY_parser`, `main`). "kuna cold CLI" is the per-request contract of `w-kuna`:

| Target | Engine and mode | OK | Min (ms) | Median (ms) | p95 (ms) | Max (ms) | Peak RSS (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|
| `elf-x86_64-lua-stripped` | zword warm store, first decompile | 25/25 | 8.2 | 27.4 | 47.4 | 84.3 | 29.2 |
| | zword warm store, cached re-read (n=10) | 10/10 | 7.0 | 7.3 | 8.5 | 9.2 | 29.2 |
| | zword cold `--assume-entry` | 25/25 | 32.3 | 38.8 | 58.0 | 93.6 | 29.1 |
| | zword cold default (n=5) | 5/5 | 31.9 | 33.4 | 36.5 | 45.4 | 23.1 |
| | kuna cold CLI | 25/25 | 208.7 | 215.4 | 235.3 | 2,348.4 | 182.2 |
| | Ghidra warm RPC (after 13.7 s cold ready) | 25/25 | 1.1 | 6.6 | 32.1 | 47.9 | 547.2 |
| `elf-x86_64-lua-debug` | zword warm store, first decompile | 25/25 | 9.6 | 77.7 | 352.9 | 487.6 | 31.0 |
| | zword warm store, cached re-read (n=10) | 10/10 | 8.7 | 9.1 | 10.1 | 10.7 | 31.0 |
| | zword cold `--assume-entry` | 25/25 | 37.0 | 87.1 | 177.0 | 344.7 | 29.9 |
| | kuna cold CLI | 25/25 | 128.8 | 140.3 | 227.9 | 1,230.4 | 141.9 |
| | Ghidra warm RPC (after 12.9 s cold ready) | 25/25 | 2.2 | 6.8 | 21.8 | 42.5 | 561.6 |
| `elf-aarch64-lua-stripped` | zword warm store, first decompile | 25/25 | 8.0 | 31.1 | 67.7 | 102.8 | 27.9 |
| | zword warm store, cached re-read (n=10) | 10/10 | 8.2 | 8.8 | 9.6 | 9.7 | 27.9 |
| | zword cold `--assume-entry` | 25/25 | 30.4 | 38.0 | 65.8 | 91.7 | 26.8 |
| | kuna cold CLI | 25/25 | 216.6 | 226.8 | 252.8 | 927.4 | 116.8 |
| | Ghidra warm RPC (after 11.6 s cold ready) | 25/25 | 0.9 | 4.5 | 28.3 | 419.8 | 821.8 |
| `macho-arm64-lua-stripped` | zword warm store, first decompile | 25/25 | 9.0 | 26.5 | 42.2 | 83.9 | 27.1 |
| | zword warm store, cached re-read (n=10) | 10/10 | 7.1 | 8.3 | 8.6 | 9.7 | 27.1 |
| | zword cold `--assume-entry` | 25/25 | 31.5 | 37.6 | 54.3 | 93.8 | 27.0 |
| | kuna cold CLI | 25/25 | 216.2 | 223.1 | 237.1 | 265.3 | 90.3 |
| | Ghidra warm RPC (after 81.2 s cold ready) | 24/25 | 0.8 | 5.0 | 29.0 | 371.1 | 2,261.9 |

Whole-binary sweep:

| Target (ground-truth functions) | Engine | Recovered | Decompiled | zword complete / partial | Recall | Wall (ms) | vs zword | Peak RSS (MiB) |
|---|---|---:|---:|---|---:|---:|---|---:|
| `elf-x86_64-lua-stripped` (649) | zword | 741 | 741 | 629 / 112 (15.1% partial) | 100.0% | 1,280 | 1.0x | 38.6 |
| | kuna | 740 | 740 | | 100.0% | 6,129 | 4.8x slower | 242.0 |
| | Ghidra | 696 | 696 | | 79.0% | 17,290 | 13.5x slower | 538.3 |
| `elf-x86_64-lua-debug` (649) | zword | 741 | 741 | 633 / 108 (14.6% partial) | 100.0% | 1,159 | 1.0x | 39.3 |
| | kuna | 740 | 740 | | 100.0% | 63,518 | 54.8x slower | 211.9 |
| | Ghidra | 832 | 832 | | 100.0% | 17,359 | 15.0x slower | 564.8 |
| `elf-aarch64-lua-stripped` (648) | zword | 734 | 734 | 611 / 123 (16.8% partial) | 99.85% | 1,221 | 1.0x | 36.3 |
| | kuna | 737 | 737 | | 99.85% | 7,162 | 5.9x slower | 205.7 |
| | Ghidra | 798 | 798 | | 95.37% | 15,380 | 12.6x slower | 823.2 |
| `macho-arm64-lua-stripped` (643) | zword | 729 | 729 | 605 / 124 (17.0% partial) | 100.0% | 1,268 | 1.0x | 36.3 |
| | kuna | 752 | 752 | | 100.0% | 20,068 | 15.8x slower | 192.8 |
| | Ghidra | 730 | 729 (1 failed) | | 100.0% | 116,199 | 91.6x slower | 2,227.7 |

**`luaV_execute`** (`elf-x86_64-lua-stripped` at `0x3e5c0`, 15,616 bytes, the Lua VM dispatch loop):

| Engine | Output | Time | Status |
|---|---|---|---|
| kuna | **2,685 lines** (116,178 chars), 0 `goto` | 2,348 ms | complete |
| zword | **22 lines** (871 chars); stops after the prologue, computed jump table not resolved | 27.4 ms (warm) | `partial`, `ir_status: partial` |
| Ghidra | 20 lines (480 chars) on x86-64; 419.8 ms on AArch64; 30-second decompiler timeout (30,150 ms) on `macho-arm64-lua-stripped` | 14.3 ms | |

### 7.3 Suite 3: `verify` functional re-execution

The 9 pure `uint64_t` functions of `tests/corpus/src/verify/sources.json` were decompiled from `elf-x86_64-verify` and `elf-aarch64-verify` (18 per engine). Each output was compiled with `clang -std=gnu11 -O1` and a minimal typedef header, then run against the reference `verify.c` on 1,000 deterministic edge-case and SplitMix64 inputs.

| Target (9 functions) | Engine | Decompiled | Compiled | Passed 1,000/1,000 | Passed with zword rotate macros |
|---|---|---:|---:|---:|---:|
| `elf-x86_64-verify` | zword | 9/9 | 7/9 | 7/9 | 8/9 |
| | kuna | 9/9 | 9/9 | 8/9 | 8/9 |
| | Ghidra | 9/9 | 9/9 | 9/9 | 9/9 |
| `elf-aarch64-verify` | zword | 9/9 | 6/9 | 6/9 | 7/9 |
| | kuna | 9/9 | 9/9 | 8/9 | 8/9 |
| | Ghidra | 9/9 | 9/9 | 9/9 | 9/9 |
| **All 18** | zword | 18/18 | 13/18 (72.2%) | **13/18 (72.2%)** | 15/18 (83.3%) |
| | kuna | 18/18 | 18/18 (100%) | **16/18 (88.9%)** | 16/18 (88.9%) |
| | Ghidra | 18/18 | 18/18 (100%) | **18/18 (100%)** | 18/18 (100%) |

Every failure, with its cause:

| ISA | Function | Engine | Outcome | Cause |
|---|---|---|---|---|
| x86-64, AArch64 | `rotl13` | zword | link error; passes with a 2-line shim | Emits `__rotate_left64(rdi, 0xd)` and `__rotate_right64(x0, 0x33)`. Correct, but not C. |
| x86-64 | `gcd` | zword | compile error | Emits `__x86_divide_bits64(rax=v1, rcx=v2, rdx=0).rdx`, named-argument syntax that is not C. |
| **AArch64** | **`parity`** | zword | **wrong code, marked `complete`** | Inferred `void parity(uint64_t x0)`, removed the `p ^= a & 1` accumulator and the return value. What remains is `while (true) { if (v1 <= 1) break; v1 = v1 >> 1; }`. |
| **AArch64** | **`gcd`** | zword | **wrong code, marked `complete`**, plus non-C syntax | Inferred `void gcd(uint64_t x0, uint64_t x1)`, dropped `return v2;`, and emitted `__aarch64_divide_bits64(x0=v2, x1=v1).x9`. |
| x86-64, AArch64 | `const_table` | kuna | wrong output on 66 of 1,000 inputs | Emits `*(unsigned long *)&verify_const_table[(a & 0xf) * 8]` on a `uint64_t[16]`, which scales the index by 8 twice. zword (`(uint64_t)&verify_const_table + idx * 8`) and Ghidra (`verify_const_table[a & 0xf]`) pass. |

The two AArch64 defects carry the most weight in this decision. zword's `partial` flag is honest on `luaV_execute`, but it was not raised here: both functions came back `complete` with their semantics removed. An agent reading that output would draw wrong conclusions with no signal to doubt them. kuna's `const_table` defect is a real kuna bug too; it is tracked separately and keeps the claim pipeline's `w-verify` check essential.

### 7.4 Suite 4: DecBench sample-set, 25 functions

Selected from the frozen `noelo-lab/decbench-dataset` sample-set (250 functions in 223 stripped binaries), benign open-source functions only, static analysis only, no `theZoo` binary.

20 stripped `ELF64-x86-64` functions (7 at `O0`, 7 at `O2-noinline`, 6 at `O2`), cold:

| Metric | zword | zword `--assume-entry` | kuna cold CLI | Ghidra 12.2 (cold; warm per function) |
|---|---:|---:|---:|---:|
| Decompiled | 20/20 (18c, 2p) | 20/20 (18c, 2p) | 20/20 | 20/20 |
| Median wall (ms) | 38.7 | 33.9 | 121.8 | 7,384.4 (warm 15.2) |
| p95 / max wall (ms) | 51.9 / 69.3 | 47.7 / 61.7 | 235.9 / 330.4 | 14,662.1 / 17,527.4 (warm p95 54.2) |
| Peak RSS median / max (MiB) | 21.2 / 23.6 | 21.3 / 23.7 | 75.3 / 113.7 | 484.0 / 605.2 |
| `clang -fsyntax-only` pass, minimal typedefs | 6/20 | 6/20 | 6/20 | 6/20 |
| Undeclared extern symbol or libc type errors | 12/20 | 12/20 | 14/20 | 13/20 |
| **Non-C syntax or type errors** | **2/20** (`?` for unknown arity: `is_json_context(?)`, `sub_d7e0(?)`) | 2/20 | **0/20** | 1/20 (`undefined8` member access) |
| Total lines (median) | 1,356 (32.0) | 1,356 (32.0) | 1,225 (28.5) | 1,421 (36.5) |
| `goto` / labels | 25 / 13 | 25 / 13 | 26 / 21 | 40 / 32 |
| `unknown` / `undefined*` tokens | 0 | 0 | 0 | 165 |
| `DAT_` names | 0 | 0 | 0 | 109 |
| `unaff_` / `in_` / `CONCAT` / `SUB` | 0 | 0 | 2 | 32 |

By optimization level:

| Level (n) | Engine | OK | Partial | Lines | `goto` | `unknown`/`undefined` | `DAT_` | `unaff_`/`in_` |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `O0` (7) | zword | 7/7 | 1 | 174 | 0 | 0 | 0 | 0 |
| | kuna | 7/7 | 0 | 136 | 0 | 0 | 0 | 0 |
| | Ghidra | 7/7 | 0 | 173 | 0 | 22 | 19 | 3 |
| `O2-noinline` (7) | zword | 7/7 | 1 | 675 | 13 | 0 | 0 | 0 |
| | kuna | 7/7 | 0 | 658 | 14 | 0 | 0 | 1 |
| | Ghidra | 7/7 | 0 | 734 | 20 | 111 | 55 | 9 |
| `O2` (6) | zword | 6/6 | 0 | 507 | 12 | 0 | 0 | 0 |
| | kuna | 6/6 | 0 | 431 | 12 | 0 | 0 | 1 |
| | Ghidra | 6/6 | 0 | 514 | 20 | 32 | 35 | 20 |

5 stripped `ELF32-ARM` Cortex-M firmware functions (3 at `O0`, 2 at `O2`):

| Metric | zword | zword `--assume-entry` | kuna (ARM specs) | Ghidra 12.2 |
|---|---:|---:|---:|---:|
| Decompiled | **0/5** ("has no verified ARM32 code mode") | **0/5** | 5/5 | 5/5 |
| Median wall (ms) | 74.3 (error exit) | 24.1 (error exit) | 460.5 | 14,609.0 (warm 11.1) |
| Peak RSS median / max (MiB) | 11.4 / 15.7 | 9.6 / 9.7 | 80.7 / 139.7 | 489.6 / 547.1 |
| `clang -fsyntax-only` pass | 0/5 | 0/5 | 2/5 | 4/5 |
| Lines / `goto` | none | none | 53 / 0 | 76 / 0 |

The kuna ARM32 result needs ARM SLEIGH specs, which `nix/kuna.nix` does not build today. zword fails even when given the Thumb bit, because stripped Cortex-M ELF files carry no `$t`/`$a` mapping symbols.

For context, the upstream DecBench scoreboard over 95,421 functions ranks kuna first overall (41.06% union perfect, first on GED at 39.05%, second on byte match at 5.82%), ahead of IDA (40.21%), angr (39.58%), Binary Ninja (32.64%) and Ghidra (32.26%). zword is not on that scoreboard.

### 7.5 Head to head

| Dimension | zword `28de3719` | kuna 1.1013 (`w-kuna`) | Ghidra 12.2 (`w-ghidra`) | Better |
|---|---|---|---|---|
| Cold T0 index, stripped Lua | 35.6 to 38.1 ms, 13 to 15 MiB | 210 to 217 ms, 78 to 79 MiB | 11.6 to 81.2 s, 547 to 2,262 MiB | zword |
| One function, stripped Lua | 26.5 to 31.1 ms warm; 37.6 to 38.8 ms cold; 7.3 to 8.8 ms cached | 215 to 227 ms cold CLI | 4.5 to 6.6 ms warm RPC after 11.6 to 81.2 s start | zword |
| Whole-binary sweep, stripped Lua | 1.22 to 1.28 s, 36 to 39 MiB, 99.85 to 100% recall | 6.13 to 20.07 s, 193 to 242 MiB, 99.85 to 100% | 15.38 to 116.20 s, 538 to 2,228 MiB, 79 to 100% | zword |
| `tiny`, 6 targets | 100% | 100% | 100% | tie |
| Stripped ARM32 Cortex-M | 0/5 | 5/5 with ARM specs | 5/5 | kuna, Ghidra |
| Jump table (`luaV_execute`) | 22 lines, `partial` | 2,685 lines, complete | 20 lines, or a 30 s timeout | kuna |
| `verify` re-execution | 13/18; 15/18 with shims; **2 silent wrong results** | 16/18 (`const_table` stride bug) | 18/18 | Ghidra, then kuna |
| Valid C on DecBench x86-64 | 2/20 non-C | 0/20 non-C | 1/20 non-C, noisiest output | kuna |
| Uncertainty reporting | `complete`/`partial` plus confidence | warnings only | comment diagnostics | zword |

## 8. Decision

**Do not adopt `w-zword` into Zone 2A at `28de3719`. Keep `w-kuna` as T2 and `w-ghidra` as T3.**

1. **Accuracy.** T2 output feeds claims that `w-verify` later checks, and agents read it directly. A T2 engine whose `complete` results can silently drop a function's return value (AArch64 `parity`, `gcd`) is worse than a slower one. zword reached 13/18 on `verify` against kuna's 16/18, recovered 22 of `luaV_execute`'s 2,685 lines, decoded 0 of 5 stripped ARM32 functions, and wrote non-C syntax on 2 of 20 DecBench functions against kuna's 0.
2. **Zone 2A cannot run it as pinned.** B1 (musl), B2 (`/dev/vdb`), B3 (two copies on `/scratch`) and B4 (`strict-rust` denies its store syscalls) each block it. B4 can be fixed only by weakening the seccomp profile under an ADR or by an upstream store-free mode.
3. **It cannot be redistributed yet.** Upstream's prototype-table review is open (section 4.3), and the pinned lockfile fails its own advisory gate (section 4.2).
4. **Speed alone does not pay for a second engine.** A "fast T2 with escalation to kuna" design needs a new wire field and a routing policy. It would also still need kuna for every result it cannot trust, and it cannot detect the silent `void` errors that matter most. The per-request cost that made kuna look slow is partly lyse's own: `lyse-guest` restarted `w-kuna` and re-hashed the sample on every T2 request. Section 10 fixes that.

The Track 1B benchmark report recommended adopting zword as a fast T2 tier beside kuna. The council read the same data and gave more weight to the silent accuracy failures and the Zone 2A blockers than to the latency gain.

## 9. Re-entry criteria

A later zword commit is evaluated again only when **all** of the following hold. Each item names the measurement that decides it.

| # | Criterion | Measured by |
|---|---|---|
| R1 | `cargo check --locked --target x86_64-unknown-linux-musl --bin zword` and the `aarch64-unknown-linux-musl` equivalent succeed on the unpatched upstream tree. | Build on a copy outside the lyse tree |
| R2 | One decompile runs under the unmodified `strict-rust` profile with no `EPERM`, reading a staged or read-only input, writing only under `/scratch`, and using at most 1 GiB of scratch including the staged sample, for every corpus sample. A `strict-rust-store` profile is an acceptable alternative only with an accepted ADR and per-profile denial tests. | `lyse-jail --profile strict-rust` run plus `strace -f` on Linux; peak scratch bytes |
| R3 | `cargo deny check advisories` passes on the pinned upstream lockfile (`serde_json >= 1.0.157`), and lyse-policy `cargo deny check licenses bans sources` still reports 0 errors. | `cargo deny` |
| R4 | Upstream has closed its redistribution review of the prototype tables with a written determination, and the resulting `licenses/artifacts.toml` entry passes `just license-audit`. | `docs/release-prototype-provenance.md`; `just license-audit` |
| R5 | `verify` suite: 18/18 compile and pass 1,000/1,000 with the same minimal header kuna gets (no rotate or division shims), and **0 results marked `complete` that fail re-execution** on any target. | `scripts/zword-bench/bench_verify.py`; baseline in `docs/benchmarks/csv/phase1-engine-suite3_verify.csv` |
| R6 | `luaV_execute` on `elf-x86_64-lua-stripped`: `status` is `complete` and the output is at least 50% of kuna's line count. The share of `partial` results in the stripped Lua sweeps is at most 5% on every target. | `scripts/zword-bench/bench_lua.py` and `inspect_all.py` (`luaV_execute`); baseline in `docs/benchmarks/csv/phase1-engine-suite2_lua_{ondemand,sweep}.csv` |
| R7 | DecBench x86-64 slice: 0/20 non-C constructs (`?` arity, named-argument intrinsics). ARM32 Cortex-M slice: at least 5/5, or ARM32 is declared unsupported in the capability matrix and routed elsewhere. | `scripts/zword-bench/bench_decbench.py`; baseline in `docs/benchmarks/csv/phase1-engine-suite4_decbench.csv` |
| R8 | A `w-zword` translator to the closed Token IR passes the INV-RED-7 marker leak suite (`lyse-bench leak`), never forwards stderr or `message` text, and rejects unknown token kinds. | `just leak` |
| R9 | Inside the guest, T2 p50 is at most 100 ms on every `decomp-fast` matrix key, with the kill gate at 1,000 ms. | `just corpus` (`gate_t2`) |
| R10 | `SECURITY.md`'s `unsafe` inventory matches the code (15 files at `28de3719`), and the CLI path has a documented resource bound or relies on `lyse-jail` rlimits that are tested. | Source audit |

If R1 to R10 hold, the integration plan in Track 1C applies: supersede kuna by renaming `guest/crates/w-kuna` to `guest/crates/w-zword` with `git mv`, so the redacting lexer and its tests keep their history, and record the switch in an ADR.

## 10. Changes made with this decision

| Change | Where | Why |
|---|---|---|
| `w-kuna` stays resident per Zone 2A VM: `lyse-guest` starts it on the first `DecompileT2`, reuses it over its framed stdin/stdout loop, replaces it after any exit, signal, timeout, malformed or mismatched response, and shuts it down when the supervisor ends (stdin closed, 2 s grace, then the whole process group is killed). Every other worker stays one process per request; `w-verify` must (INV-2B-1). | `guest/crates/lyse-guest/src/resident.rs`, `supervisor.rs`, `config.rs` (`WorkerKind::is_resident`) | Before, each T2 request started a new `w-kuna`, which re-hashed the whole `/dev/vdb` sample and rebuilt its handle index, although INV-2A-1 guarantees one immutable sample per VM. |
| `serde_json` 1.0.154 → 1.0.157 in `guest/Cargo.lock`, and its `licenses/audit.tsv` row. The root `Cargo.lock` has no `serde_json`. | `guest/Cargo.lock`, `licenses/audit.tsv` | RUSTSEC-2026-0649 and RUSTSEC-2026-0650 |
| `lyse-trustd` refuses a `--trust-uid` that is not its effective UID. | `crates/lyse-trust/src/engine.rs` (`check_trust_uid`), `src/bin/lyse-trustd.rs` | A wrong value could fake the UID separation INV-TIER-3 depends on. |
| Test-only `LocalProcessZone2BRunner`, `--zone2b local-process` and `--allow-single-uid-for-test`, compiled only into tests, debug builds and the `local-verify-test` feature; release builds refuse the flags. Its attestations are always `process-jailed-degraded`. | `crates/lyse-trust/src/spawner.rs`, `engine.rs`, `Cargo.toml` | Lets the rootless evaluation stack run live `lyse check` for the paired benchmark arms. |
| `zword` CLI and `zword-mcp` remain paired baseline arms in the `lyse-bench` evaluation harness. | `crates/lyse-bench/` (separate track) | They keep measuring zword's progress against the criteria above. |
