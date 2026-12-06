# Clean-Room Provenance: `w-verify` (Component #1)

Per `docs/ARCHITECTURE.md` §8.3, the `icicle-vm` segment loader, ABI setup, and
stub harness in `guest/crates/w-verify` is Clean-room component #1. No code was
copied from GPL or source-available emulators, loaders, or binary-analysis
frameworks.

## Public Specifications and Crate APIs Referenced

1. **System V Application Binary Interface, AMD64 Architecture Processor Supplement**
   - §3.2.2 (Stack frame layout: 16-byte stack alignment before `call`, `RSP % 16 == 8`
     at function entry, return address at `[RSP]`).
   - §3.2.3 (Integer/pointer parameter passing in `RDI`, `RSI`, `RDX`, `RCX`, `R8`,
     `R9`, stack overflow arguments, integer return in `RAX`).
2. **Procedure Call Standard for the Arm 64-bit Architecture (AAPCS64)**
   - §6.2.2 (16-byte stack pointer `SP` alignment).
   - §6.4.2 / §6.8 (Integer/pointer parameter passing in `x0`–`x7`, stack overflow
     arguments, return address in `x30` / `LR`, integer return in `x0`).
3. **Microsoft x64 Calling Convention (Microsoft Learn public documentation)**
   - Integer/pointer parameter passing in `RCX`, `RDX`, `R8`, `R9`, 32-byte home/shadow
     space above `[RSP]`, integer return in `RAX`, LLP64 data model (`long` is 32-bit,
     pointers are 64-bit).
4. **Executable and Linkable Format (ELF) gABI, x86-64 psABI, and ELF for the Arm 64-bit Architecture (AAELF64)**
   - Program header permission flags (`PF_R`, `PF_W`, `PF_X`) and standard static
     relocation types (`R_X86_64_PC32`, `R_X86_64_PLT32`, `R_X86_64_64`,
     `R_X86_64_32`, `R_X86_64_32S`, `R_X86_64_GOTPCREL*`, `R_AARCH64_CALL26`,
     `R_AARCH64_JUMP26`, `R_AARCH64_ADR_PREL_PG_HI21`, `R_AARCH64_ADD_ABS_LO12_NC`,
     `R_AARCH64_LDST*_ABS_LO12_NC`, `R_AARCH64_ABS64`).
5. **Apple Mach-O File Format and Universal Binary ABI**
   - Fat headers (`MachOFatFile32` / `MachOFatFile64`), `cputype` / `cpusubtype`
     (including `CPU_SUBTYPE_ARM64E`), `VM_PROT_*` segment protections, section
     instruction attributes (`S_ATTR_PURE_INSTRUCTIONS`, `S_ATTR_SOME_INSTRUCTIONS`),
     leading-underscore C symbol prefix, and x86-64 / ARM64 Mach-O relocations.
6. **Microsoft PE/COFF Format Specification**
   - Section characteristics (`IMAGE_SCN_MEM_READ`, `IMAGE_SCN_MEM_WRITE`,
     `IMAGE_SCN_MEM_EXECUTE`) and AMD64 COFF relocations (`IMAGE_REL_AMD64_REL32`,
     `IMAGE_REL_AMD64_ADDR64`, `IMAGE_REL_AMD64_ADDR32`).
7. **Public Rust Crate APIs**
   - `icicle-vm` (`https://github.com/icicle-emu/icicle-emu`, rev
     `ee87d6c09ea525b8fb3a18d1524dc0604bbe243a`, dual-licensed MIT OR Apache-2.0):
     `build_with_path`, `Vm::step`, `Vm::snapshot`, `Vm::restore`, `Vm::add_injector`,
     `Vm::hook_many_addresses`, `Vm::add_breakpoint`, `Environment`, `CodeInjector`,
     `Mmu::map_memory_len`, `Mmu::write_bytes`, `Mmu::read_bytes`, `Mmu::modified`.
   - `pcode` (same pinned `icicle-emu` revision): `pcode::Op` classification for
     floating-point defense-in-depth checks.
   - `object` 0.41 (MIT OR Apache-2.0): `File`, `MachOFatFile32`, `MachOFatFile64`,
     `ObjectSegment`, `ObjectSection`, `ObjectSymbol`, `Relocation`.
   - `proptest` 1.12 (MIT OR Apache-2.0): `TestRunner`, `TestRng::from_seed(RngAlgorithm::ChaCha, &seed)`,
     `Strategy`, `ValueTree`.
   - `lyse-proto`, `lyse-disasm`, `lyse-jail` (workspace crates, FSL-1.1-ALv2).

## Architectural Notes

### 1. Virtual Memory Layout (INV-2B-5, INV-2B-6)

Both emulator processes share a deterministic virtual address layout:

| Range | `target-emu` | `candidate-emu` |
|---|---|---|
| Target executable segments | Mapped `R \| X` | **Unmapped (INV-2B-6)** |
| Target non-executable data segments (`.rodata`, `.data`, `.bss`) | Mapped `R` or `R \| W` | Mapped `R` or `R \| W` at identical VAs |
| `0x0000_5000_0000_0000+` | Unmapped | Relocated candidate `.o` sections (`R\|X`, `R`, `R\|W`) |
| `0x0000_5000_0200_0000+` | Stub trampolines (1 page / stub) | Stub trampolines (1 page / stub, within 32 MiB for `rel32`/`bl` reach) |
| `0x0000_5000_0300_0000` | Return sentinel page (breakpointed) | Return sentinel page (breakpointed) |
| `0x0000_7000_0000_0000+` | Pointer parameter buffers separated by unmapped guard pages | Identical pointer parameter buffers and guard pages |
| `0x0000_7fff_f000_0000` (1 MiB) | Emulated stack (guard pages above and below) | Emulated stack (guard pages above and below) |

The 256-bit `proptest` seed exists only inside the `--role harness` process.
Neither `--role target-emu` nor `--role candidate-emu` ever receives the seed,
and `--role candidate-emu` never receives target executable bytes or target
execution observables.

### 2. Compatibility with `lyse-jail` `strict-rust` Profile (INV-2A-5, INV-2B-5)

Inspection of `icicle-vm` (`icicle-vm/src/lib.rs`, `icicle-jit/src/lib.rs`) shows
that `Vm::new` initializes Cranelift metadata without requesting `PROT_EXEC`
memory, and when `icicle_vm::cpu::Config::enable_jit` is set to `false`,
`Vm::can_enter_jit()` always returns `false` and every lifted block executes
inside the pure-Rust p-code interpreter (`Vm::run_block_interpreter`).

Accordingly, `w-verify` runs `icicle-vm` with `enable_jit = false`, allowing all
three isolated child processes (`harness`, `target-emu`, `candidate-emu`) to
seal themselves on Linux with `lyse_jail::lock_down_no_exec()` (`strict-rust`:
no sockets, no `execve`, and no `PROT_EXEC` mappings).

### 3. Supply-Chain / `cargo-deny` Audit Findings for `icicle-emu`

Running `cargo deny --config deny.toml check licenses bans sources` against
`icicle-vm` pinned to `ee87d6c09ea525b8fb3a18d1524dc0604bbe243a` reports:
- `bans ok`, `sources ok` (all non-`icicle-emu` dependencies including `object`,
  `proptest`, `lyse-proto`, `lyse-disasm`, `lyse-jail`, and `libc` pass all
  checks).
- Two license-policy items to track in `deny.toml` / `licenses/audit.tsv`:
  1. The `icicle-emu` workspace crates (`icicle-vm`, `icicle-cpu`, `icicle-jit`,
     `icicle-linux`, `icicle-mem`, `pcode`, `sleigh-compile`, `sleigh-parse`,
     `sleigh-runtime`) ship `LICENCE-MIT` and `LICENCE-APACHE` at the repository
     root and state dual `MIT OR Apache-2.0` licensing in `README.md`, but omit
     `package.license` in their individual `Cargo.toml` manifests (requiring
     `[[licenses.clarify]]` entries in `deny.toml`).
  2. Transitive crates of `icicle-vm` (`target-lexicon`, `cranelift-*`,
     `regalloc2`, `wasmtime-*`) declare `Apache-2.0 WITH LLVM-exception`, which
     is not yet in the 8-item `[licenses] allow` list of `deny.toml` (whereas
     `licenses/artifacts.toml` already accepts `Apache-2.0 WITH LLVM-exception`
     for LLVM/clang).
