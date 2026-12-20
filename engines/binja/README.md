# `engines/binja`: read-only Binary Ninja engine for lyse

`w-binja` is an optional T3 engine backed by Binary Ninja's headless core,
through the `binaryninja` Rust crate at tag `stable/6.0.10905` (Apache-2.0
bindings), with library matching from Vector35 WARP `1.0.1` (Apache-2.0).
See `docs/ARCHITECTURE.md` §8.2 (tier ladder), §9.4 (optional engines), and §6
(closed typed-token redaction).

Binary Ninja is **provided and licensed by the user**. lyse never bundles,
downloads, or redistributes Binary Ninja, `binaryninjacore`, a license, or a
WARP signature set (NG-3).

## What it does

`w-binja` reads closed `lyse-proto` `WorkerRequest` frames on stdin and writes
closed `WorkerResponse` frames on stdout:

| Request | Response |
|---|---|
| `AnalyzeT0T1` | `T0T1Result`: segments, functions (`range-v1` content hash, WARP library marks), calls, xrefs, string handles, import handles |
| `DecompileT3` | `DecompileResult`: "Pseudo C" as closed `Token`s |
| anything else | `Error(E_UNSUPPORTED)` |

Every failure is a `TypedError` (enum code plus a numeric detail from
`lyse_engine_binja::detail`). Stderr carries fixed usage text only.

### Read-only guarantees (NG-3)

- The core loads a **copy** of the sample (or of `--bndb`) from a private
  `0700` scratch directory, which is deleted when the worker exits.
- Analysis runs in memory (`update_analysis_and_wait`). The worker never
  saves, never creates a database, and closes the file metadata without
  saving.
- User plugins and repository plugins are not loaded, so no third-party code
  runs in the worker or writes to stdout.
- The unit test `backend::tests::backend_source_has_no_view_writes` fails the
  build if the backend calls a save, database, symbol, comment, tag, type,
  metadata, or function mutator.

### Redaction (INV-RED-1 to INV-RED-7)

Binary Ninja emits typed tokens, so identities come from engine numbers.
`src/translate.rs` maps each `InstructionTextTokenKind` (mirrored by the
backend-neutral `RawTokenKind`) to a closed token. No token text is copied:

| Binary Ninja token | lyse token |
|---|---|
| `CodeSymbol` | `FnRef(va)`, or `SafeToken` when WARP or the allowlist names it |
| `DataSymbol` | `DataRef(va)`, `StrRef` when a string lives there, `SymRef`/`SafeToken` for imports |
| `Import`, `IndirectImport`, `ExternalSymbol` | `SymRef(sym@<va>#<hash>)`, or `SafeToken` if allowlisted |
| `String` | `StrRef(str@<va>#<hash>)` by address, then by content; otherwise dropped and marked `Diag(type_inference_fallback)` |
| `LocalVariable`, `StackVariable`, `ArgumentName` | `Local(slot)`, dense per function, keyed by the engine's variable ID |
| `GotoLabel` | `Label(ordinal)` |
| `FieldName`, `StructOffset` | `FieldRef { type_id: hash(parent type), offset }` |
| `TypeName` | built-in `Keyword`, or `TypeRef { type_id: hash(name) }` |
| `Integer`, `ArrayIndex`, `EnumerationMember`, `CharacterConstant` | `Number` |
| `PossibleAddress`, `CodeRelativeAddress` | `FnRef`, `StrRef`, or `DataRef` |
| `FloatingPoint` | `Diag(floating_point_omitted)` |
| `Text`, `Keyword`, `Operation`, `Brace` | re-lexed against the closed keyword, operator, and punctuation enums; other identifiers dropped |
| `Indentation`, `NewLine` | `Layout` with persistent `Indent`/`Dedent` |
| Comments, annotations, tags, hex dumps, opcodes, address displays, collapse indicators, namespaces, everything else | dropped |

### WARP library matching

`--warp <file>` loads a user-provided WARP signature file (repeatable). The
index keeps only `GUID -> allowlist index`: a signature name is shown only
when it is on the trusted allowlist (INV-RED-3), and is otherwise discarded.
A matched function is marked `is_lib = true` so T2 and T3 skip it (§8.2
rule 4). GUIDs are computed with `warp_ninja::function_guid`, Vector35's own
basic-block masking, so they match signatures produced by Binary Ninja's
WARP plugin.

`tests/leak.rs` plants a unique marker in every token channel, in names,
strings, imports, function bytes, WARP signature names, a WARP file path, and
malformed frames, then checks token streams, `T0T1Result` and
`DecompileResult` frames, and the binary's stdout and stderr for the marker in
UTF-8 and UTF-16LE.

## Build and test without Binary Ninja (default)

The default build links nothing from Binary Ninja. It speaks the full
protocol and answers every request with `E_TIER_UNAVAILABLE` (detail `1`,
`SDK_NOT_BUILT`). Unit, protocol, and leak tests run against a scripted
backend:

```sh
cd engines/binja
CARGO_TARGET_DIR=../../target/engines cargo test
CARGO_TARGET_DIR=../../target/engines cargo clippy --all-targets -- -D warnings
```

Cargo resolves the optional git dependencies into `Cargo.lock` even in the
default build, so the first build clones `Vector35/binaryninja-api` and
`Vector35/warp` (network required once; vendor them for offline Nix builds).

## Build WARP support without Binary Ninja (`warp` feature)

The `warp` crate is pure Rust. With this feature, `--warp` parses signature
files and the WARP tests run, but there is still no live backend:

```sh
CARGO_TARGET_DIR=../../target/engines cargo test --features warp
```

## Build with your Binary Ninja (`binja-sdk` feature)

Requirements:

- Binary Ninja with headless API access (a Commercial or Ultimate license),
  installed by you.
- libclang: `binaryninjacore-sys` runs `bindgen` over the
  `binaryninjacore.h` header shipped in the binaryninja-api repository.
- Rust 1.98.1 or newer (docs/SOTA-STACK.md).

`binaryninjacore-sys` finds the core library from `BINARYNINJADIR`, then from
Binary Ninja's `lastrun` file, then from the default install path. `build.rs`
links `binaryninjacore` from that directory and sets the rpath.

```sh
# macOS
export BINARYNINJADIR="/Applications/Binary Ninja.app/Contents/MacOS"
# Linux
export BINARYNINJADIR="$HOME/binaryninja"

# libclang from nixpkgs, if it is not already on the system:
export LIBCLANG_PATH="$(nix build --no-link --print-out-paths nixpkgs#llvmPackages.libclang.lib)/lib"

cd engines/binja
CARGO_TARGET_DIR=../../target/engines cargo build --release --features binja-sdk
```

Make your license discoverable by the core: put `license.dat` in the Binary
Ninja user directory, or set `BN_LICENSE_FILE` (or `BN_LICENSE` to its
contents).

## Run

```sh
../../target/engines/release/w-binja --sample /path/to/sample \
    [--bndb /path/to/sample.bndb] [--warp /path/to/libs.warp]... \
    [--slice <64-hex slice_sha256>] [--scratch /path/to/scratch-parent] \
    [--indent 4]
```

`lysed` spawns `w-binja` and talks to it over stdin and stdout. For a manual
smoke test, encode a `WorkerRequest::DecompileT3` with
`lyse_proto::wire::WireCodec::encode_frame` and pipe it in.

## Known gaps

- `lyse_proto::manifest::RenderEngine` has no `Binja` variant.
  `DecompileResult` carries `RenderEngine::Ghidra` (the T3 slot) through the
  constant `WIRE_ENGINE` until `lyse-proto` adds one.
- `lyse_proto::token::DiagCode` has no "unresolved literal" code;
  `UNRESOLVED_LITERAL` reuses `type_inference_fallback`.
- Data references are recorded as `XrefKind::Addr`; the backend does not
  split them into reads and writes.
- `StrRecord.file_off` carries `UNKNOWN_FILE_OFF` (`u64::MAX`), because the
  core reports strings by address only.
- `fn_content_hash` is `range-v1` over the function bytes. The normalized
  `lyse-fnhash-v1` stays with `lyse-disasm`, the T1 boundary authority.
- `asm_streams` is empty: assembly comes from T1 (`w-native`).
- `warp_ninja` is Vector35's plugin crate. Linked into `w-binja`, it still
  exports its `CorePluginInit` symbol; the worker never registers it as a
  plugin.
- The `binja-sdk` build is type-checked and linted on this host
  (`cargo clippy --features binja-sdk`), but it was not linked or run here
  because no Binary Ninja installation is present.
