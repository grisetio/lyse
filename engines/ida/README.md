# `engines/ida`: read-only IDA Pro engine for lyse

`w-ida` is an optional T3 engine backed by IDA Pro 9.5 and Hex-Rays, through
[`idalib`](https://idalib.rs) `0.11.1+9.5.261026` (MIT OR Apache-2.0). See
`docs/ARCHITECTURE.md` §8.2 (tier ladder), §9.4 (optional engines), and §6
(closed typed-token redaction).

IDA is **provided and licensed by the user**. lyse never bundles, downloads, or
redistributes IDA, its SDK libraries, or a license (NG-3).

## What it does

`w-ida` reads closed `lyse-proto` `WorkerRequest` frames on stdin and writes
closed `WorkerResponse` frames on stdout:

| Request | Response |
|---|---|
| `AnalyzeT0T1` | `T0T1Result`: segments, functions (`range-v1` content hash), calls, xrefs, string handles, import handles |
| `DecompileT3` | `DecompileResult`: Hex-Rays pseudocode as closed `Token`s |
| anything else | `Error(E_UNSUPPORTED)` |

Every failure is a `TypedError` (enum code plus a numeric detail from
`lyse_engine_ida::detail`). Stderr carries fixed usage text only.

### Read-only guarantees (NG-3)

- IDA opens a **copy** of the sample (or of `--idb`) in a private `0700`
  scratch directory. IDA's unpacked database files land there, never next to
  the user's files. The directory is deleted when the worker exits.
- The database is opened with `save = false` and `save_on_close(false)`, so IDA
  discards all in-memory changes.
- The backend calls no `idalib` mutator. The unit test
  `backend::tests::backend_source_has_no_idb_writes` fails the build if one
  appears.

### Redaction (INV-RED-1 to INV-RED-7)

`src/translate.rs` re-lexes Hex-Rays text against the closed keyword,
operator, and punctuation enums of `lyse_proto::token`. No input text is ever
copied into the output:

| Hex-Rays item | Token |
|---|---|
| Function name, `sub_XXXX` | `FnRef(va)`, or `SafeToken` if allowlisted |
| Import name | `SymRef(sym@<va>#<hash>)`, or `SafeToken` if allowlisted |
| Data name, `dword_XXXX`, `qword_XXXX`, ... | `DataRef(va)`, or `StrRef` when it names a string |
| `"literal"`, `L"literal"` | `StrRef(str@<va>#<hash>)` when the database holds those bytes; otherwise dropped and marked `Diag(type_inference_fallback)` |
| `v1`, `a1`, other locals | `Local(slot)`, dense per function |
| `LABEL_7`, `loc_XXXX`, named labels | `Label(ordinal)` |
| `->field_18` | `FieldRef { type_id: 0, offset: 0x18 }` |
| `->name` | `FieldRef { type_id: hash(name), offset: 0 }` |
| Local type names | `TypeRef { type_id: hash(name) }` |
| `__int64`, `_DWORD`, `_BOOL1`, ... | `Keyword` |
| Unknown helper called as `name(...)` | `Diag(unknown_intrinsic)` |
| Floating-point literal | `Diag(floating_point_omitted)` |
| Comments, `#error`, `__fastcall`, `@<rax>`, `__spoils<...>` | dropped |

`tests/leak.rs` plants a unique marker in every one of those channels and in
malformed frames, then checks token streams, `T0T1Result` and
`DecompileResult` frames, and the binary's stdout and stderr for the marker
in UTF-8 and UTF-16LE.

## Build and test without IDA (default)

The default build links nothing from IDA. It speaks the full protocol and
answers every request with `E_TIER_UNAVAILABLE` (detail `1`,
`SDK_NOT_BUILT`). Unit, protocol, and leak tests run against a scripted
backend:

```sh
cd engines/ida
CARGO_TARGET_DIR=../../target/engines cargo test
CARGO_TARGET_DIR=../../target/engines cargo clippy --all-targets -- -D warnings
```

## Build with your IDA Pro 9.5 (`ida-sdk` feature)

Requirements:

- IDA Pro 9.5 with Hex-Rays and a valid license, installed by you.
- libclang (the `idalib` bindings are generated with `autocxx`/`bindgen`).
- Rust 1.88 or newer (edition 2024 with let chains).

The IDA SDK headers ship inside the `idalib-sys` crate; you do not need a
separate SDK checkout.

```sh
# macOS (Apple Silicon)
export IDADIR="/Applications/IDA Professional 9.5.app/Contents/MacOS"
# Linux
export IDADIR="$HOME/ida-pro-9.5"

# libclang from nixpkgs, if it is not already on the system:
export LIBCLANG_PATH="$(nix build --no-link --print-out-paths nixpkgs#llvmPackages.libclang.lib)/lib"

cd engines/ida
CARGO_TARGET_DIR=../../target/engines cargo build --release --features ida-sdk
```

`build.rs` runs `idalib_build::configure_linkage()`, which links `libida` and
`libidalib` from `IDADIR` and sets the rpath. Without `IDADIR`, it links the
SDK stub libraries so the crate still type-checks, and the binary reports the
tier unavailable at run time.

Accept the IDA license once interactively (run `ida` or `idat` and close it),
or point `IDADIR` at an installation that already has an accepted license.

## Run

```sh
../../target/engines/release/w-ida --sample /path/to/sample \
    [--idb /path/to/sample.i64] [--slice <64-hex slice_sha256>] \
    [--scratch /path/to/scratch-parent] [--indent 2]
```

`lysed` spawns `w-ida` and talks to it over stdin and stdout. For a manual
smoke test, encode a `WorkerRequest::DecompileT3` with
`lyse_proto::wire::WireCodec::encode_frame` and pipe it in.

## Known gaps

- `lyse_proto::manifest::RenderEngine` has no `Ida` variant. `DecompileResult`
  carries `RenderEngine::Ghidra` (the T3 slot) through the constant
  `WIRE_ENGINE` until `lyse-proto` adds one.
- `lyse_proto::token::DiagCode` has no "unresolved literal" code;
  `UNRESOLVED_LITERAL` reuses `type_inference_fallback`.
- `idalib` 0.11.1 exposes no file-region offsets, so `SegRecord.file_off` and
  `StrRecord.file_off` carry `UNKNOWN_FILE_OFF` (`u64::MAX`) unless the backend
  knows the offset.
- `fn_content_hash` is `range-v1` over the function bytes. The normalized
  `lyse-fnhash-v1` stays with `lyse-disasm`, the T1 boundary authority.
- `asm_streams` is empty: assembly comes from T1 (`w-native`).
