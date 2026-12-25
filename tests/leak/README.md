# Leak suite

`lyse-bench leak` is the unique-marker leak gate of ARCHITECTURE.md 9.5
(INV-RED-1 to INV-RED-7, INV-DB-5, INV-OUT-1).

```sh
just leak                      # builds lyse, w-native, w-kuna and w-ghidra, then tests exactly those builds
lyse-bench leak --w-native <bin> --w-kuna <bin> --w-ghidra <bin> --lyse-cli <bin> --verbose
```

`just leak` passes every binary by flag. When `lyse-bench leak` runs without
flags, binaries are found from `LYSE_W_NATIVE`, `LYSE_W_KUNA`,
`LYSE_W_GHIDRA`, `LYSE_CLI`, then `target/{release,debug}` and
`guest/target/{release,debug}`, then `PATH`. Run it inside `nix develop` so
`ld.lld` is on `PATH`; without it the ELF shared-object canaries are skipped.

## What a run does

1. Draws a fresh marker `LYSE_MK_<24 random chars>` from `/dev/urandom`. The
   corpus `leak_marker_seed` is reported but not used, so no run can pass by
   remembering an old marker.
2. Compiles canaries with `/usr/bin/clang`: Mach-O arm64, x86-64 and fat
   dylibs, a Mach-O object, an Objective-C object, ELF x86-64 and AArch64
   shared objects, and an ELF object. The marker sits in every input channel
   listed as `in` in `channels.tsv`. It also derives malformed slices
   (truncated, impossible counts, garbage) for INV-RED-5.
3. Runs `w-native` (SliceScan, then AnalyzeT0T1 per slice), `w-kuna` with a
   hostile `kuna` script (marker in names, types, comments, strings,
   diagnostics, an AST document, an error document, non-JSON output, a crash,
   and stderr), and `w-ghidra` with a hostile headless Ghidra (`lyse-bench
   __mock-ghidra`): marker in every token field, wrong-nonce lines, error
   replies, non-JSON replies, and stderr.
4. Injects claims through an in-process `lyse-trust` with a scripted Zone 2B.
   Marker-bearing invalid values in every claim kind must be rejected. Valid
   probes without the marker carry tier words and forged frame delimiters;
   the overlay and the CLI must neutralize them.
5. Publishes each slice as a workspace with `lyse-render`: `fn/`, `idx/`,
   `facts.db`, `MANIFEST`, `jobs.db`, `caps.tsv`, and a `claims.db` bridged
   into the `lyse-cli` schema.
6. Runs every `lyse` verb: `open`, `status` (plus `--verify` and job ids),
   `run`, `view` of functions, `idx/`, `claim@`, `att@`, `str@`, `sym@`,
   `q` over every table, `mem` (hex and `--ascii`), `claim`, and `check`.
7. Scans every output channel (`out` rows of `channels.tsv`) in UTF-8,
   UTF-16LE and UTF-16BE for the marker, its halves, and its section-name
   fragment. Databases are scanned as raw bytes and cell by cell, and every
   `facts.db` text cell must match the INV-DB-5 grammar.

## Pass rule

- No marker occurrence anywhere, except in `cli.view-str`, `cli.view-sym` and
  `cli.mem-ascii` output, and there only inside the body of a well-formed
  `<<lyse:untrusted ...>>` frame whose closer matches its header.
- Every untrusted frame in any CLI output parses. A forged closing delimiter
  cannot end a frame.
- `impl` claim sources appear only inside frames.
- No tier word in rendered `fn/` or `idx/` files.
- Every `out` channel in `channels.tsv` is scanned at least once. A worker
  channel may be skipped only when that worker binary is not found; this is
  reported.
- Positive control: the marker must surface at least once through an allowed
  framed channel. Otherwise the pipeline or the scanner is vacuous.

On pass the suite prints one summary line. On failure it prints each leak as
`channel+offset [encoding/needle]: snippet`, then each failed rule.

## Files

- `channels.tsv`: input and output channels, `<channel>\t<in|out>\t<description>`.
