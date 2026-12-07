# Clean-Room Provenance: `w-js` (Component #4, JavaScript part)

Per `docs/ARCHITECTURE.md` §8.3, clean-room component #4 covers the
extractors for ASAR, Electron fuses, Node SEA, Bun, and Deno. They live in
this crate:

| Module | Format |
|---|---|
| `src/asar.rs` | Electron ASAR archives: Pickle size header, JSON directory header, packed, unpacked, and link entries, `integrity` blocks. |
| `src/fuses.rs` | Electron fuse wire (`dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX` sentinel, version byte, length byte, one state byte per fuse). |
| `src/sea.rs` | Node.js single executable applications: `NODE_SEA_FUSE_*` sentinel and the `NODE_SEA_BLOB` resource (magic, flags, code path, main code, optional code cache and assets). |
| `src/bun_deno.rs` | `bun build --compile` trailer (`\n---- Bun! ----\n`) with its offsets record, and `deno compile` payloads (`d3n0l4nd` marker, trailer and section layouts, eszip detection). |

The JavaScript lexer (`src/js_ast.rs`), source-map decoder
(`src/sourcemap.rs`), and bounded JSON reader (`src/json.rs`) are also
written in this crate from the public specifications listed below.

## Public references used

No code was copied from GPL, LGPL, MPL, or source-available
implementations. Layouts and constants were written from public
documentation and public format descriptions:

- Electron documentation, "ASAR Archives" and "Electron Fuses"; the README
  files of the MIT-licensed `@electron/asar` and `@electron/fuses` packages,
  which describe the header layout, the `unpacked` and `integrity` fields,
  the fuse sentinel, and the fuse state values.
- Chromium `base::Pickle` documentation for the 4-byte length prefixes of
  the ASAR header.
- Node.js documentation, "Single executable applications"
  (`nodejs.org/api/single-executable-applications.html`), and the README of
  the MIT-licensed `postject` tool, which describe the `NODE_SEA_BLOB`
  resource name and the `NODE_SEA_FUSE` sentinel.
- Bun documentation, "Single-file executable" (`bun.sh/docs/bundler/executables`),
  and the public description of the standalone module graph trailer in the
  MIT-licensed Bun project.
- Deno documentation, "deno compile", and the public description of the
  `d3n0l4nd` trailer and eszip payload in the MIT-licensed Deno project.
- ECMA-262 (ECMAScript language specification), lexical grammar.
- ECMA-426 / Source Map Revision 3 specification (`mappings` Base64 VLQ,
  `sources`, `names`, `sourcesContent`, `sourceMappingURL` comments, XSSI
  prefix).
- RFC 8259 (JSON) and RFC 4648 (Base64).

## External tools

`wakaru` `1.17.0` (Apache-2.0) and `webcrack` `v2.16.0` (MIT) are not linked.
`src/subprocess.rs` runs them as pinned subprocesses in static mode
(`webcrack --no-deobfuscate`), with an empty environment, a timeout, and
output caps. A missing binary or a wrong version returns
`E_UNSUPPORTED(1)` or `E_UNSUPPORTED(2)`. Their output never leaves the
worker; only sizes, SHA-256 digests, and closed counts are reported.

## Redaction and safety

- `#![forbid(unsafe_code)]` in every module. All offsets use checked
  arithmetic and explicit slice bounds; entry counts, depth, and token
  counts are capped.
- ASAR member names are never joined to the host file system. Names with
  `..`, absolute paths, or separators are counted as unsafe, and links that
  escape the archive root are flagged.
- No target JavaScript is evaluated. The lexer only classifies bytes.
- Names, strings, comments, and paths become `str@`/`sym@` handles or
  closed enum names (INV-RED-1 to INV-RED-7). `tests/leak.rs` checks this
  with a unique marker in UTF-8, UTF-16LE, and UTF-16BE.
