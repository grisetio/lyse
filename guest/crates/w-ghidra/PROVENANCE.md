# Provenance: `w-ghidra` (clean-room component 6)

`docs/ARCHITECTURE.md` section 8.3 lists the Ghidra Java JSON-RPC script as clean-room component 6. This file records what the component was written from.

## Rule

Everything in this crate was written for lyse from public API documentation and public specifications. No code was copied or adapted from Ghidra's own sources, from Ghidra scripts or extensions published by others, from PyGhidra or JPype, or from any GPL or source-available bridge project (for example existing Ghidra MCP, RPC, or headless-server projects). Ghidra is used as a separately installed, unmodified Apache-2.0 tool. It is listed in `licenses/artifacts.toml` (INV-LIC-5) and is not a Cargo dependency.

## References used

| Reference | Used for |
|---|---|
| Ghidra 12.2 public JavaDoc, `ghidra.app.script.GhidraScript` | `run()`, `getScriptArgs()`, `currentProgram`, `monitor`, `println`, `printerr`, `getCurrentAnalysisOptionsAndValues(Program)`, `setAnalysisOption(Program, String, String)` |
| Ghidra 12.2 public JavaDoc, `ghidra.program.flatapi.FlatProgramAPI` | `toAddr(long)`, `getFunctionAt`, `getInstructionAt`, `disassemble`, `createFunction`, `getDataAt`, `getSymbolAt` |
| Ghidra 12.2 public JavaDoc, `ghidra.app.decompiler.DecompInterface`, `DecompileOptions`, `DecompileResults` | `setOptions`, `grabFromProgram`, `toggleCCode`, `toggleSyntaxTree`, `setSimplificationStyle`, `openProgram`, `decompileFunction(Function, int, TaskMonitor)`, `dispose`, `decompileCompleted`, `isTimedOut`, `getCCodeMarkup` |
| Ghidra 12.2 public JavaDoc, `ghidra.app.decompiler.ClangNode`, `ClangTokenGroup`, `ClangToken` and its subclasses `ClangSyntaxToken`, `ClangOpToken`, `ClangTypeToken`, `ClangVariableToken`, `ClangFuncNameToken`, `ClangFieldToken`, `ClangLabelToken`, `ClangCommentToken`, `ClangBreak` | Walking the C markup tree, `getSyntaxType`, `COMMENT_COLOR`, `getPcodeOp`, `getVarnode`, `getHighVariable`, `getDataType`, `getOffset`, `getIndent`, `getMinAddress` |
| Ghidra 12.2 public JavaDoc, `ghidra.program.model.pcode` (`PcodeOp`, `Varnode`, `SequenceNumber`, `HighVariable`, `HighConstant`, `HighGlobal`, `HighSymbol`) | Call targets, constants, unary operator hints, and local identities |
| Ghidra 12.2 public JavaDoc, `ghidra.program.model.listing` (`Function`, `Data`, `Program`), `ghidra.program.model.symbol` (`ExternalLocation`, `Symbol`), `ghidra.program.model.data` (`DataType`, `BuiltInDataType`, `Pointer`), `ghidra.program.model.mem.Memory` | Thunk and import resolution, original imported names, string bytes, type paths |
| Ghidra headless analyzer usage text (`support/analyzeHeadlessREADME.md`, public) | `analyzeHeadless` arguments: `-import`, `-scriptPath`, `-preScript`, `-postScript` with script arguments, `-deleteProject`, `-log`, `-scriptlog`, `-max-cpu`, `-analysisTimeoutPerFile` |
| JSON-RPC 2.0 Specification (jsonrpc.org, 2013-01-04) | Request, response, notification, and error object shapes, and the reserved error codes -32700, -32600, -32601, -32602, and -32000 to -32099 |
| RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format | The JSON reader in `src/json.rs` and `MiniJson` in `LyseDecompileRpc.java` |
| FIPS 180-4 via `java.security.MessageDigest` and `lyse_proto::hash::sha256` | 12-hex-digit handle hashes (section 6.3) |
| lyse `docs/ARCHITECTURE.md` sections 2.1, 2.3, 5.5, 6.1 to 6.6, 8.2, 8.3, 9.1, 9.5 and `docs/SOTA-STACK.md` | Requirements, the analyzers to disable, the jail profile, and the redaction invariants |

## Files

| File | What it is |
|---|---|
| `java/LysePreAnalysis.java` | Headless pre-script. Disables `Decompiler Parameter ID`, `Aggressive Instruction Finder`, and the exception-handling analyzers (`GCC Exception Handlers`, `Windows x86 PE Exception Handling`, and any other analyzer toggle naming exception-handling or EH frame tables). |
| `java/LyseDecompileRpc.java` | Headless post-script. Opens one `DecompInterface` and serves line-delimited JSON-RPC 2.0 on the process's stdin and stdout. Emits a closed token stream. Opens no socket and imports nothing from `java.net`. |
| `src/json.rs` | Zero-dependency strict JSON reader and string writer. |
| `src/rpc.rs` | Persistent session with the headless child, with timeouts, kill, and clean shutdown. |
| `src/translate.rs` | Closed translation from the token stream to `lyse_proto::token::Token`. |
| `src/launch.rs`, `src/service.rs`, `src/queue.rs`, `src/cli.rs`, `src/main.rs` | Command line, scratch project, jail wrapper, request loop, and ordering. |

## Design decisions to keep

- **Framing.** Ghidra's logger writes to the same stdout as the script. Every RPC line therefore starts with `lyse-rpc <nonce> `, where the nonce is fresh per session and passed as the post-script argument. The adapter discards every other line without parsing it.
- **Redaction split.** The Java side drops comments, turns warning comments into numeric diagnostic codes, sends string literals only as an address and a SHA-256 prefix, and sends fixed error messages. It still sends function, import, and global names, because the Rust side needs them for the `SAFE_TOKENS` lookup (INV-RED-3) and for the `sym@` handle hash. The Rust translator treats every byte from the child as hostile. It maps names only to an allowlist index, an address, or a handle, and it never copies child text into a `WorkerResponse`.
- **Stderr.** The child's stderr goes to `/dev/null` (INV-RED-5). The `w-ghidra` binary writes only fixed usage text to its own stderr.
- **No network.** The headless command never includes `-connect`, `-p`, `-keystore`, or `-commit`, and the project lives in a local scratch directory, never at a `ghidra://` URL. The `jvm-decompiler` jail profile denies sockets, and the guest kernel has no `CONFIG_INET` (INV-2A-2).
