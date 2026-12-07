# Provenance: `lyse-trace-dap` (clean-room component 6)

`docs/ARCHITECTURE.md` section 8.3 lists "a Rust `lldb-dap` client" as part of clean-room component 6, living in the Wave 2 crate `lyse-trace-dap`. This file records what the crate was written from.

## Rule

Everything in this crate was written for lyse from public specifications and public command-line documentation. No code was copied or adapted from LLVM's `lldb-dap` sources, from VS Code's debug adapter client (`vscode-debugadapter-node`, `vscode-debugprotocol`), from any other DAP client library (for example `dap-rs`, `dap-types`, `nvim-dap`, `debugpy`), or from any GPL or source-available debugger frontend. `lldb-dap` is used as a separately installed, unmodified tool (LLVM 23.1.7, Apache-2.0 WITH LLVM-exception) inside the Zone 3 guest. It is not a Cargo dependency and nothing from it is linked into lyse.

The crate depends only on `std` and `lyse-proto` (INV-LIC-2, INV-LIC-3). It has no `serde`, no JSON library, and no base64 library. It sets `#![forbid(unsafe_code)]`.

## References used

| Reference | Used for |
|---|---|
| Debug Adapter Protocol specification, "Overview" and "Base Protocol" (microsoft.github.io/debug-adapter-protocol) | `Content-Length` header framing, `\r\n` separators, the empty line before the body, and the optional `Content-Type` header |
| Debug Adapter Protocol specification, "Specification": `ProtocolMessage`, `Request`, `Response`, `Event` | `seq`, `type`, `command`, `arguments`, `request_seq`, `success`, `message`, `body`, `event` |
| DAP requests: `initialize`, `launch`, `setBreakpoints`, `setFunctionBreakpoints`, `setInstructionBreakpoints`, `configurationDone`, `continue`, `next`, `stepIn`, `stackTrace`, `scopes`, `variables`, `readMemory`, `terminate`, `disconnect` | Argument and response body shapes, `granularity: "instruction"`, `instructionReference`, `memoryReference`, base64 `data` |
| DAP events: `initialized`, `stopped`, `output`, `module`, `exited`, `terminated` | Stop reasons, `threadId`, output `category`, `exitCode`, the `Module` object |
| DAP reverse requests: `runInTerminal`, `startDebugging` | Refusing them with `success: false` |
| DAP `Capabilities` object | `supportsConfigurationDoneRequest`, `supportsReadMemoryRequest`, `supportsInstructionBreakpoints`, `supportsFunctionBreakpoints`, `supportsTerminateRequest`, `supportsSteppingGranularity` |
| LLVM `lldb-dap` public user documentation (`lldb/tools/lldb-dap/README.md` as rendered on llvm.org and the VS Code marketplace page) and `lldb-dap --help` | Launch configuration keys `program`, `args`, `env`, `cwd`, `stopOnEntry`, `disableASLR`, `timeout`; the launch order in which `initialized` follows `launch` and the `launch` response follows `configurationDone`; register scopes grouped under `Registers` and `General Purpose Registers`; `addressRange` in module events |
| RFC 8259, The JavaScript Object Notation (JSON) Data Interchange Format | The strict JSON reader and writer in `src/dap.rs` |
| RFC 4648, The Base16, Base32, and Base64 Data Encodings, section 4 | The base64 codec for `readMemory.data` |
| lyse `docs/ARCHITECTURE.md` sections 3.1, 5.4, 5.7, 6.1 to 6.6, 8.2, 8.3, 9.1, 9.4 and `docs/SOTA-STACK.md` | Requirements: closed schemas, blobs referenced by handle, INV-3-1, NG-5 |

## Files

| File | What it is |
|---|---|
| `src/dap.rs` | Base-protocol framing, a strict JSON reader with depth, value, and string caps, a JSON writer, closed error codes, and base64. |
| `src/client.rs` | `DapClient` and `run_trace`, the scripted trace driver with a wall-clock deadline. |
| `src/redacted.rs` | Output capture into SHA-256 content-addressed blobs with an opaque `Debug` and no `Display`. |
| `src/script.rs` | The bounded text form of `TraceScript`. |
| `src/mock.rs` | Test-only mock adapter (feature `mock-adapter`), written from the same specification. |

## Design decisions to keep

- **Hostile adapter.** `lldb-dap` runs in the detonation guest next to the target, so every byte from it is treated as target-controlled. Frames above 1 MiB, headers above 1 KiB, unknown header fields, JSON deeper than 32 levels or with more than 65,536 values, duplicate keys, and invalid UTF-8 are rejected.
- **Closed output.** The client keeps stop reasons as an enum, thread IDs, PCs, register values only for names in the host register table (`lyse_proto::token::REGISTERS`), memory bytes up to 256 per probe, and exit codes. Frame names, variable names, source paths, stop descriptions, and the `message` of failed responses are dropped.
- **Output as blobs.** `output` event text goes into `OutputCapture` and leaves only as `CapturedBlob`, whose bytes are reachable through `bytes_for_blob_store()` alone. The daemon stores them as `ws/<slice>/blob/<sha256>` and the wire carries only `TraceBlobRef` (`str@fo:0x0#<hash12>`).
- **Breakpoints after the image is mapped.** The driver always launches with `stopOnEntry`, reads the main image load address from the `module` event, and then sets instruction breakpoints at slid addresses. Reported stops carry both the runtime PC and the workspace VA.
- **Deadline everywhere.** Every read uses the time left before the script's `max_wall_ms`. After the budget, `terminate` and `disconnect` get a fixed 500 ms grace.
