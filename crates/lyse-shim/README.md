# `lyse-shim`

Optional single-tool MCP / JSON-RPC 2.0 stdio shim for `lyse` (`docs/ARCHITECTURE.md` §3.1, §9.4).

`lyse` ships with zero MCP server by default. For agent hosts that cannot invoke a shell directly, `lyse-shim` exposes **exactly one tool**, `lyse(command: string)`, adding no per-verb tool schema bloat.

## Security & Design Guarantees

- `#![forbid(unsafe_code)]`, zero external crates beyond `std` and `lyse-proto` (no `serde`, no async runtime).
- **Never invokes a shell** (`sh -c` is forbidden). The `command` string is tokenized in Rust with strict quoting rules, rejects shell metacharacters and disallowed flags, permits only the 10 `lyse` verbs (`open`, `status`, `view`, `q`, `query`, `diff`, `mem`, `claim`, `check`, `run`), and executes `lyse` directly via `Command::new(lyse_bin).args(&argv)`.
- Enforces bounded wall-clock execution timeouts (default 180 s) and bounded output caps (default 32 KiB, matching `INV-OUT-1`).
- Supports both newline-delimited JSON-RPC and `Content-Length` stdio framing.

## Usage

```sh
lyse-shim [--lyse-bin /path/to/lyse] [--timeout-secs 180] [--max-output-bytes 32768]
```

Environment variables:

- `LYSE_BIN`: path to the `lyse` executable (defaults to sibling `lyse` binary or `"lyse"` on `PATH`).
