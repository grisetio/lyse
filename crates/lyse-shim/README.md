# `lyse-shim`

Optional single-tool MCP / JSON-RPC 2.0 stdio shim for `lyse` (`docs/ARCHITECTURE.md` §3.1, §9.4).

`lyse` ships with zero MCP server by default. For agent hosts that cannot invoke a shell directly, `lyse-shim` exposes **exactly one tool**, `lyse`, accepting either `command: string` or a batch `commands: string[]` (1 to 8 entries) without per-verb tool schema bloat. The compact `tools/list` payload is 1,168 bytes (811-byte tool description, capped at 820 bytes; `tools/list` capped at 1,200 bytes).

## Security and Design Guarantees

- `#![forbid(unsafe_code)]`, zero external crates beyond `std` and `lyse-proto` (no `serde`, no async runtime).
- **Never invokes a shell** (`sh -c` is forbidden). Every command string is tokenized in Rust with strict quoting rules, rejects shell metacharacters and disallowed flags, permits only the 14 `lyse` verbs (`open`, `status`, `view`, `q`, `query`, `diff`, `mem`, `claim`, `check`, `run`, `dossier`, `calc`, `solve`, `eval`), and executes `lyse` directly via `Command::new(lyse_bin).args(&argv)`.
- **Batch mode (`commands: string[]`):** Accepts 1 to 8 commands run in order (cannot be combined with a non-empty `command`). A single entry may use any of the 14 allowed verbs. Batches of 2 to 8 entries allow only the 8 read-only verbs (`status`, `view`, `q`, `query`, `mem`, `diff`, `dossier`, `solve`); mutating or code-executing verbs (`open`, `claim`, `check`, `run`, `calc`, `eval`) must run alone.
- **Resource bounds:** Enforces a 256 KiB JSON-RPC frame cap, 128 KiB `command` cap, 256-argument cap, bounded wall-clock execution timeouts (`--timeout-secs` `1..=600`, default 180 s), and bounded per-stream output caps (`--max-output-bytes` `256..=1048576`, default 32 KiB / `32768`, matching `INV-OUT-1`).
- Supports both newline-delimited JSON-RPC and `Content-Length` stdio framing.

## Usage

```sh
lyse-shim [--lyse-bin /path/to/lyse] [--timeout-secs 180] [--max-output-bytes 32768]
```

Environment variables:

- `LYSE_BIN`: path to the `lyse` executable (defaults to sibling `lyse` binary or `"lyse"` on `PATH`).
