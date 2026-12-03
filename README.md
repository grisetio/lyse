# lyse

Agent-native reverse engineering in Rust.

- Demand-materialized plain-text workspace (`idx/`, `fn/<addr>.c`, `fn/<addr>.asm`, SQLite `facts.db`)
- Tiny Unix CLI with SQL querying, explicit coverage reporting, and zero mega-MCP bloat
- Non-blocking tiered engines (fast Rust static indexing and signatures, `kuna`, deep engines)
- Append-only versioned claims overlay and out-of-band signed verification oracle
- Three-zone microVM sandboxing for macOS Apple Silicon and Linux
