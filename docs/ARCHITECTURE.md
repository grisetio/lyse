# lyse Architecture Specification

| | |
|---|---|
| Project | `lyse` (`lyse.sh`, repository `grisetio/lyse`) |
| Status | Frozen. Version 1.0, dated 2026-12-03. |
| Scope | Wave 1 is specified completely. Wave 2 is specified at the level of boundaries, licensing, and constraints. |
| Change control | Any change to a numbered invariant, a locked decision, or a gate threshold needs a recorded decision in `docs/adr/` and an edit to this file in the same commit. |

## 0. Conventions and glossary

- "Must" and "never" are normative. Every invariant has an ID of the form `INV-<area>-<n>` and names the test that proves it.
- Policy constants (limits, thresholds, timeouts) are listed with their default value. A default can be tuned without change control. The existence and meaning of the constant cannot.

| Term | Meaning |
|---|---|
| Agent | The LLM-driven process that runs the `lyse` CLI. It runs under an OS user in the group `lyse-users`. It is untrusted. |
| Target | The binary under analysis. It is hostile input. |
| Sample | The immutable, content-addressed copy of a target held by lyse. |
| Slice | One architecture slice of a universal Mach-O, one container member, or the whole file for a thin binary. |
| Workspace | The directory `ws/<slice_sha256>/` that holds the published data for one slice. |
| Handle | A canonical reference to target-derived text, of the form `str@<loc>#<hash>` or `sym@<loc>#<hash>`. |
| Claim | A statement about the target written by an agent or a human, stored in `claims.db`. |
| Attestation | A verdict signed by `lyse-trustd` after a check ran in Zone 2B. |
| Generation (`gen`) | The monotonic counter of committed `facts.db` publications for one workspace. |

## 1. Purpose, design principles, and non-goals

### 1.1 Purpose

`lyse` is a reverse-engineering system built for LLM agents. It is written in Rust. Supported hosts are macOS on Apple Silicon and Linux on x86-64 and ARM64. Intel macOS hosts and Windows hosts are not supported.

### 1.2 Core thesis

Agent-driven reverse engineering fails today in four ways. Each one maps to one mechanism in this design.

| Failure | Mechanism | Section |
|---|---|---|
| Mega-MCP schema bloat. Hundreds of tool schemas consume the context window before work starts. | Eight CLI verbs, zero MCP by default, plain-text workspace files, SQL over one small schema. | 3 |
| Blocking whole-binary analysis. The agent waits minutes for an auto-analysis it mostly does not need. | A tiered engine ladder. Fast tiers answer in seconds, deep tiers fill a cache in the background, and functions are materialized on demand. | 3, 8 |
| Read-only amnesia. Names, types, and findings are lost between sessions. | An append-only, versioned claims overlay that every later render applies. | 4 |
| Unverified guessing. Plausible pseudocode is accepted without a check. | Claim tiers, mechanical checks at write time, and signed attestations from an isolated verifier. | 4, 7 |

### 1.3 Design principles

1. **Small surface.** The agent interface is eight verbs plus files it can read with `cat` and `grep`.
2. **Never block.** Every compute request returns a job ID at once. Blocking is opt-in with `--wait`.
3. **State coverage.** Every answer says what fraction of the binary it covers. Missing support is reported as `unsupported`, never skipped silently.
4. **Target text is data.** No string, symbol, or diagnostic derived from the target reaches the agent as free text unless the agent asks for it by handle.
5. **Trust is earned mechanically.** A claim's tier states which component vouches for it. The agent cannot raise its own tier.
6. **The host parses nothing hostile.** All parsing, decompilation, and emulation of target bytes runs inside a guest.

### 1.4 Non-goals and anti-bloat rules

These are permanent. A proposal that needs one of them is rejected without further review.

| # | Rule |
|---|---|
| NG-1 | No 1:1 mirrors of vendor MCP servers or vendor plugin APIs. |
| NG-2 | No FUSE mounts. The workspace is ordinary files. |
| NG-3 | No live writes to IDA databases or Ghidra projects. External engines are read-only producers of facts. |
| NG-4 | No custom universal intermediate representation. Lifting uses the engine's own IR (SLEIGH p-code inside `icicle-vm`). The token IR of section 6 is a display format, not a program IR. |
| NG-5 | No LLM-in-the-loop single-step debugging. Dynamic analysis runs scripted traces to completion. |
| NG-6 | No embedded summarizing LLM. lyse never calls a model. |
| NG-7 | No vector search over pseudocode. Lookup is SQL and `grep`. |
| NG-8 | No bundled chat UI. |
| NG-9 | No isolation between different agent users on one host. All members of `lyse-users` share workspaces. |

## 2. Licensing and supply-chain policy

### 2.1 Root workspace crates

**INV-LIC-1.** Every crate that is a member of the root workspace or the `guest/` workspace declares `license-file` pointing to the repository root `LICENSE`, which holds the `FSL-1.1-ALv2` text, declares no `license` expression, and sets `publish = false`. See `docs/adr/0003-fsl-1.1-alv2.md`. *Test:* `just license-audit` reads `cargo metadata` for both workspaces and fails on any member whose `license-file` does not resolve to the root `LICENSE`, that sets `license`, or that is publishable, and it fails when the root `LICENSE` is not `FSL-1.1-ALv2`. This check is separate from the dependency check in 2.2, which INV-LIC-1 does not change.

### 2.2 Core dependency allowlist

**INV-LIC-2.** `deny.toml` allows exactly these SPDX identifiers for dependencies of both workspaces, and no others:

```toml
[licenses]
allow = ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unicode-3.0", "Zlib", "Apache-2.0 WITH LLVM-exception"]
```

`Apache-2.0 WITH LLVM-exception` was added for the Cranelift dependencies of `icicle-vm`; see `docs/adr/0001-apache-llvm-exception.md`.

*Test:* `cargo deny check licenses bans sources` passes for both lockfiles.

**INV-LIC-3.** Crates.io metadata is not sufficient evidence. For every pinned dependency version, `licenses/audit.tsv` records the crate, the version, the source checksum, the SHA-256 of the `LICENSE` files found in the vendored source, the license of the upstream repository at the pinned revision, and the resulting SPDX identifier. *Test:* `just license-audit` vendors both lockfiles, recomputes each row, and fails when a row is missing, when a hash differs, or when the upstream license disagrees with the crate metadata.

### 2.3 Non-Cargo artifacts

Every Wave 1 guest needs one external runtime artifact under a copyleft license: the Linux guest kernel (GPL-2.0). The `w-ghidra` image additionally carries OpenJDK and its libc. Those two are needed only for T3.

**INV-LIC-4.** `lyse-vmm` loads the guest kernel as a data file through `krun_set_kernel()`. No lyse binary links `libkrunfw` statically, and none opens it with `dlopen`. *Test:* `libkrunfw` is absent from the Nix runtime closure of every lyse package, and `otool -L` or `ldd` on every host binary shows no reference to it.

**INV-LIC-5.** `licenses/artifacts.toml` lists every artifact that ships or runs and is not a Cargo dependency. Each entry has a name, version, source URL, source hash, SPDX identifier, how lyse uses it, and whether lyse redistributes it. Entries with a GPL or LGPL license that lyse redistributes carry a source offer. The manifest covers at least the entries below. *Test:* `just license-audit` compares the manifest against the Nix closure of the guest images and the host packages.

| Artifact | Use | License family |
|---|---|---|
| Linux guest kernel | Loaded by `lyse-vmm` | GPL-2.0, source offer |
| Guest libc for the JDK image | Runtime in the `w-ghidra` image | LGPL, source offer |
| OpenJDK | Runtime for `w-ghidra` | GPL-2.0 with Classpath exception, source offer |
| Ghidra and its SLEIGH specs | `w-ghidra`, `w-verify` | Apache-2.0 |
| `clang` and freestanding headers | `w-verify` | Apache-2.0 with LLVM exception |
| `kuna` CLI | `w-kuna` | Recorded from the pinned source |
| `libkrun` | Dynamic library used by `lyse-vmm` | Apache-2.0 |
| SQLite | System library used by host binaries | Public domain |
| Every redistributed guest image | Zone 2A and 2B root filesystems | Aggregate, listed per component |

### 2.4 Optional out-of-process sidecars (Wave 2 or later)

Some useful tools have a permissive license of their own but pull in GPL code transitively.

| Tool | Own license | GPL exposure |
|---|---|---|
| `speakeasy` | MIT | Unicorn (GPL) |
| `angr` | BSD-2-Clause | PyVEX and Unicorn (GPL) |
| `unblob` | MIT | GPL extractor programs |

**INV-LIC-6.** These tools are allowed only as optional workers that the user enables explicitly. They run as separate processes inside a guest, talk to lyse over the typed worker protocol, and are never linked into any crate of the root or `guest/` workspace. They are absent from the default guest images. *Test:* neither lockfile contains them, and the default image closure contains none of them.

### 2.5 Permanent bans

| Banned | Reason |
|---|---|
| `Tart` | FSL-1.1 is source-available, not OSI-approved. |
| `unicorn-engine` crate | GPL-2.0-only, and it would link into core. |
| `il2cpp_dumper` crate | Crates.io metadata says MIT while the upstream repository says GPL-3.0. |

**INV-LIC-7.** The banned crates appear in `[bans] deny` in `deny.toml`. A tool whose license is not OSI-approved is never added to `licenses/artifacts.toml`. A crate whose metadata disagrees with its upstream license is banned by the rule in INV-LIC-3.

## 3. Agent experience, CLI contract, and performance gates

### 3.1 Verbs

The `lyse` binary has exactly eight verbs. There is no MCP server by default. A later optional shim may expose one tool, `lyse(command)`, for hosts without a shell. It will pass the command string to the same CLI and add no schema.

| Verb | Path | Purpose |
|---|---|---|
| `lyse open <path>` | daemon | Import a target and start indexing. |
| `lyse view <target>` | direct read | Show a function (`0x<va>`, `--c` or `--asm`), an index file, a claim (`claim@<id>`), an attestation (`att@<id>`), or dereference a handle. |
| `lyse q '<sql>'` | direct read | Run read-only SQL over the facts and claims snapshots. |
| `lyse mem <va> [len]` | direct read | Dump bytes at a virtual address as hex. |
| `lyse claim ...` | daemon | Write, revise, or retract a claim. |
| `lyse check <claim_id> --mode bytes\|equiv` | daemon | Ask the verifier to test a claim. |
| `lyse run ...` | daemon | Run a scripted dynamic trace. Reports `unsupported` in Wave 1. |
| `lyse status [job_id]` | direct read | Show coverage, capability, isolation tier, and job state. |

The workspace is selected by `--ws <slice_sha256 prefix>`, by the `LYSE_WS` variable, or by the current directory when it is inside a workspace.

Operator tools such as `lyse-trust` are separate binaries for humans. They are not agent verbs.

### 3.2 `lyse-cli` dependency boundary

**INV-CLI-1.** The direct dependencies of `lyse-cli` are exactly:

| Dependency | Constraint |
|---|---|
| `lyse-proto` | Wire types, handle grammar, enums, exit codes, socket framing. Its only dependency is `libc`, used to pass file descriptors. Codecs are hand-written. |
| `lyse-frame` | The shared helper that frames untrusted text. No dependencies. |
| `lexopt` | Argument parsing. |
| `rusqlite` | Without the `bundled` feature. It links the SQLite library from the system or from nixpkgs. Connections are opened read-only. |
| `ed25519-dalek` | Default features off. Only signature verification is used. |

The dependency tree of `lyse-cli` never contains `clap`, `tokio`, `serde`, `serde_derive`, or any parser of binary formats (`object`, `gimli`, `goblin`, `iced-x86`, `yaxpeax-*`). *Test:* the sorted output of `cargo tree -p lyse-cli -e normal --prefix none` equals the checked-in file `tests/perf/lyse-cli.deps`.

**Trust boundary for attestations.** The host public key is pinned at install time in `/etc/lyse/trust.pub`. The file is owned by root and is world-readable. Rotating it needs root. `lyse-cli` verifies the Ed25519 signature of an attestation against this key whenever it prints one (`lyse view att@<id>`, `lyse q` rows from the `check` table when `--verify` is given, and `lyse status --verify`). For ordinary reads, the tier of a claim comes from the claims snapshot, which lives in a directory that only the `lyse-trust` user can write. The signature check additionally covers exported workspaces and permission mistakes.

### 3.3 Read path

Read verbs never contact the daemon when the data is published.

1. Read `ws/<slice>/MANIFEST`.
2. Open `ws/<slice>/facts.db` and `trust-pub/claims.db` with `immutable=1` and `mode=ro`.
3. Answer from SQL rows and from materialized files.

Agents may also read `idx/` and `fn/` files directly with `cat` and `grep`. That path is supported and unchecked. `lyse view` is the path that checks freshness.

**`lyse q`.** The CLI attaches the claims snapshot as schema `claims`, then installs an authorizer that denies `ATTACH`, writes, extension loading, and every pragma that changes state. A progress handler stops a query after 2 s (default).

**`lyse mem`.** The CLI resolves the address through the `seg` table (`VA -> file_offset`) and reads the bytes from the sample file with `pread`. It parses no binary format. Bytes in `.bss` print as zero with a `bss` marker.

### 3.4 Write and compute path

`open`, `claim`, `check`, and `run` send one request to the socket-activated daemon `lysed` and print a job ID.

**INV-JOB-1.** `lysed` commits the job row to `jobs.db` before it sends the acknowledgement. A job that was acknowledged survives a crash or `SIGKILL` of `lysed`. After a restart, jobs in state `running` return to `queued`. Durability across power loss is not promised for the acknowledgement. *Test:* kill `lysed` with `SIGKILL` right after an acknowledgement, restart it, and observe the job reach a terminal state.

**INV-JOB-2.** Two requests with the same job key (`SHA-256` of kind, workspace, and canonical arguments) while the first job is not terminal return the same job ID. *Test:* 100 concurrent identical `view` misses produce one job row.

- Job states: `queued`, `running`, `done`, `failed`, `canceled`.
- Job IDs have the form `j-<ULID>`.
- `--wait` blocks until the job is terminal. `--timeout <s>` bounds the wait. The job continues after a timeout.
- A request that the capability matrix marks `unsupported` creates no job and returns exit code 4.

### 3.5 Read-miss and staleness protocol

Each workspace has a generation counter `gen`. One publication of `facts.db` raises it by exactly one.

- Every `fn/<addr>.c` and `fn/<addr>.asm` starts with a header line: `// lyse gen=<g> fn=<entry_va> kind=<c|asm> engine=<enum>`.
- The `fn` table stores `c_need_gen` and `asm_need_gen` per function. Each is the lowest generation that a current rendering must carry. `lysed` raises it when an input of the rendering changes: a boundary change, a result from a deeper tier, or a claim that applies to the function.
- `MANIFEST` is a small `key=value` file. It records `manifest_version`, `slice_sha256`, `gen`, `claims_seq` (the last claims event that `lysed` has applied), the isolation tier, the coverage counts, and one line per `idx/` file with its generation, row count, and SHA-256.

**INV-GEN-1.** Publication order for generation `G` is: rendered files (written to a temporary name, then `rename()`), then `facts.db` with `meta.gen = G`, then `MANIFEST` with `gen = G`. At every instant, `MANIFEST.gen <= facts.meta.gen`. *Test:* a reader loop running during 10,000 publications never observes `facts.meta.gen < MANIFEST.gen`. If the CLI ever observes it, it exits with code 9.

**INV-GEN-2.** `lyse view` treats a function file as fresh when the file exists and its header generation is at least the `need_gen` value in the snapshot that the CLI opened. Otherwise the result is a miss. *Test:* write a claim that renames a function, wait for the claim job, and observe that `lyse view` of the old file returns a miss until the new rendering is published.

**INV-GEN-3.** A claim job reaches `done` only after `lyse-trustd` committed the claim, published the claims snapshot, and `lysed` published a generation whose `claims_seq` covers it. After `lyse claim --wait` returns, `lyse view` never returns a rendering that omits the claim. It returns either a rendering that includes it or a miss.

On a miss, `lyse view` sends a materialization request to `lysed`. Duplicate requests coalesce under INV-JOB-2. The CLI prints the job ID and exits with code 3, or blocks when `--wait` is given. When the daemon is down, the CLI exits with code 6 and prints no job ID.

### 3.6 `lyse open` and sample immutability

1. The CLI opens the target read-only and passes the file descriptor to `lysed` with `SCM_RIGHTS`. `lysed` never opens a path supplied by the agent.
2. `lysed` commits the job and acknowledges it.
3. `lysed` copies the bytes into the sample store and hashes the copy. The result is `samples/<binary_sha256>`, mode `0444`.
4. `w-native` in Zone 2A reads the copy and reports the slice table as typed records (`slice_id`, offset, length).
5. `lysed` checks each range against the file size, copies the range to `samples/<slice_sha256>`, and creates `ws/<slice_sha256>/`. A thin binary has one slice, and its `slice_sha256` equals `binary_sha256`.

**INV-OPEN-1.** The hash is computed over the stored copy, not over the caller's file. Changes to the caller's file after step 1 have no effect on any identity. *Test:* modify the source file during the copy and confirm that `binary_sha256` equals the hash of the stored bytes.

**INV-OPEN-2.** A guest receives only the immutable store copy, read-only. The host opens the backing file with `O_RDONLY`. *Test:* a guest write to the sample device fails, and the SHA-256 of the store file is unchanged after the job.

**INV-OPEN-3.** No host process parses a target-controlled file format. `lysed` handles `(offset, length)` ranges only. *Test:* the dependency trees of `lyse-cli`, `lyse-daemon`, `lyse-trust`, and `lyse-vmm` contain no binary-format parser.

Wave 1 splits universal Mach-O files. Other containers return `unsupported` until their Wave 2 format worker exists. The sample size limit is 2 GiB (default).

### 3.7 Bounded output and coverage

**INV-OUT-1.** A CLI invocation prints at most 200 lines and 32 KiB to stdout (defaults). When a result is larger, the CLI writes the full result to `out/<verb>-<utc>-<random>.tsv`, prints the first 200 lines, and ends with a line that gives the path and the total row count. A function file longer than the cap is not copied. The CLI prints the path of the `fn/` file instead. *Test:* a query that returns 10,000 rows prints 200 data lines plus the spill line.

**INV-OUT-2.** Every `open`, `status`, and query response ends with a footer line that starts with `# ` and states exact coverage, the generation, and the isolation tier:

```
# lyse gen=42 tier=microvm-strict coverage: pseudocode 412/1893 app functions; 2210 library filtered; asm 1893/1893
```

The denominator counts application functions. Functions matched by library signatures are counted separately and never hidden. *Test:* the footer counts equal `SELECT` counts over `fn`.

**INV-OUT-3.** An operation that the capability matrix of section 8.1 marks `unsupported` returns exit code 4 and the typed reason. It never returns an empty success. An operation marked `degraded` prints its reason codes in the footer.

### 3.8 Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. For `check --wait`, the verdict is `pass`. |
| 1 | Internal error. A typed error code is printed on stderr. |
| 2 | Usage error. |
| 3 | Miss. The data is absent or stale, a job was dispatched, and the job ID is on stdout. |
| 4 | Unsupported by the capability matrix or by the current wave. For `check --wait`, the verdict is `unsupported`. |
| 5 | Not found: unknown workspace, address, handle, claim, or job. |
| 6 | Daemon unavailable. Reads of published data still work. |
| 7 | The awaited job failed. |
| 8 | Wait timeout. The job continues. |
| 9 | Integrity failure: manifest, generation, ownership, or signature mismatch. |
| 10 | `check --wait` verdict is `fail`. |
| 11 | `check --wait` verdict is `inconclusive`. |

### 3.9 Performance gates

| Gate | Scope | Threshold | Method |
|---|---|---|---|
| G-READ | `view`, `q`, `mem`, `status` on warm published data. `q` uses the indexed queries in `tests/perf/queries.sql`. | p50 at most 5 ms | `hyperfine -N --warmup 20 --runs 200`, median |
| G-ACK | `open`, `claim`, `check`, and the miss dispatch of `view`, against a warm `lysed` | p50 at most 15 ms to the printed job ID | Same |
| Cold | First execution after boot, and first request that socket-activates `lysed` | Reported, not gated | Same, without warmup |

The gates run on the reference hosts recorded in `tests/perf/hosts.toml`, one per supported host platform. `lyse status <job_id>` reads the published jobs snapshot. When the job is newer than the snapshot, the CLI asks `lysed` over the socket, and that request falls under G-ACK. In Wave 1, `lyse run` returns exit code 4 without contacting the daemon and falls under G-READ.

## 4. Storage, identity, and the claims overlay

### 4.1 Host state layout

`$LYSE_STATE` is `/var/lib/lyse` on Linux and `/var/db/lyse` on macOS. It is owned by root.

| Path | Owner, mode | Content |
|---|---|---|
| `/etc/lyse/trust.pub` | root, `0444` | Pinned host public key. |
| `trust/` | `lyse-trust`, `0700` | `claims.db` (write copy), signing key, host secret, `CHECKPOINT`, verifier image, trustd's own sample copies. |
| `trust-pub/` | `lyse-trust`, `0755` | `claims.db` (published snapshot, `0444`). |
| `daemon/` | `lyse-daemon`, `0700` | `jobs.db` and the per-workspace write copies of `facts.db`. |
| `pub/` | `lyse-daemon`, `0755` | `jobs.db` (published snapshot), `caps.tsv` (effective capability matrix). |
| `samples/` | `lyse-daemon`, `0755`, files `0444` | Content-addressed samples and slices. |
| `ws/<slice_sha256>/` | `lyse-daemon`, `0755` | `MANIFEST`, `facts.db` (published snapshot), `idx/`, `fn/`, `blob/`. |
| `ws/<slice_sha256>/out/` | `lyse-daemon:lyse-users`, `1770` | Spill files written by the CLI. |
| `run/` | per socket | `lysed.sock`, `trustd.sock`, `human.sock`. |

**INV-FS-1.** Inside a workspace, the agent can write only under `out/`. It cannot unlink, rename, or replace a database, a manifest, or a rendered file. *Test:* as an agent user, every write, unlink, and rename outside `out/` fails with a permission error.

**INV-FS-2.** No service process opens a path under `out/`. *Test:* a file-access trace of the full test suite shows no `open` of `out/` by `lysed`, `lyse-trustd`, or `lyse-vmm`.

### 4.2 Three SQLite stores

Readers and writers run under different UIDs. A WAL database needs every reader to write the `-shm` file, and a long reader can block a checkpoint. The design avoids both problems: writers keep a private write copy, and readers get immutable snapshots.

| Store | Writer | Content | Rebuildable |
|---|---|---|---|
| `claims.db` | `lyse-trustd` only | Append-only table `event`, plus tables `claim` and `check` derived from it. One store per host. | No. This is the durable asset. |
| `facts.db` | `lysed` only | Tables `meta`, `seg`, `fn`, `call`, `xref`, `str`, `imp`, `type`. One store per workspace. | Yes, from the sample. |
| `jobs.db` | `lysed` only | Durable job queue, job state, and the coalescing index. One store per host. | No, but loss only drops queued work. |

**INV-DB-1.** A published snapshot is produced in a temporary file in the destination directory, synced, and moved into place with `rename()`. After the rename, no process writes to that inode. A published snapshot uses the rollback journal format, and no `-wal` or `-shm` file ever exists beside it. *Test:* inspect the header and the directory after 1,000 publications under concurrent readers, and run `PRAGMA quick_check` on each snapshot.

**INV-DB-2.** Readers open snapshots with `immutable=1`. A reader needs no write permission anywhere and holds no lock that a writer waits on. *Test:* a reader that holds a snapshot open for 60 s does not delay 1,000 publications.

**INV-DB-3.** `lyse-trustd` is the only process that can write `claims.db`. `lysed` is the only process that can write `facts.db` and `jobs.db`. *Test:* file ownership and modes after install, plus a write attempt from each other UID.

**INV-DB-4.** The events in `claims.db` form a hash chain: `hash_i = SHA-256(hash_{i-1} || canonical(event_i))`. After each commit, `lyse-trustd` writes `trust/CHECKPOINT` with the sequence number, the head hash, and a signature, using an atomic rename. This file is outside the rollback domain of the database. At startup, `lyse-trustd` verifies the chain. If the database head is behind the checkpoint, or the chain does not contain the checkpoint hash, it refuses all writes and reports `E_ROLLBACK`. A database that is ahead of the checkpoint by the events of an interrupted commit is accepted. *Test:* restore an older copy of `claims.db` and confirm the refusal.

**INV-DB-5.** Every `TEXT` cell in `facts.db` is a canonical handle, an entry of the safe-token allowlist, an enum name, or a number. `facts.db` never contains raw target prose. *Test:* the leak suite of section 6.6 scans every cell of every corpus database against the handle grammar and the allowlist.

Publication is rate-limited. Defaults: `facts.db` at most once per 250 ms per workspace, `claims.db` and `jobs.db` at most once per 50 ms. The copy uses `clonefile` or `FICLONE` when the filesystem supports it.

The `seg` table stores `va`, `size`, `file_off`, `file_size`, permissions, a kind enum (including `bss`), and the offset of the slice inside the original file. The `str` and `imp` tables store the handle plus the numeric location and length of the underlying bytes. This is what lets `lyse mem` and handle dereference work without a parser.

### 4.3 Canonical identity

| Name | Definition |
|---|---|
| `binary_sha256` | SHA-256 of the file as submitted to `lyse open`. |
| `slice_id` | A deterministic selector of a slice inside that file: `-` for the whole file, or `macho:<cputype>:<cpusubtype>` in hex. Wave 2 adds container member selectors. |
| `slice_sha256` | SHA-256 of the slice bytes. It names the workspace. |
| `entry_va` | The entry virtual address of a function. |

- **Function identity** is `(binary_sha256, slice_id, entry_va)`. Attestations sign this triple, and idempotency keys include it.
- **Boundary authority** in Wave 1 is `lyse-disasm`. Results from other engines can add pseudocode. They cannot move a function entry.
- **Shared slices.** `(binary_sha256, slice_id)` determines the slice bytes, so the mapping to `slice_sha256` is a function. Each claim row stores the full identity and the `slice_sha256`. Rendering and queries select claims by `(slice_sha256, entry_va)`, so a claim made through one container applies to a byte-identical slice in another container.

**INV-ID-1.** `lyse-trustd` rejects a row that maps an existing `(binary_sha256, slice_id)` to a different `slice_sha256`. For attestations, the mapping is accepted only from the Zone 2B report of section 5.6. *Test:* submit a conflicting mapping over `trustd.sock` and observe the rejection.

**`fn_content_hash`, algorithm version 1.** It is defined as SHA-256 over the following, in order:

1. The domain string `lyse-fnhash-v1` and the ISA identifier.
2. The number of basic blocks that `lyse-disasm` assigns to the function.
3. For each basic block, sorted by start address: the block's offset from `entry_va`, its instruction count, and the normalized bytes of each instruction.

Normalization zeroes the position-dependent fields of an instruction: PC-relative displacements, branch and call targets, page-relative address pairs, and every operand field covered by a relocation or a chained fixup.

**INV-ID-2.** `fn_content_hash` is an attribute of a function and a transfer key. It is never part of the identity. It is stored with its algorithm version. *Tests:* (a) two byte-identical stubs at different addresses have equal hashes and distinct identities, and a claim on one does not appear on the other. (b) After a boundary refinement that changes the hash, every claim on that `entry_va` is still attached and visible. (c) The same function linked at two different base addresses has equal hashes.

**INV-ID-3.** An attestation counts as `Verified` only while the function's current `(algorithm version, fn_content_hash)` equals the attested pair. Otherwise the claim displays as `verified-stale` and ranks as `Evidenced` until a new check passes.

Wave 1 stores and indexes the transfer key. The transfer operation ships in Wave 2 under three fixed constraints: it applies only when the hash is unique in both slices, it never copies an attestation, and a transferred claim never exceeds `Evidenced`.

**INV-ID-4.** Every claim write carries a client idempotency key. The default key is the SHA-256 of the canonical request, which includes the identity, the kind, the value, and `base_rev` (the revision of the subject that the client saw). A retry with the same key returns the first result and creates no new revision. *Test:* send one claim 50 times and count one revision.

### 4.4 Claims, tiers, and precedence

A claim subject is `(function or data identity, kind)`. Every write appends a revision. Nothing is updated in place, and a retraction is a new event.

| Kind | Value format | Highest tier |
|---|---|---|
| `name` | Identifier matching `[A-Za-z_][A-Za-z0-9_]{0,63}` | `Evidenced`, or `Human` |
| `sig` | Prototype in the C declaration subset | `Evidenced` (ABI arity check), or `Human` |
| `type` | Struct or enum layout in the C declaration subset | `Evidenced` (offset check), or `Human` |
| `const` | Byte range and expected bytes in hex | `Verified` (`check --mode bytes`) |
| `impl` | Candidate C source, with stub spec and input domain | `Verified` (`check --mode bytes` or `equiv`) |
| `note` | At most 96 bytes from `[A-Za-z0-9 _.,:/()+-]`, plus an enum tag | `Guess`, or `Human` |

**INV-CLM-1.** No claim field accepts free prose. Every text field is parsed against the grammar of its kind and has a length cap. `lyse-trustd` rejects a claim that fails the grammar. An `impl` source is at most 64 KiB and is shown only through `lyse view claim@<id>` inside untrusted framing. *Test:* the leak suite submits injection strings in every field and confirms rejection or framing.

**Tiers.** The tier states which component vouches for the claim.

| Tier | Requirement | What must be compromised to forge it |
|---|---|---|
| `Guess` | A well-formed claim with no validated evidence. | Nothing. The agent can write it. |
| `Evidenced` | At least one validated evidence record: a passed mechanical check or a valid reference to a fact or trace row. | Zone 1B (`lysed`). |
| `Verified` | A signed attestation with verdict `pass`, produced through Zone 2B. | Zone 1A (`lyse-trustd`), or the verifier guest as described in section 10. |
| `Human` | A claim confirmed through the human channel. | The human's key or account. |

**Precedence** for the displayed value of a subject is `Human > Verified > Evidenced > Guess`. Within one tier, a claim without a failed check wins over a contradicted one, and then the latest revision wins.

**INV-CLM-2.** Precedence selects the displayed value only. It deletes nothing. When a `Human` claim wins, every conflicting claim and every failed check stays visible in `lyse view` and `lyse q`, and the trailer names the conflict. A `Human` claim does not gain `Verified` status, and it does not change the tier or the content of any attestation. Attestation rows are immutable and cannot be retracted by anyone. *Test:* place a `Human` name over a subject that has a `Verified` claim and a failed check, and confirm that all three appear.

**INV-CLM-3.** Rendered files in `fn/` and `idx/` contain no tier labels. Tier information is printed only by the CLI, in a trailer built from the claims snapshot. *Test:* `grep` for tier words over all rendered files of the corpus.

**Authority separation.**

**INV-AUTH-1.** No message on `lysed.sock` or `trustd.sock` can create a claim above `Evidenced`. `trustd.sock` accepts connections only from the `lyse-daemon` UID, checked by peer credentials. *Test:* the forgery suite sends requests for `Verified` and `Human` tiers over both sockets and observes rejections.

**INV-AUTH-2.** A `Verified` tier arises only from a verdict that `lyse-trustd` received on its own Zone 2B channel (section 5.6).

**INV-AUTH-3.** A `Human` claim needs a confirmation that no process under the agent UID can produce. Two paths satisfy this:

1. **Human-held key.** A key enrolled with `lyse-trust enroll-human` whose use needs physical presence or a passphrase: a Secure Enclave key with user presence, a FIDO2 key, or a passphrase-protected key file. This path is required when the agent runs under the same OS account as the human.
2. **Dedicated terminal channel.** `lyse-trust confirm <proposal_id>` connects to `human.sock`. `lyse-trustd` accepts it only from the operator UID named at install, which must differ from every UID in `lyse-users`. This path is valid only when the agent runs under a different OS account.

An agent can propose a human claim with `lyse claim --propose-human`. The proposal is stored at the tier it earns on its own and becomes `Human` only after confirmation. The confirmation tool shows the canonical claim inside untrusted framing. *Test:* the forgery suite drives every agent-reachable path, including a pseudo-terminal, and never obtains a `Human` claim.

**Mechanical checks at write time.** ABI arity for `sig`, field offsets for `type`, and byte constants for `const` are checked when the claim is written. Each check runs as an isolated worker job in Zone 2A. `lysed` sends the typed results with the claim, and `lyse-trustd` records them in `check`. A passed check raises the claim to `Evidenced`. A failed check is recorded, the claim stays at `Guess`, and it is marked as contradicted.

Agents may retract their own `Guess` and `Evidenced` claims. A human may retract any claim.

## 5. Security architecture

### 5.1 Adversaries

| # | Adversary | Goal | Main defenses |
|---|---|---|---|
| A1 | A malicious target binary | Exploit a parser, decompiler, or emulator. Inject instructions into the agent through target text. | Guests for all parsing (5.5 to 5.7), closed token schema (6). |
| A2 | A prompt-injected agent | Escape its sandbox, read keys, forge verdicts or `Human` claims. | UID separation, capped sockets, the human channel (4.4), attestations (7). |
| A3 | A compromised Zone 1B (`lysed`, `lyse-vmm`) or a compromised Zone 2A worker | Forge `Verified` results, reach other binaries, persist. | Zone 1A holds the key and launches Zone 2B itself (5.6). One VM per binary (5.5). |

A compromised `lyse-trustd` and a compromised root account are out of scope.

### 5.2 Roles and zones

| Zone | Process | UID | Handles target bytes | Holds secrets | Reachable by the agent |
|---|---|---|---|---|---|
| 1A | `lyse-trustd` | `lyse-trust` | Copies and hashes them as opaque bytes | Signing key, host secret | No |
| 1B | `lysed` | `lyse-daemon` | Copies ranges as opaque bytes | None | Through `lysed.sock` |
| 1B | `lyse-vmm`, one per Zone 2A or 3 VM | `lyse-vmm` | Passes them to the guest | None | No |
| 2A | Analysis guest: `lyse-guest`, `w-native`, `w-kuna`, `w-ghidra` | Guest users | Parses them | None | No |
| 2B | Verifier guest: `lyse-guest`, `w-verify` | Guest users, VMM under `lyse-verify` | Emulates them | Per-check seed | No |
| 3 | Detonation guest (Wave 2) | Guest users | Executes them | None | No |

Wave 1 has four roles: Zone 1A, Zone 1B, Zone 2A, and Zone 2B. Zone 3 arrives in Wave 2.

Services start through launchd on macOS and systemd on Linux. Each UID is a dedicated system user.

### 5.3 Zone 1A: `lyse-trustd`

`lyse-trustd` holds the Ed25519 signing key (`ed25519-dalek` 3.0), derives per-check seeds from the host secret with HMAC-SHA256, and is the only writer of `claims.db`.

**INV-1A-1.** `lyse-trustd` never parses target bytes. It copies and hashes them as opaque streams. Its dependency tree contains no binary-format parser, no disassembler, and no emulator. *Test:* a denylist check on `cargo tree -p lyse-trust`.

**INV-1A-2.** `lyse-trustd` links no VMM code. It starts `lyse-vmm` as a separate program. *Test:* `otool -L` or `ldd` shows no `libkrun`, and the dependency tree contains no `libkrun` binding.

**INV-1A-3.** The signing key and the host secret are readable only by the `lyse-trust` UID. *Test:* read attempts from the agent, `lyse-daemon`, `lyse-vmm`, and `lyse-verify` UIDs fail.

**Spawner.** The Zone 2B VMM runs under the UID `lyse-verify`, so that neither Zone 1B nor a compromised verifier VMM can reach the other or the key. `lyse-trustd` therefore has two processes. The main process runs as `lyse-trust`. A minimal spawner process accepts three typed messages from the main process, `SpawnVmm`, `KillVm`, and `ProveVmm` (see `docs/adr/0002-spawner-protocol.md`), and for each VM forks, switches to `lyse-verify`, sets no-new-privileges, and executes `lyse-vmm`. On Linux the spawner holds only `CAP_SETUID` and `CAP_SETGID`. On macOS it keeps root and runs under a Seatbelt profile. The spawner reads no target bytes and has no access to the key.

### 5.4 Zone 1B: `lysed` and `lyse-vmm`

**`lysed`** schedules and coalesces jobs, publishes `facts.db` and `jobs.db`, runs the trusted renderer `lyse-render`, and orchestrates Zone 2A and Zone 3. It validates every worker message against the closed schema of section 6 before it stores anything.

**`lyse-vmm`** is an unprivileged program. One process hosts one VM, because `krun_start_enter()` turns the calling process into the VM and does not return. It binds the `libkrun` C API behind the `Sandbox` trait:

```rust
pub trait Sandbox {
    fn tier(&self) -> IsolationTier;
    fn prove(&self) -> Result<Proof, Refusal>;
    fn launch(&self, spec: &VmSpec) -> Result<VmHandle, LaunchError>;
}
```

| Backend | Platform | Zones |
|---|---|---|
| `libkrun` | macOS (Hypervisor.framework), Linux (KVM) | 2A, 2B, 3 |
| Apple `container` | macOS 26 or later, detected at runtime | 2A and 3 only. It may serve 2B only after it passes every `INV-2B` test in CI. |
| Firecracker | Linux, Wave 2 | 3 |
| Lume | macOS, Wave 2 | 3 |
| Process jail | Linux, degraded tier only | 2A, 2B |

**INV-VMM-1.** On macOS, `lyse-vmm` is the only binary signed by lyse that carries the `com.apple.security.hypervisor` entitlement. It is signed ad hoc with `codesign` in the Nix `postFixup` phase. *Test:* `codesign -d --entitlements -` over every installed lyse binary.

**INV-VMM-2.** `lyse-vmm` runs inside a host confinement layer: a Seatbelt profile on macOS, and namespaces plus landlock on Linux. The profile grants the file descriptors it was given, the hypervisor device, and its one Unix socket. It grants no network. *Test:* from inside the profile, opening an unrelated file and opening a network socket both fail. The macOS combination of Seatbelt and Hypervisor.framework is spiked on day 1 (section 9.5).

**INV-VMM-3.** A guest root filesystem is a read-only disk image with a recorded SHA-256. No zone uses a writable virtio-fs passthrough of a host directory. *Test:* a guest write to the root device fails, and the image hash is unchanged after 100 jobs.

### 5.5 Zone 2A: analysis microVM

**INV-2A-1.** One VM serves exactly one `binary_sha256`. Two binaries never share a VM, and a VM has no device backed by another binary's sample. *Test:* jobs for two binaries produce two `lyse-vmm` processes, and each VM's device list names one sample.

**INV-2A-2.** The VM has no network interface, and libkrun's transparent socket impersonation (TSI) is off. The guest kernel is built without `CONFIG_INET` and without `CONFIG_IPV6`, and it carries no TSI patches. *Test:* a guest program calls `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` and both fail. The test runs in CI for every backend and every image.

**INV-2A-3.** The only IPC is one vsock port, mapped to one Unix socket that `lysed` owns and that is unique to the VM. *Test:* a guest connection to any other vsock port fails.

**INV-2A-4.** The sample is read-only (INV-OPEN-2). Scratch space is a tmpfs with a quota (default 1 GiB) that disappears with the VM. *Test:* filling the scratch returns `ENOSPC` and leaves the host unaffected.

**INV-2A-5.** Every worker process runs under `lyse-jail` with a profile for its kind. *Test:* each profile has a test that attempts the denied system calls.

| Profile | Workers | Rules |
|---|---|---|
| `strict-rust` | `w-native`, `w-kuna`, and each pooled `kuna` process | A seccomp allowlist for a static Rust program. No `execve` after start, no executable mappings after start, no sockets. |
| `jvm-decompiler` | `w-ghidra` | Adds what OpenJDK needs: JIT mappings and `clone3`. `execve` is allowed, and landlock limits executable paths to the JDK and the Ghidra `decompile` binary in the read-only image. No sockets. |

`lyse-guest` is the guest init. It starts each worker and each pooled `kuna` process through `lyse-jail`. VMs are stopped after an idle timeout. The number of live VMs is capped, and jobs of an evicted VM return to `queued`.

### 5.6 Zone 2B: ephemeral verifier microVM

Zone 2B runs `w-verify`. Its image contains `icicle-vm`, the SLEIGH specs, a pinned `clang` with freestanding headers, `lyse-disasm`, and `proptest`.

**Launch sequence.** `lysed` forwards only a claim ID and a mode enum. Everything else comes from `lyse-trustd`'s own state.

1. `lyse-trustd` appends a `check_requested` event with a fresh 256-bit nonce.
2. It makes its own copy of the sample under `trust/`, hashes the copy, and rejects the request when the hash differs from the claim's `binary_sha256`.
3. It hashes the verifier image file and opens the kernel, the image, and the sample copy. All three files are in directories that only `lyse-trust` can write.
4. Its spawner starts a `lyse-vmm` instance under `lyse-verify` and passes the three file descriptors. The vsock port maps to a Unix socket in a directory owned by `lyse-trust`.
5. Over that channel it sends the nonce, the seed, the identity, the claim content, and the check spec.
6. `w-verify` extracts the slice by `slice_id`, recomputes `slice_sha256` and `fn_content_hash`, runs the check, and returns one typed verdict message that echoes the nonce.
7. `lyse-trustd` validates the message, signs the attestation, appends it, updates the tier, publishes the snapshot, and kills the VM.

**INV-2B-1.** One VM serves one check and is then destroyed. No state survives between checks. *Test:* a marker file written in one check is absent in the next.

**INV-2B-2.** `lyse-trustd` accepts a verdict only on the Zone 2B channel it created for that nonce. A verdict offered on `trustd.sock`, on `lysed.sock`, or from a Zone 2A VM is rejected. *Test:* forgery suite.

**INV-2B-3.** Zone 1B cannot substitute the verifier image, the kernel, or the sample of a check, because `lyse-trustd` hashes and opens them itself from its own directories. *Test:* with `lysed` replaced by a hostile stub that swaps every file it can write, attestations still bind the hashes of the files that `lyse-trustd` used.

**INV-2B-4.** The agent and Zone 2A have no channel to a Zone 2B VM. INV-2A-2 and INV-2A-4 also hold for Zone 2B. Its only IPC is one vsock port, mapped to a Unix socket that `lyse-trust` owns. *Test:* the INV-2A-2 and INV-2A-4 tests run against the verifier image, and a connection attempt to the verifier socket from the agent and `lyse-daemon` UIDs fails.

**INV-2B-5 (candidate isolation).** `w-verify` runs three kinds of processes, each under `lyse-jail`: the harness, one emulator for the target function, and one emulator for the candidate. The candidate is compiled by `clang` for the exact target triple and data model (LLP64, LP64, or ILP32) and runs inside its own `icicle-vm` instance in its own process. It never runs natively and never shares a process with the harness. The seed exists only in the harness process. The candidate receives concrete inputs and nothing else. *Test:* a candidate that scans its whole emulated address space, and a deliberately compromised candidate emulator process that scans its own memory, find neither the seed nor the target's outputs.

**INV-2B-6.** The candidate's emulated address space maps the target's non-executable data segments and never maps the target's executable segments. A candidate cannot pass by interpreting the original code. *Test:* a candidate that reads the address of the target function faults.

**INV-2B-7.** `w-verify` recomputes `fn_content_hash` from the sample. When it differs from the value in the claim, the verdict is `inconclusive` with reason `fn_hash_mismatch`.

### 5.7 Zone 3: detonation VM (Wave 2)

Zone 3 executes the target in a disposable VM that reverts after each run.

| Target | Backend |
|---|---|
| Linux ELF | A cold `libkrun` or Apple `container` VM on any host. Firecracker with snapshots on Linux. |
| macOS Mach-O | Lume with telemetry off, using a macOS image that the user provisions. |

**INV-3-1.** Evidence from Zone 3 raises a claim to `Evidenced` at most. Zone 3 cannot mint a `Verified` attestation. This can change only by a recorded decision that defines a same-ISA verifier path launched by `lyse-trustd`.

All Zone 3 output passes through the closed schema of section 6. Program output from the target is stored as blobs and referenced by handle.

### 5.8 Isolation tiers and hosts without virtualization

Some hosts have no `/dev/kvm`, no Hypervisor.framework access, or no root for dedicated UIDs. Cloud ARM VMs and CI runners are common cases. lyse never downgrades silently.

| Tier | Requirements |
|---|---|
| `microvm-strict` | Hardware virtualization usable by `lyse-vmm`. Dedicated UIDs for `lyse-trust`, `lyse-daemon`, `lyse-vmm`, and `lyse-verify`, all different from the agent UID. Every invariant of sections 5.3 to 5.6 proven by `Sandbox::prove()`. |
| `process-jailed-degraded` | Linux host only. Workers run directly on the host under `lyse-jail` with user, PID, mount, network, and IPC namespaces, landlock, and seccomp. No network inside the jail. |

In the degraded tier, each "VM" in the Zone 2A and Zone 2B invariants is one jailed process tree, and the vsock port is a Unix socket pair inherited by that tree. The root filesystem is a read-only landlock view of the guest closure. The `AF_INET` test of INV-2A-2 passes because the seccomp profiles deny `socket()`. `lyse-trustd` still launches Zone 2B itself, through its spawner.

**INV-TIER-1.** `Sandbox::prove()` runs the self-tests of the declared tier at daemon start. A backend that cannot prove its tier refuses to launch. When no tier can be proven, every worker operation returns `unsupported`. On a macOS host without Hypervisor.framework access, only read verbs over existing workspaces work. *Test:* run with virtualization disabled and observe the degraded tier on Linux and `unsupported` on macOS.

**INV-TIER-2.** The tier appears in the footer of every response (INV-OUT-2) and in every attestation. `lyse-trustd` determines the tier of an attestation from its own `prove()` result, not from `lysed`. A degraded attestation displays as `verified(degraded)`. When two `Verified` claims conflict, the strict one wins.

**INV-TIER-3.** Without UID separation between the agent and `lyse-trust`, the signing key cannot be protected. In that configuration `lyse check` returns the verdict `unsupported`, no attestation is signed, and claims stop at `Evidenced`. *Test:* a single-UID install never produces an attestation.

## 6. Closed typed-token redaction

This section defends against the injection class in which text derived from the target reaches the model as instructions (arXiv 2605.30667).

### 6.1 Scope

**INV-RED-1.** Every message type from Zone 2A, Zone 2B, Zone 3, and `lldb-dap`, every error, and every claim has a closed schema in `lyse-proto`. The host rejects a message with an unknown type, an unknown field, an out-of-range enum value, or a size above its cap. Decoders are hand-written, forbid `unsafe`, and are fuzzed in CI.

### 6.2 Token IR

Workers describe pseudocode and disassembly as a stream of typed tokens.

| Token kind | Payload |
|---|---|
| `Keyword`, `Operator`, `Punct`, `Layout` | Enum value |
| `Mnemonic`, `Register` | Index into a host table generated from the pinned disassembler version |
| `Number` | Value, width, radix |
| `Local`, `Label` | Slot or ordinal. The host generates the display name. |
| `FnRef`, `DataRef` | Virtual address |
| `TypeRef`, `FieldRef` | Type ID, offset |
| `StrRef`, `SymRef` | Handle |
| `SafeToken` | Index into the allowlist |
| `Diag` | Enum code for an engine warning |

**INV-RED-2.** There is no token kind that carries a string literal or any other free bytes for display. Engine comments are dropped. *Test:* the token enum is checked in review by a compile-time test that lists its variants and their payload types.

### 6.3 Handles and the allowlist

Every string derived from the target, and every symbol, import, type, field, selector, and section name, becomes a canonical handle.

```
str@<loc>#<hash>      sym@<loc>#<hash>
```

- `<hash>` is the first 12 hex digits of the SHA-256 of the raw bytes.
- `<loc>` generalizes across formats:

| Form | Meaning | Wave |
|---|---|---|
| `0x401230` | Virtual address | 1 |
| `fo:0x9a40` | File offset, for entities with no virtual address such as debug-info names | 1 |
| `cp:42` | JVM constant-pool index | 2 |
| `us:0x1a0` | .NET user-string heap offset | 2 |
| `ro:0x120` | Read-only data offset in JS or WASM | 2 |

**INV-RED-3.** A name is shown as text only when it matches the trusted library-signature allowlist that ships with lyse. A worker selects an allowlisted name by index. It never sends the bytes of the name. *Test:* a hostile worker that sends arbitrary indexes can produce only allowlisted names or a rejection.

### 6.4 Rendering and errors

**INV-RED-4.** `lyse-render` on the host produces all display text from trusted enums, host tables, numbers, handles, and claim values that passed the grammar of section 4.4. *Test:* leak suite.

**INV-RED-5.** Worker stderr and diagnostics stay inside the guest and vanish with it. Host errors expose typed enum codes with numeric details only. Release builds contain no option that forwards a guest console to the host. *Test:* leak suite on malformed targets that trigger every error path.

### 6.5 Intentional disclosure

- `lyse mem` prints hex only, with no ASCII gutter. The flag `--ascii` is an intentional disclosure and follows the framing rules below.
- `lyse view str@...` or `lyse view sym@...` dereferences a handle. The CLI reads the byte range recorded in `facts.db` from the sample or from `blob/`, and prints it inside untrusted framing.

**INV-RED-6.** Dereferenced text is escaped, capped, and framed by `lyse-frame`. Every byte outside printable ASCII, plus `\`, `<`, and `>`, is printed as `\xNN`. The default cap is 512 bytes and the maximum is 4096. *Test:* a string that contains the closing delimiter cannot end the frame.

```
<<lyse:untrusted kind=str len=37 sha=ab12cd34ef56>>
...escaped bytes...
<<lyse:end ab12cd34ef56>>
```

`facts.db` holds handles only (INV-DB-5), so `lyse q` cannot bypass redaction. Claims hold structured, capped fields only (INV-CLM-1), so an injection cannot persist across sessions.

### 6.6 Unique-marker leak test

**INV-RED-7.** Every engine adapter and every format adapter must pass the leak suite before it is enabled. The suite builds targets that embed a unique random marker in every target-controlled channel: string literals, symbol names, import names, section names, type and field names, selectors, debug paths, producer strings, comments in script formats, and malformed fields that trigger errors. It then runs the full pipeline and searches for the marker, in UTF-8 and UTF-16, in every output channel: stdout and stderr of all eight verbs, `fn/`, `idx/`, `MANIFEST`, every cell of `facts.db`, the jobs and claims snapshots, and host logs. The marker may appear only in the output of an explicit handle dereference and of `lyse mem --ascii`. Any other occurrence fails the build. *Test:* `just leak`.

## 7. Verification attestations and epistemic rules

### 7.1 Attestation payload

An attestation is an Ed25519 signature over the domain string `lyse-attest-v1` followed by the canonical payload. The payload is a length-prefixed binary encoding with the fields below in this fixed order.

| Field | Meaning | Source |
|---|---|---|
| `schema_version` | Payload schema version | Constant |
| `key_id` | First 16 bytes of the SHA-256 of the public key | trustd |
| `nonce` | Fresh 256-bit value for this check | trustd |
| `binary_sha256` | Hash of trustd's sample copy | trustd, computed |
| `slice_id` | Slice selector | Claim |
| `entry_va` | Function entry | Claim |
| `fn_content_hash` | Algorithm version and hash | Recomputed in Zone 2B |
| `claim_hash` | SHA-256 of the canonical claim revision, including candidate source | trustd, computed |
| `verifier_image_hash` | SHA-256 of the verifier root image | trustd, computed |
| `sleigh_spec_hash` | Hash of the SLEIGH specs in the image | Image manifest pinned by `verifier_image_hash` |
| `check_spec_hash` | Hash of the mode, the observable set, and all policy constants | trustd |
| `stub_spec_hash` | Hash of the stub definitions for external calls | Claim |
| `input_domain_hash` | Hash of the input generators and constraints | Claim |
| `seed_commitment` | `SHA-256("lyse-seed-v1" \|\| seed)` | trustd |
| `target_arch_abi` | Target triple and data model | Zone 2B |
| `isolation_tier` | `microvm-strict` or `process-jailed-degraded` | trustd `prove()` |
| `evidence_zones` | Zones that contributed. Always `[2B]` in Wave 1. | trustd |
| `coverage` | Basic blocks hit and total blocks of the function | Zone 2B |
| `assumptions` | Sorted list of typed assumption codes | Zone 2B and claim |
| `verdict` | `pass`, `fail`, `inconclusive`, or `unsupported` | Zone 2B, validated by trustd |

The seed is `HMAC-SHA256(host_secret, "lyse-seed-v1" || nonce || claim_hash || check_spec_hash || input_domain_hash)`. The harness in `w-verify` uses it to seed `proptest`. It is never stored and never shown to the agent. `lyse-trustd` can derive it again for an audit replay.

**INV-ATT-1.** Every verdict is signed and recorded, including `fail`, `inconclusive`, and `unsupported`. Only `pass` raises a claim to `Verified`.

**INV-ATT-2.** `lyse-trustd` rejects a verdict whose nonce is unknown, was already used, or does not match the channel. Nonces are stored in `claims.db` under a unique constraint. *Test:* forgery suite, replay case.

**INV-ATT-3.** `lyse-trustd` recomputes the pass conditions from the typed numbers in the verdict message. A message that says `pass` with coverage below the threshold, or with a non-zero count of unsupported instructions, is recorded as `inconclusive`.

**INV-ATT-4.** Changing any single payload field invalidates the signature check in `lyse-cli`. *Test:* forgery suite, one mutation per field.

### 7.2 Verdict semantics

| Verdict | Meaning |
|---|---|
| `unsupported` | Decided before any input runs. The capability matrix has no supported path for this target and mode. |
| `inconclusive` | The check ran and cannot decide. Reasons are typed: `low_coverage`, `fp_simd`, `unsupported_insn`, `budget_exhausted`, `unstubbed_call`, `fn_hash_mismatch`. |
| `fail` | A divergence was observed. |
| `pass` | All pass conditions below hold. |

### 7.3 Epistemic rule for `equiv`

`pass` establishes that the target function and the candidate agree on the recorded test corpus and on the recorded observables. It is not an unqualified mathematical proof of equivalence, and no lyse output may describe it as one.

The observables are: return values, out-buffers, written pages, the sequence of stub calls with their arguments, and faults.

Pass conditions, all required:

1. Every generated case agrees on every observable. The default corpus is 1024 generated cases plus the boundary cases of the input domain.
2. The target side executed zero instructions that the lifter does not support.
3. Block coverage of the target function is at least the policy threshold `min_block_coverage` (default 0.90). The denominator is every basic block that `lyse-disasm` assigns to the function. The agent cannot set this threshold.
4. No executed target instruction belongs to the floating-point or SIMD class. Such a path returns `inconclusive` with reason `fp_simd`.

The stub spec and the input domain come from the claim. They narrow what the check proves, so they are hashed into the attestation and listed in `assumptions`. The CLI prints the assumption count beside every `Verified` label.

### 7.4 `bytes` mode in Wave 1

`lyse check --mode bytes` uses direct byte-range checks with the `object` crate inside Zone 2B.

- For a `const` claim: the bytes at the claimed range equal the claimed bytes. The attestation sets `entry_va` to the start of the range, `fn_content_hash` to the SHA-256 of the range bytes under the algorithm tag `range-v1`, and `coverage` to `0/0`.
- For an `impl` claim: the compiled candidate's function bytes equal the target function's bytes after the operand fields listed in the candidate object's relocation table are zeroed on both sides. Only an exact match passes.

Fuzzy scoring and structured diffs need `objdiff-core`, which is deferred to Wave 2.

### 7.5 Stingy failure feedback

**INV-ATT-5.** On `fail`, the agent receives the first diverging input in hex, the kind of the diverging observable, and the target-side program counter of the instruction that produced it. It never receives the expected output, the target's observables, or the seed. *Test:* the leak suite searches failure output for the target's return values.

The goal is that a candidate is fixed by correcting its logic, not by memorizing outputs. Checks are rate-limited (default 60 per workspace per hour).

## 8. Engine router, capability matrix, and clean-room components

### 8.1 Capability matrix

The matrix is keyed by `(host_os_isa, guest_os_isa, target_format_isa, operation)` and returns `supported`, `degraded`, or `unsupported`. A `degraded` cell always carries typed reason codes.

**INV-CAP-1.** A cell is `supported` or `degraded` only when a named conformance test for that exact key passes in CI. Every other cell is `unsupported`. The effective matrix of a host is published in `pub/caps.tsv` and printed by `lyse status`. *Test:* the matrix source lists a test name per non-`unsupported` cell, and CI fails when a listed test is missing.

Wave 1 host and guest pairs: `macos-arm64` with a `linux-arm64` guest, `linux-arm64` with a `linux-arm64` guest, and `linux-x86_64` with a `linux-x86_64` guest. The planned cells below are the same for all three pairs. A planned cell ships as shown only when its conformance test passes.

| Target | `index` | `disasm` | `decomp-fast` | `decomp-deep` | `mech-check` | `check-bytes` | `check-equiv` | `run` |
|---|---|---|---|---|---|---|---|---|
| `elf-x86_64` | supported | supported | supported | supported | supported | supported | supported | unsupported |
| `elf-aarch64` | supported | supported | supported | supported | supported | supported | supported | unsupported |
| `macho-x86_64` | supported | supported | supported | supported | supported | supported | supported | unsupported |
| `macho-arm64` | supported | supported | supported | supported | supported | supported | supported | unsupported |
| `macho-arm64e` | supported | supported | supported | supported | supported | supported | degraded (`pac_ignored`) | unsupported |
| `pe-x86_64` | supported | supported | supported | supported | supported | degraded (`const_only`) | degraded (`abi_subset`) | unsupported |
| Any other target | unsupported | unsupported | unsupported | unsupported | unsupported | unsupported | unsupported | unsupported |

### 8.2 Tier ladder

| Tier | Budget | Engine | Output |
|---|---|---|---|
| T0 | Under 2 s per binary | `object`, `gimli`, `macho-unwind-info`, lyse's chained-fixup and PAC parser, string scan, packer detection | Segments, imports, strings, symbols, unwind entries, slice table |
| T1 | Seconds per binary | `lyse-disasm` on `iced-x86` and `yaxpeax-arm`, with `lancelot-flirt` to mark and filter library functions | Function boundaries, calls, xrefs, `fn_content_hash`, assembly |
| T2 | 10 to 100 ms per function | A pool of pinned `kuna` CLI processes run with `--json`, wrapped by `w-kuna` | Fast pseudocode on demand |
| T3 | Background, never blocking | Late Wave 1: `w-ghidra`, a Java script that serves JSON-RPC over stdio from headless Ghidra. Wave 2: `engines/ida` and `engines/binja`. | Deep pseudocode, cached |
| T4 | Wave 2 | Zone 3 with `lldb-dap`, on Lume or Firecracker | Scripted traces |

Routing rules:

1. `lyse open` runs T0 and T1 for the whole slice. Their completion is what the `open` job waits for.
2. A `lyse view` miss for pseudocode requests T2 for that one function.
3. T3 fills a cache in the background for application functions, ordered by call-graph centrality. A T3 result raises `c_need_gen` for its function, so the next view shows it.
4. Library functions matched at T1 are excluded from T2 and T3 unless the agent views one explicitly.

### 8.3 Clean-room components

Six components are written by this project from public specifications and public API documentation. No code is copied from GPL or source-available implementations. Each one has a `PROVENANCE.md` that lists the references used.

| # | Component | Lives in |
|---|---|---|
| 1 | Loader, ABI setup, and stub harness for `icicle-vm` | `w-verify` |
| 2 | `lyse-render`, the trusted renderer | `lyse-render` |
| 3 | Mach-O chained fixups, PAC pointer formats, and code-signature SuperBlob parsing | `w-native` |
| 4 | Extractors for ASAR, Electron fuses, Node SEA, Bun, Deno, and PyInstaller | Wave 2 `w-js` and `w-py` |
| 5 | The `libkrun` C FFI binding and the guest seccomp-bpf filters | `lyse-vmm`, `lyse-jail` |
| 6 | The Ghidra Java JSON-RPC script and a Rust `lldb-dap` client | `w-ghidra`, Wave 2 `lyse-trace-dap` |

For component 5, the Step 2 spike compares the Rust crate generated by `libkrun` with a thin hand-written C FFI and keeps the one with the smaller dependency tree that exposes `krun_set_kernel()` and the explicit vsock configuration.

## 9. Workspace layout, Nix build, and roadmap

### 9.1 Directory and crate layout

There are two Cargo workspaces. The root workspace holds host code and builds natively on macOS ARM64 and on Linux. The `guest/` workspace holds Linux guest code. The root workspace excludes `guest/`, `engines/`, and `sidecars/`, so `cargo build` and `cargo test` at the root never touch a Linux-only crate.

```
lyse/
├── Cargo.toml                 # host workspace
├── Cargo.lock
├── deny.toml
├── flake.nix
├── flake.lock
├── Justfile
├── docs/
│   ├── ARCHITECTURE.md
│   └── adr/
├── licenses/
│   ├── audit.tsv              # per-dependency source license audit (INV-LIC-3)
│   └── artifacts.toml         # non-Cargo artifact manifest (INV-LIC-5)
├── crates/                    # host workspace members
│   ├── lyse-proto/            # lib: wire types, token IR, handles, enums, matrix
│   ├── lyse-frame/            # lib: untrusted-text framing
│   ├── lyse-render/           # lib: trusted renderer
│   ├── lyse-cli/              # bin: lyse
│   ├── lyse-daemon/           # bin: lysed
│   ├── lyse-trust/            # bins: lyse-trustd, lyse-trust
│   ├── lyse-vmm/              # bin: lyse-vmm
│   └── lyse-bench/            # bin: lyse-bench
├── guest/                     # Linux guest workspace
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── crates/
│   │   ├── lyse-jail/         # bin: namespace, landlock, seccomp launcher
│   │   ├── lyse-guest/        # bin: guest init and vsock supervisor
│   │   ├── lyse-disasm/       # lib: boundaries, fn_content_hash
│   │   ├── w-native/          # bin: T0 and T1, mechanical checks
│   │   ├── w-kuna/            # bin: T2 adapter
│   │   ├── w-verify/          # bin: Zone 2B verifier
│   │   └── w-ghidra/          # bin and Java script: T3 adapter
│   └── formats/               # Wave 2 format workers
├── engines/                   # Wave 2, one separate workspace each
│   ├── ida/
│   ├── binja/
│   ├── libafl/
│   └── ebpf/
├── sidecars/                  # Wave 2 or later, optional, out of process
│   ├── w-smt/
│   ├── angr/
│   └── speakeasy/
├── nix/                       # kernel, guest images, verifier image, codesign
└── tests/
    ├── perf/                  # hyperfine gates, lyse-cli.deps, hosts.toml
    ├── leak/                  # unique-marker suite
    ├── forgery/               # attestation and tier forgery suite
    └── corpus/                # corpus manifest with hashes
```

| Workspace | `default-members` |
|---|---|
| Root (host) | `lyse-cli`, `lyse-daemon`, `lyse-trust`, `lyse-vmm`, `lyse-bench` |
| `guest/` (Linux) | `lyse-jail`, `lyse-guest`, `w-native`, `w-kuna`, `w-verify`, `w-ghidra` |

Library crates are members of their workspace and build as dependencies of the default members. Guest crates use `lyse-proto` from the root workspace as a path dependency.

**INV-WS-1.** `cargo build` and `cargo test` at the repository root succeed on macOS ARM64 with no Linux toolchain. *Test:* CI job on a macOS ARM64 runner.

### 9.2 Nix build

- The flake builds the host packages for `aarch64-darwin`, `aarch64-linux`, and `x86_64-linux`.
- The guest kernel, the Zone 2A image, and the verifier image are built for `aarch64-linux` and `x86_64-linux`. On a macOS host, they are built through an `aarch64-linux` builder.
- On Linux hosts the guest workspace is also built for the host system, so the degraded tier can run the workers under `lyse-jail`.
- The macOS package signs `lyse-vmm` in `postFixup` (INV-VMM-1).

**INV-NIX-1.** After the fixed-output inputs are fetched, `nix build --offline` builds every package and image. *Test:* `just offline-build` in CI.

**INV-NIX-2.** Guest images are reproducible. Two independent builds of the verifier image give the same `verifier_image_hash`. *Test:* build twice on different machines and compare.

### 9.3 Wave 1 scope notes

- `lyse run` reports `unsupported` (exit code 4) until `lyse-trace-dap` lands in Wave 2 with `lldb-dap` in Zone 3.
- `lyse check --mode bytes` uses direct `object` byte-range checks (section 7.4). `objdiff-core` is deferred to Wave 2.
- `w-ghidra` is the last Wave 1 deliverable. T0 to T2 do not depend on it.
- The transfer of claims by `fn_content_hash` is Wave 2. Wave 1 stores the key.

### 9.4 Wave 2 scope

Format workers in `guest/formats/`. Each one is gated by the leak suite (INV-RED-7) and by matrix conformance tests (INV-CAP-1).

| Worker | Content |
|---|---|
| `w-js` | `oxc`, `webcrack` in static mode with no evaluation of target code, and `wakaru` once its pin passes the source-license audit of INV-LIC-3. Includes the clean-room extractors of section 8.3. |
| `w-apple` | Objective-C and Swift metadata, entitlements. |
| `w-dex` | `jadx` as the primary engine, `ddc` as the secondary. |
| `w-dotnet` | `ilspycmd` as the primary engine, `dotscope` as the secondary. |
| `w-jvm` | Class files and archives. |
| `w-py` | Python bytecode and PyInstaller archives. |
| `w-go` | Go metadata and symbols. |
| `w-wasm` | WebAssembly modules. |
| `w-yara` | Rule matching. |
| `w-firmware` | Firmware images, with `unblob` as an optional sidecar. |

Separate workspaces: `engines/ida`, `engines/binja`, `engines/libafl`, and `engines/ebpf`. Vendor engines are provided and licensed by the user, and they are read-only producers of facts (NG-3).

Optional sidecars under INV-LIC-6: `w-smt` using `z3` from nixpkgs, `angr`, and `speakeasy`.

Also in Wave 2: Zone 3 and T4, `lyse-trace-dap`, `objdiff-core` for `bytes` mode, claim transfer, and the optional single-tool `lyse(command)` shim.

### 9.5 Wave 1 build order and gates

Steps run in this order. A step is complete when its acceptance gates pass in CI. A kill gate names the result that stops the step and what happens then.

| Step | Deliverable | Acceptance gates | Kill gate |
|---|---|---|---|
| 1 | Both workspaces, `lyse-proto`, `lyse-frame`, `deny.toml`, the license audit, and the `lyse-cli` read path over synthetic snapshots. On day 1, a time-boxed spike boots a `libkrun` VM from an ad hoc signed process inside a Seatbelt profile on macOS. | INV-LIC-1 to 7. INV-CLI-1. G-READ at most 5 ms p50 on every reference host. INV-WS-1. | G-READ above 5 ms after the dependency tree is minimal: stop and open change control on the read path. Seatbelt and Hypervisor.framework cannot coexist: macOS work stops and change control decides the macOS confinement. Linux work continues. |
| 2 | `lyse-vmm` with the `Sandbox` trait, the external kernel through `krun_set_kernel()`, read-only hashed images, vsock, `lyse-guest`, `lyse-jail` with both profiles, and the Nix images. Includes the FFI comparison of section 8.3. | INV-LIC-4. INV-VMM-1 to 3. INV-2A-1 to 5. INV-NIX-1 and 2. INV-TIER-1. Cold VM start is measured and reported. | The kernel cannot be loaded without `libkrunfw`, or the `AF_INET` test cannot be made to fail closed: stop and open change control on the VMM backend. |
| 3 | `lysed`, `jobs.db`, the sample store, `w-native` with T0 and T1, `lyse-disasm`, `facts.db` publication, and the verbs `open`, `status`, `q`, `mem`. | G-ACK at most 15 ms p50. INV-JOB-1 and 2. INV-OPEN-1 to 3. INV-DB-1 to 3. INV-FS-1 and 2. INV-ID-2. DWARF boundary recall at least 0.95 per ISA: on stripped copies of the corpus, the share of DWARF subprogram entry addresses present as `fn.entry_va`. Precision is reported. T0 under 2 s on the corpus median binary. The matrix cells for `index` and `disasm` pass INV-CAP-1. | Recall below 0.90 at the end of the step's time box: open change control on the boundary authority. |
| 4 | The token IR, `lyse-render`, handles, the allowlist, `lyse view` with the miss protocol, and the leak suite. | INV-RED-1 to 7. INV-DB-5. INV-GEN-1 to 3. INV-OUT-1 to 3. The leak suite reports zero marker occurrences outside intentional disclosure. | Any channel that cannot be closed: the adapter that feeds it stays disabled. A leak in T0 or T1 stops the step. |
| 5 | `w-kuna` with the T2 pool, on-demand materialization, and coverage reporting. | T2 p50 within 10 to 100 ms per function on the corpus. `w-kuna` passes the leak suite. The matrix cells for `decomp-fast` pass INV-CAP-1. | T2 p50 above 1 s per function, or `kuna` fails its license audit: T2 is removed from Wave 1 and T3 becomes the only pseudocode tier. |
| 6 | `lyse-trustd` with its spawner, `claims.db`, the verbs `claim` and `check`, mechanical checks, `w-verify`, and attestations. | INV-1A-1 to 3. INV-DB-4. INV-CLM-1 to 3. INV-AUTH-1 to 3. INV-2B-1 to 7. INV-ATT-1 to 5. INV-ID-1, 3, and 4. INV-TIER-2 and 3. The matrix cells for `mech-check`, `check-bytes`, and `check-equiv` pass INV-CAP-1. The forgery suite obtains zero forged `Verified` attestations and zero forged `Human` claims. | Any forgery that the design cannot close: `check` ships disabled and claims stop at `Evidenced` until change control resolves it. |
| 7 | `w-ghidra` as background T3, then the `lyse-bench` evaluation and the release gates. | `w-ghidra` passes the leak suite and runs under the `jvm-decompiler` profile on a kernel without `CONFIG_INET`. The matrix cells for `decomp-deep` pass INV-CAP-1. All earlier gates still pass. `lyse-bench` on the function-reconstruction set compares three arms: lyse, a plain CLI baseline, and REA. Required: the lyse arm reaches at least the `equiv` solve rate of the better baseline, with at least 30% fewer tokens per solved task and no higher median latency per solved task. | The JDK cannot run under INV-2A-2: T3 is deferred to Wave 2 and the invariant stands. The lyse arm shows no lift in solve rate, tokens, or latency after the step's time box: Wave 2 does not start. |

Each suite has a `Justfile` recipe: `just perf`, `just leak`, `just forgery`, `just license-audit`, `just offline-build`, and `just bench`. Recipes print a short summary on success and full diagnostics on failure.

## 10. Residual risks

These risks are accepted. Each one is stated so that no output overstates what lyse proves.

| # | Risk | Bound |
|---|---|---|
| R-1 | A compromised `lysed` can publish false facts, false renderings, and injected text, and can forge evidence up to `Evidenced`. | It cannot forge `Verified` or `Human`, read the key, or alter the claims log. Redaction guarantees hold against A1 and against compromised Zone 2A workers. They do not hold against a compromised Zone 1B. |
| R-2 | A target that exploits `icicle-vm` inside the target emulator process could report false observables. Together with a colluding candidate, this could produce a false `pass`. | The emulator processes are jailed and separate, the VM is fresh per check, `icicle-vm` is pinned, and the attestation binds the image hash so affected verdicts can be found and revoked by a later decision. |
| R-3 | A compromised worker can choose among allowlisted names and can report wrong but well-formed facts. | The channel carries no free text. Wrong facts are bounded by the tier system. |
| R-4 | `equiv` passes are bounded by the corpus, the stubs, and the input domain. | The attestation records all three, and section 7.3 forbids describing a pass as a proof. |
| R-5 | Hex output of `lyse mem` carries target bytes that a model could decode. | The agent must ask for a specific address. No lyse output decodes the bytes without the framing of INV-RED-6. |
