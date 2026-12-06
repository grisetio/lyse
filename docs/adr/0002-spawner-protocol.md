# ADR-0002: The Zone 1A spawner accepts three message types

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-06 |
| Changes | `docs/ARCHITECTURE.md` section 5.3 (Spawner), `crates/lyse-trust/src/spawner.rs`, `crates/lyse-trust/src/bin/lyse-trust-spawner.rs` |

## Context

Section 5.3 said that the minimal spawner "accepts one message type from the main process, forks, switches to `lyse-verify`, sets no-new-privileges, and executes `lyse-vmm`". That one message starts a Zone 2B VM.

Two invariants need the spawner to do more than start VMs:

- **INV-2B-1.** One VM serves one check and is then destroyed. `lyse-trustd` must be able to destroy a VM that overruns its check or that it abandons on an error path. The VM process runs under the `lyse-verify` UID, and `lyse-trustd` runs under the `lyse-trust` UID. `kill(2)` from one unprivileged UID to a process of another UID fails with `EPERM`, so `lyse-trustd` cannot `SIGKILL` its own VMs. Only the spawner, which forked them and keeps the privilege to switch UIDs, can kill and reap them.
- **INV-TIER-2.** `lyse-trustd` determines the tier of an attestation from its own `prove()` result, not from `lysed`. A `prove()` run as `lyse-trust` would test the wrong process: the VMs run as `lyse-verify`, under the Seatbelt profile on macOS or no-new-privileges with Landlock and seccomp on Linux. The tier must therefore come from `lyse-vmm --prove` executed exactly the way a check VM is executed, which only the spawner can do.

## Decision

`lyse-trust-spawner` accepts a closed set of three typed messages over the Unix socketpair that it inherits from `lyse-trustd`. Any other tag, or a frame with the wrong length, is rejected.

| Tag | Message | Payload | Spawner action | Response |
|---|---|---|---|---|
| 1 | `SpawnVmm` | vsock path and port, SHA-256 of the binary and the rootfs, vCPUs, RAM, scratch size, timeout, and three read-only file descriptors (`K` kernel, `R` rootfs, `S` sample) passed with `SCM_RIGHTS` | Forks, drops to `lyse-verify`, applies confinement, executes `lyse-vmm`, and records the child PID with its deadline | `Started { pid }` or `Failed { errno }` |
| 2 | `KillVm` | `pid` | Sends `SIGKILL` and reaps the child, only if `pid` is one of its own tracked children | `Killed` or `Failed { ESRCH }` |
| 3 | `ProveVmm` | none | Runs `lyse-vmm --prove` as `lyse-verify` under the same confinement and parses its tier | `Proven { tier }` or `Failed { errno }` |

`lyse-trustd` sends `ProveVmm` once at startup, through `SpawnerZone2BRunner::connect_and_prove`, and takes its isolation tier only from the answer. It sends `KillVm` when a check ends early. The spawner also runs a watchdog that kills each child at its `timeout_secs` deadline, and it kills every live child when the control socket reaches end of file, for example when `lyse-trustd` crashes.

## Rationale

- The extra messages add no new capability to the spawner. It already forks, switches UID, and executes `lyse-vmm` for `SpawnVmm`. `ProveVmm` reuses that path with `--prove`. `KillVm` only signals processes the spawner created itself and still tracks. It cannot signal an arbitrary PID.
- The spawner still reads zero target bytes. The `S` descriptor that carries the sample is passed through to `lyse-vmm` at a fixed child slot and never read by the spawner. `ProveVmm` reads at most 8192 bytes of `lyse-vmm --prove` standard output, which holds only the tier report.
- The spawner still has zero access to the signing key and the host secret (INV-1A-3). No message carries them, and the spawner never opens them.
- The alternatives are worse. Giving `lyse-trustd` the right to signal `lyse-verify` processes would need `CAP_KILL` or a shared UID, which breaks the UID separation that section 5.3 exists for. Proving the tier inside `lyse-trustd` would attest a tier that the check VMs do not run under, which breaks INV-TIER-2. Leaving out a kill path would leave a runaway VM alive past its check, which breaks INV-2B-1.

## Consequences

- Section 5.3 of `docs/ARCHITECTURE.md` describes three message types and points to this record.
- The spawner protocol stays closed. A fourth message type needs a new decision record.
- The tests in `crates/lyse-trust/tests/trust_invariants.rs` cover each message against the real `lyse-vmm`: `s1_spawner_kill_vm_and_watchdog_timeout_destroy_runaway_children` for `KillVm` and the watchdog, and `s8_prove_vmm_via_spawner_and_verify_uid_separation_enforced` for `ProveVmm`. They need the sibling `lyse-vmm` and `w-verify` binaries, so they run in the workspace test suite (`just test`), not in the Nix build.
