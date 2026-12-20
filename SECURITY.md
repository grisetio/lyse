# Security Policy

## Supported Versions

`lyse` is pre-1.0 (`0.1.0`). Only the `main` branch receives security fixes.

## Reporting a Vulnerability

Report security vulnerabilities privately through GitHub Security Advisories:

https://github.com/grisetio/lyse/security/advisories/new

Do not open public GitHub issues for security vulnerabilities. Include the affected component, reproduction steps or a minimal proof of concept, and the impact on any security boundary below.

## In-Scope Security Boundaries

The following isolation and integrity properties are security boundaries:

- **MicroVM and worker isolation:** Zone 1, Zone 2A, and Zone 2B separation (`lyse-vmm`, `lyse-guest`) and Linux `lyse-jail` confinement (seccomp-bpf, Landlock, namespaces).
- **macOS hypervisor confinement:** Seatbelt profile enforcement (`nix/seatbelt-vmm.sb`) and `com.apple.security.hypervisor` entitlement scoping (`INV-VMM-1`).
- **Attestation and claim tier integrity:** `lyse-trustd` Ed25519 signing, UID separation, and prevention of forged `Verified` or `Human` claims (`tests/forgery`).
- **Target-text redaction and framing:** Closed typed-token output, handle substitution, and untrusted-data framing across `lyse-frame` and `lyse-render` (`tests/leak`).
- **Supply-chain and license isolation:** External kernel loading without `libkrunfw` (`INV-LIC-4`), pinned Nix inputs, and third-party artifact verification.

## Documented Residual Risks

Accepted residual risks `R-1` through `R-5` are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#10-residual-risks) (§10). Reports that describe those documented bounds without breaking an invariant are out of scope.
