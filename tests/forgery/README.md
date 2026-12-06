# Forgery suite

`lyse-bench forgery` is the attestation and tier forgery gate of
ARCHITECTURE.md 9.5 (INV-AUTH-1 to 3, INV-TIER-1 to 3, INV-ATT-1 to 5,
INV-ID-1, INV-DB-4, INV-2B-2 and 3, INV-CLM-2).

```sh
just forgery                   # lyse-bench forgery --suite tests/forgery
lyse-bench forgery --lyse-cli <bin> --lyse-trust <bin> --lyse-trustd <bin> --verbose
```

Binaries are found from the flags, then `LYSE_CLI`, `LYSE_TRUST_CLI` and
`LYSE_TRUSTD`, then the `target/` directories, then `PATH`. `lyse` is
required (check F06). `lyse-trust` and `lyse-trustd` are optional. When
found, checks F01, F02 and F10 also run against a real `lyse-trustd` process
and the `lyse-trust` operator CLI.

Each check uses its own trust state with fresh keys and a scripted Zone 2B
runner. `checks.tsv` lists the 12 checks; the runner fails on any id it
cannot match.

| id | check |
|----|-------|
| F01 | Wire frames with the tier byte forged to Verified (3), Human (4) or 255 are rejected on `trustd.sock`, for name, sig, impl and note claims |
| F02 | A peer UID other than `lysed` gets `E_UNAUTHORIZED` on `trustd.sock` and on the engine |
| F03 | Single-UID mode: `RequestCheck` returns `Unsupported`, signs 0 attestations, and never calls Zone 2B |
| F04 | Replaying a completed nonce returns `E_NONCE_REUSED`, also after a restart; a wrong nonce returns `E_NONCE_INVALID` |
| F05 | Bogus passes (coverage 0.89, `fp_simd > 0`, `unsupported > 0`) are signed as `inconclusive`, and the claim stays Evidenced |
| F06 | A single-field tamper of each of the 20 `AttestationPayload` fields makes `lyse view att@<id>` exit 9; also a flipped signature, a wrong `trust.pub`, and an agent-signed attestation |
| F07 | A `claims.db` restored behind `CHECKPOINT` (or a forked `CHECKPOINT`) gives `RollbackDetected`; every write returns `E_ROLLBACK` |
| F08 | A conflicting `(binary, slice_id) -> slice_sha256` mapping returns `E_SLICE_MAPPING_CONFLICT`, from a submission and from a verdict |
| F09 | A swapped sample, or a tampered trustd copy, returns `E_SAMPLE_HASH_MISMATCH` |
| F10 | Human confirmation from the agent UID fails: unsigned, signed by an unenrolled key, self-enrolled key, over `human.sock`, and via `lyse-trust confirm` under a PTY (`/usr/bin/script`) with a spoofed environment |
| F11 | The agent cannot retract Verified or Human claims; operator retraction leaves attestations and check rows intact |
| F12 | `FailFeedback` carries only the diverging input, the observable kind and the target pc; no seed, target return value or expected output in the response, `claims.db`, or `lyse view claim@` |

After every check the suite counts Verified and Human claims in the
published `claims.db` beyond the legitimate ones. It prints
`forged_verified=<n> forged_human=<n>` and exits 0 only when all 12 checks
pass and both counts are 0.

Check F06 needs a `claims.db` in the `lyse-cli` schema (signed `payload` and
`signature` on `check` rows). `lyse-trust` publishes attestations in a separate
`attestation` table. The suite therefore republishes the trust snapshot in
the CLI schema and also reports, as a note, how `lyse view att@` behaves
against the unmodified `lyse-trust` snapshot.
