# `unblob`: Optional Firmware Container Extractor Sidecar (`INV-LIC-6`)

Optional out-of-process Python 3 stdlib worker wrapping user-installed `unblob` (`26.11.26`, MIT, GPL extractor programs isolated strictly out-of-process per `INV-LIC-6`).

## Invariants

- **INV-LIC-6 isolation:** Excluded from root and `guest/` lockfiles and default guest images. Invokes the `unblob` CLI strictly out-of-process into a private temporary scratch directory and returns typed `E_UNSUPPORTED` when `unblob` is absent.
- **Quotas & traversal safety:** Enforces `max_members`, `max_member_bytes`, `max_total_bytes`, `max_depth`, and wall-clock `timeout_s`. Rejects symlinks, special files, `..` traversal, absolute report paths, and any target escaping the scratch root with `E_INTEGRITY_FAILURE`.
- **Closed-schema redaction (`INV-RED-1..7`):** Hashes every extracted member with streaming SHA-256 (`slice_sha256`), assigns deterministic `unblob:<index>` selectors, and redacts member paths and magic labels into closed format enums plus canonical `str@fo:0x<off>#<hash12>` handles.
- **Epistemic ceiling (`INV-3-1`):** Every response carries `"max_tier": "Evidenced"` and never mints `Verified` attestations.

## Usage & Tests

```sh
python3 -m sidecars.unblob.worker --framing length
python3 -m sidecars.unblob.worker --framing jsonl

nix develop --command python3 -m unittest discover -s sidecars/unblob/tests -v
```
