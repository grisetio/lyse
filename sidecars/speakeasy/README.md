# `speakeasy`: Optional Windows PE / Shellcode Emulation Sidecar (`INV-LIC-6`)

Optional out-of-process Python 3 stdlib worker wrapping user-installed `speakeasy` (`2.1.0`, MIT, GPL transitive Unicorn isolated strictly out-of-process per `INV-LIC-6`).

## Invariants

- **INV-LIC-6 isolation:** Excluded from root and `guest/` lockfiles and default guest images. Runs `speakeasy` strictly in an isolated child process and returns typed `E_UNSUPPORTED` when `speakeasy` is not installed.
- **Closed-schema redaction (`INV-RED-1..7`):** Emulated API calls map to closed API-family enums (`memory`, `process`, `file`, `registry`, `network`, `loader`, `crypto`, `sync`, `system`, `service`, `com`, `other`) plus canonical `sym@0x<pc>#<hash12>` handles. String arguments, registry keys/values, file paths, network endpoints, and decoded buffers are strictly hashed into canonical `str@0x<va>#<hash12>` handles and SHA-256 digests.
- **Epistemic ceiling (`INV-3-1`):** Every response carries `"max_tier": "Evidenced"` and never mints `Verified` attestations.

## Usage & Tests

```sh
python3 -m sidecars.speakeasy.worker --framing length
python3 -m sidecars.speakeasy.worker --framing jsonl

nix develop --command python3 -m unittest discover -s sidecars/speakeasy/tests -v
```
