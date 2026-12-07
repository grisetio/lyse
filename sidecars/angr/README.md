# `angr`: Optional Symbolic Execution & CFG Sidecar (`INV-LIC-6`)

Optional out-of-process Python 3 stdlib worker wrapping user-installed `angr` (`10.0.8`, BSD-2-Clause, GPL transitive Unicorn/PyVEX isolated strictly out-of-process per `INV-LIC-6`).

## Invariants

- **INV-LIC-6 isolation:** Never added to root or `guest/` lockfiles or default guest images. Enabled explicitly by the user; runs `angr` in a separate child process and returns typed `E_UNSUPPORTED` when `angr` is not installed.
- **Closed-schema redaction (`INV-RED-1..7`):** Strips and hashes all target-derived strings and symbol names into canonical `str@0x<va>#<hash12>`, `str@fo:0x<off>#<hash12>`, and `sym@0x<va>#<hash12>` handles matching `lyse-proto`. Path constraints are summarized by count and SHA-256 digest; raw constraint text and subprocess stderr never escape.
- **Epistemic ceiling (`INV-3-1`):** Every response carries `"max_tier": "Evidenced"` and never mints `Verified` attestations.

## Usage & Tests

```sh
python3 -m sidecars.angr.worker --framing length
python3 -m sidecars.angr.worker --framing jsonl

nix develop --command python3 -m unittest discover -s sidecars/angr/tests -v
```
