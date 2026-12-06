# kuna, the T2 decompiler CLI that w-kuna drives (ARCHITECTURE.md 8.2,
# docs/SOTA-STACK.md). Pinned source: licenses/artifacts.toml `kuna`.
#
# Called from nix/images.nix as `pkgs.pkgsStatic.callPackage ./kuna.nix { }`:
# `lyse-jail --profile strict-rust` refuses dynamically linked targets
# (no PROT_EXEC mappings after start), so kuna is a static musl binary.
#
# Output:
#   bin/kuna                    the CLI. `kuna decompile --json` decompiles in
#                               process; it never starts `kuna decomp_dbg`.
#   specs/Ghidra/Processors/    compiled SLEIGH tree (.sla and the language
#                               files), read-only. kuna finds it as `specs/`
#                               next to the directory that holds the binary,
#                               so it needs no KUNA_SPECS and never unpacks
#                               anything at run time (the release `embed-specs`
#                               feature would unpack into a cache directory,
#                               which a read-only SquashFS root cannot hold).
#   share/licenses/kuna/        LICENSE (Apache-2.0) and NOTICE.
{
  lib,
  rustPlatform,
  fetchzip,
}:

let
  rev = "2331e627edfe3a80e27e4bb3233ca55231ed50c8";

  # SLEIGH processors of the 8.1 capability matrix: x86-64 and AArch64 targets.
  processors = [
    "x86"
    "AARCH64"
  ];
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "kuna";
  version = "1.1013";

  src = fetchzip {
    url = "https://github.com/Noelo-Lab/kuna/archive/${rev}.tar.gz";
    hash = "sha256-jeR9GcYJiXOkNUzenGvBDtWK9E23Zy1Tw9EZqe/mJZA=";
  };

  cargoRoot = "decompiler";
  buildAndTestSubdir = "decompiler";
  cargoHash = "sha256-z22PrtMo5z3uZAe3+Qc//mjxHEoOrfk1TpXZuARaYSg=";

  # Only the `kuna` CLI. It carries the decompiler console and the SLEIGH
  # compiler as hidden subcommands (`kuna decomp_dbg`, `kuna slacomp`).
  cargoBuildFlags = [
    "-p"
    "kuna-cli"
  ];

  # What release CI bakes in; `kuna --version` reports it.
  env.KUNA_VERSION = finalAttrs.version;

  # The workspace suite needs the compiled specs and the upstream datatest
  # corpus. installCheckPhase below runs the built binary instead.
  doCheck = false;

  postInstall = ''
    # Compile the SLEIGH specs with this kuna (`make specs` upstream), then
    # keep the compiled tree without the SLEIGH sources, as `embed-specs` does.
    build=$PWD/specs-build
    for proc in ${lib.escapeShellArgs processors}; do
      mkdir -p "$build/Ghidra/Processors"
      cp -R "specs/Ghidra/Processors/$proc" "$build/Ghidra/Processors/"
    done
    chmod -R u+w "$build"
    "$out/bin/kuna" slacomp -a "$build"
    (
      cd "$build"
      find . -type f ! -name '*.slaspec' ! -name '*.sinc' ! -name '*.lock' \
        -exec install -Dm444 '{}' "$out/specs/{}" ';'
    )

    install -Dm444 -t "$out/share/licenses/kuna" LICENSE NOTICE
  '';

  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    "$out/bin/kuna" --version
    for proc in ${lib.escapeShellArgs processors}; do
      ls "$out/specs/Ghidra/Processors/$proc/data/languages/"*.sla > /dev/null
    done
    runHook postInstallCheck
  '';

  passthru = { inherit processors; };

  meta = {
    description = "Agent-first decompiler CLI (Rust port of the Ghidra decompiler)";
    homepage = "https://github.com/Noelo-Lab/kuna";
    license = lib.licenses.asl20;
    mainProgram = "kuna";
    platforms = [
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
})
