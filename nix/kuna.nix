{
  lib,
  rustPlatform,
  fetchzip,
}:

let
  rev = "2331e627edfe3a80e27e4bb3233ca55231ed50c8";

  processors = [
    "x86"
    "AARCH64"
    "ARM"
  ];
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "kuna";
  version = "1.1013";

  src = fetchzip {
    url = "https://github.com/Noelo-Lab/kuna/archive/${rev}.tar.gz";
    hash = "sha256-jeR9GcYJiXOkNUzenGvBDtWK9E23Zy1Tw9EZqe/mJZA=";
  };

  patches = [
    ./patches/kuna-dwarf-global-types.patch
    ./patches/kuna-alloc-release.patch
    ./patches/kuna-serve-mode.patch
  ];

  cargoRoot = "decompiler";
  buildAndTestSubdir = "decompiler";
  cargoHash = "sha256-z22PrtMo5z3uZAe3+Qc//mjxHEoOrfk1TpXZuARaYSg=";

  cargoBuildFlags = [
    "-p"
    "kuna-cli"
  ];

  env.KUNA_VERSION = finalAttrs.version;

  doCheck = false;

  postInstall = ''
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
    "$out/bin/kuna" serve --help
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
