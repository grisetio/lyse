# Headless Ghidra 12.2 for w-ghidra (T3, ARCHITECTURE.md 8.2, docs/SOTA-STACK.md).
# Called from nix/images.nix as `pkgs.callPackage ./ghidra.nix { jdk = ...; }`.
#
# nixpkgs pins Ghidra 12.1.4 on OpenJDK 21. SOTA-STACK pins 12.2, which needs
# Java 25 (`application.java.min=25`). The 12.2 release zip carries the Java
# side (jars, SLEIGH .sla files) but native `decompile` binaries only for
# linux_x86_64 and Windows. So:
#
#   - the Java side comes from the official release zip (fixed-output hash);
#   - `decompile` is compiled from the 12.2 source tag for the guest system,
#     for both aarch64-linux and x86_64-linux, and every prebuilt native in
#     the zip is dropped;
#   - `GPL/` (GPL-licensed demangler and DMG helpers), `docs/`, `Extensions/`,
#     `server/`, the Windows-only debugger agent, and the FunctionID
#     databases are left out, so the install is Apache-2.0 only.
#
# Output (`$out/lib/ghidra` is the install root, `--ghidra-home` for w-ghidra):
#   lib/ghidra/                         the trimmed install
#   lib/ghidra/Ghidra/Features/Decompiler/os/<os>/decompile
#   lib/ghidra/support/headless.args    Java @argfile that starts headless
#                                       Ghidra (`java @headless.args <args>`)
#                                       with the VM arguments of
#                                       support/launch.properties, so no bash
#                                       launcher script is needed in the guest.
#                                       The support/ launchers are removed and
#                                       no shebang is patched, so bash is not
#                                       in the runtime closure.
#   share/licenses/ghidra/              LICENSE and the bundled licenses/
{
  lib,
  stdenv,
  fetchurl,
  fetchzip,
  unzip,
  jdk,
  # Java heap for headless analysis; analyzeHeadless defaults to 2G.
  maxHeap ? "2G",
}:

let
  version = "12.2";
  releaseDate = "20261016";

  osDir =
    {
      aarch64-linux = "linux_arm_64";
      x86_64-linux = "linux_x86_64";
    }
    .${stdenv.hostPlatform.system};

  source = fetchzip {
    url = "https://github.com/NationalSecurityAgency/ghidra/archive/refs/tags/Ghidra_${version}_build.tar.gz";
    hash = "sha256-yWkzxobmj8F7Bh6a5Xz9ker152jTbqxyCRiSdjD4hsA=";
  };

  # The decompiler process Ghidra starts for every DecompInterface
  # (`make ghidra_opt`, which upstream installs as os/<os>/decompile).
  decompile = stdenv.mkDerivation {
    pname = "ghidra-decompile";
    inherit version;
    src = "${source}/Ghidra/Features/Decompiler/src/decompile/cpp";

    # The Makefile picks `-m32` for any Linux CPU other than x86_64; the
    # compiler's own target is the right one on both systems.
    makeFlags = [
      "ARCH_TYPE="
      "ghidra_opt"
    ];
    # The Makefile's own CXX is `g++ -std=c++11`; keep the standard, use the
    # stdenv compiler. A makeFlags entry would be split at the space.
    preBuild = ''
      makeFlagsArray+=("CXX=$CXX -std=c++11")
    '';
    enableParallelBuilding = true;

    installPhase = ''
      runHook preInstall
      install -Dm555 ghidra_opt "$out/bin/decompile"
      runHook postInstall
    '';

    meta.license = lib.licenses.asl20;
  };
in
stdenv.mkDerivation {
  pname = "ghidra";
  inherit version;

  src = fetchurl {
    url = "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${version}_build/ghidra_${version}_PUBLIC_${releaseDate}.zip";
    hash = "sha256-LCzXdts8H2oJe6QYkiN4rDZJyt1ehEpvXwiK5iinvmc=";
  };

  nativeBuildInputs = [
    unzip
    jdk
  ];

  dontConfigure = true;
  dontBuild = true;
  # Jars and data only, plus `decompile`, which is already stripped of
  # nothing it needs; patchelf would rewrite it for no gain.
  dontStrip = true;
  dontPatchELF = true;
  # w-ghidra runs `java @headless.args`, never a shell script. Patching the
  # shebangs of the scripts that stay (debugger launchers, BSim helpers) would
  # make bash (GPL-3.0) a runtime reference shipped in image-w-ghidra.
  dontPatchShebangs = true;

  unpackPhase = ''
    runHook preUnpack
    unzip -q "$src"
    cd ghidra_${version}_PUBLIC
    runHook postUnpack
  '';

  installPhase = ''
    runHook preInstall

    root=$out/lib/ghidra
    mkdir -p "$root"
    cp -R Ghidra support LICENSE "$root/"

    # Apache-2.0 only, headless only.
    rm -rf "$root/Ghidra/Debug/Debugger-agent-dbgeng"
    rm -f "$root"/Ghidra/Features/FunctionID/data/*.fidbf
    find "$root" -type d -name os -prune -exec rm -rf '{}' +
    rm -rf "$root/support/eclipse" "$root/support/gradle" "$root/support/GhidraGo"
    rm -f "$root"/support/*.bat "$root"/support/*.ico

    install -Dm555 ${decompile}/bin/decompile \
      "$root/Ghidra/Features/Decompiler/os/${osDir}/decompile"

    # `java @headless.args <analyzeHeadless arguments>` is what
    # support/analyzeHeadless and support/launch.sh run (foreground mode): the
    # launch.properties VM arguments (as LaunchSupport resolves them for
    # Linux), the headless heap and thread caps, then ghidra.Ghidra with the
    # AnalyzeHeadless class.
    {
      # LaunchSupport ends its lines with CRLF.
      java -cp "$root/support/LaunchSupport.jar" LaunchSupport "$root" -vmargs | tr -d '\r'
      echo "-Xmx${maxHeap}"
      echo "-XX:ParallelGCThreads=2"
      echo "-XX:CICompilerCount=2"
      echo "-Djava.awt.headless=true"
      # hsperfdata lives in /tmp, outside the jail's writable scratch.
      echo "-XX:-UsePerfData"
      echo "-cp"
      echo "$root/Ghidra/Framework/Utility/lib/Utility.jar"
      echo "ghidra.Ghidra"
      echo "ghidra.app.util.headless.AnalyzeHeadless"
    } > "$root/support/headless.args"
    if grep -q '[[:space:]"'"'"']' "$root/support/headless.args"; then
      echo "headless.args needs quoting" >&2
      exit 1
    fi
    cat "$root/support/headless.args"

    # headless.args replaces the bash launchers in support/ (analyzeHeadless,
    # launch.sh, and the other tool scripts that go through launch.sh).
    for f in "$root"/support/*; do
      if [ -f "$f" ] && [ "$(head -c 2 "$f")" = '#!' ]; then
        rm "$f"
      fi
    done

    mkdir -p "$out/share/licenses/ghidra"
    cp -R LICENSE licenses "$out/share/licenses/ghidra/"

    runHook postInstall
  '';

  passthru = { inherit decompile source osDir; };

  meta = {
    description = "Ghidra ${version} headless analyzer (trimmed, natives built from source)";
    homepage = "https://ghidra-sre.org/";
    license = lib.licenses.asl20;
    sourceProvenance = with lib.sourceTypes; [
      fromSource
      binaryBytecode
    ];
    platforms = [
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
}
