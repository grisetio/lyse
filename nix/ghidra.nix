{
  lib,
  stdenv,
  fetchurl,
  fetchzip,
  unzip,
  jdk,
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

  decompile = stdenv.mkDerivation {
    pname = "ghidra-decompile";
    inherit version;
    src = "${source}/Ghidra/Features/Decompiler/src/decompile/cpp";

    makeFlags = [
      "ARCH_TYPE="
      "ghidra_opt"
    ];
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
  dontStrip = true;
  dontPatchELF = true;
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

    rm -rf "$root/Ghidra/Debug/Debugger-agent-dbgeng"
    rm -f "$root"/Ghidra/Features/FunctionID/data/*.fidbf
    find "$root" -type d -name os -prune -exec rm -rf '{}' +
    rm -rf "$root/support/eclipse" "$root/support/gradle" "$root/support/GhidraGo"
    rm -f "$root"/support/*.bat "$root"/support/*.ico

    install -Dm555 ${decompile}/bin/decompile \
      "$root/Ghidra/Features/Decompiler/os/${osDir}/decompile"

    {
      java -cp "$root/support/LaunchSupport.jar" LaunchSupport "$root" -vmargs | tr -d '\r'
      echo "-Xmx${maxHeap}"
      echo "-XX:ParallelGCThreads=2"
      echo "-XX:CICompilerCount=2"
      echo "-Djava.awt.headless=true"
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
