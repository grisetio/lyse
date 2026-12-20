{
  pkgs,
  lib,
  self,
  system,
  hostSystem,
}:

let
  nestedTargets =
    parent:
    lib.pipe (builtins.readDir parent) [
      (lib.filterAttrs (_: type: type == "directory"))
      builtins.attrNames
      (map (name: parent + "/${name}/target"))
      (builtins.filter builtins.pathExists)
    ];

  guestSrc = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../LICENSE
      (lib.fileset.difference ../crates/lyse-proto (lib.fileset.maybeMissing ../crates/lyse-proto/target))
      ../guest/Cargo.toml
      ../guest/Cargo.lock
      (lib.fileset.difference ../guest/crates (lib.fileset.unions (nestedTargets ../guest/crates)))
      (lib.fileset.difference ../guest/formats (lib.fileset.unions (nestedTargets ../guest/formats)))
    ];
  };

  fsl11Alv2 = lib.licenses.fsl11Asl20;

  guestVersion = (lib.importTOML ../guest/crates/lyse-guest/Cargo.toml).package.version;

  guest-kernel = pkgs.callPackage ./kernel.nix { };

  kuna = pkgs.pkgsStatic.callPackage ./kuna.nix { };

  jdkFull = pkgs.jdk25_headless;
  ghidra = pkgs.callPackage ./ghidra.nix { jdk = jdkFull; };

  jdk =
    pkgs.runCommand jdkFull.name
      {
        passthru = {
          inherit (jdkFull) version;
          unwrapped = jdkFull;
        };
        disallowedReferences = [
          jdkFull
          (lib.getLib pkgs.libjpeg_turbo)
        ];
      }
      ''
        cp -R ${jdkFull}/. "$out"
        chmod -R u+w "$out"
        rm -r "$out/nix-support"
        rm "$out/lib/openjdk/lib/libjavajpeg.so"
        grep -rlZa ${jdkFull} "$out" | xargs -0 -r sed -i "s|${jdkFull}|$out|g"
      '';
  glibc = pkgs.stdenv.cc.libc;

  sleighProcessors = [
    "x86"
    "AARCH64"
    "ARM"
  ];
  ghidra-sleigh-specs = pkgs.runCommand "ghidra-sleigh-specs-${pkgs.ghidra.version}" { } ''
    for proc in ${lib.escapeShellArgs sleighProcessors}; do
      mkdir -p "$out/Ghidra/Processors/$proc/data"
      cp -R ${pkgs.ghidra.src}/Ghidra/Processors/"$proc"/data/languages \
        "$out/Ghidra/Processors/$proc/data/"
    done
    cp ${pkgs.ghidra.src}/LICENSE "$out/LICENSE"
  '';

  clang = pkgs.llvmPackages.clang-unwrapped;
  lld = pkgs.lld;

  guest-bins = pkgs.pkgsStatic.rustPlatform.buildRustPackage {
    pname = "lyse-guest-bins";
    version = guestVersion;
    src = guestSrc;

    cargoRoot = "guest";
    buildAndTestSubdir = "guest";
    cargoLock = {
      lockFile = ../guest/Cargo.lock;
      outputHashes."icicle-vm-0.3.0" = "sha256-B7GMPzDAH8T/lqX1AQ6Rh1mjNR0X7jQMiinaaOj2ka8=";
    };

    doCheck = true;
    nativeCheckInputs = [
      clang
      lld
    ];
    env.LYSE_SLEIGH_DIR = "${ghidra-sleigh-specs}/Ghidra/Processors";

    postInstall = ''
      install -Dm644 -t "$out/share/lyse/ghidra-scripts" \
        guest/crates/w-ghidra/java/LysePreAnalysis.java \
        guest/crates/w-ghidra/java/LyseDecompileRpc.java
    '';

    meta = {
      description = "lyse guest binaries: lyse-guest, lyse-jail, and the w-* workers (static musl)";
      license = fsl11Alv2;
      platforms = [
        "aarch64-linux"
        "x86_64-linux"
      ];
    };
  };

  mkImage =
    {
      name,
      zone,
      bins,
      storePaths ? [ ],
      setup ? "",
      initArgs,
      argsFile ? false,
      notes ? [ ],
    }:
    assert lib.all (a: !(lib.hasInfix "\n" a)) initArgs;
    let
      argsFilePath = "/etc/lyse/init.args";
      kernelArgs =
        if argsFile then
          [
            "--args-file"
            argsFilePath
          ]
        else
          initArgs;
      initArgsText = pkgs.writeText "lyse-image-${name}-init.args" (
        lib.concatMapStrings (a: a + "\n") initArgs
      );
      closure = pkgs.closureInfo { rootPaths = storePaths; };
      manifestBase = pkgs.writeText "lyse-image-${name}-base.json" (
        builtins.toJSON {
          schema_version = 1;
          image = name;
          inherit zone;
          guest_system = system;
          host_system = hostSystem;
          format = "squashfs";
          compression = "zstd";
          read_only = true;
          init = "/sbin/init";
          init_target = "/bin/lyse-guest";
          init_args = initArgs;
          init_args_file = if argsFile then argsFilePath else null;
          kernel_cmdline = "quiet panic=-1 root=/dev/vda ro rootfstype=squashfs init=/sbin/init -- ${lib.concatStringsSep " " kernelArgs}";
          bins = map (b: "/bin/${b}") bins;
          inherit notes;
        }
      );
    in
    pkgs.runCommand "lyse-image-${name}"
      {
        nativeBuildInputs = [
          pkgs.buildPackages.squashfsTools
          pkgs.buildPackages.jq
        ];
        passthru = { inherit closure guest-bins; };
        meta.platforms = [
          "aarch64-linux"
          "x86_64-linux"
        ];
      }
      ''
        root=$PWD/root
        mkdir -p "$root"/{bin,sbin,dev,proc,sys,tmp,scratch,etc,nix/store,usr/share/lyse}
        ln -s ../bin "$root/usr/bin"

        for b in ${lib.escapeShellArgs bins}; do
          install -m 0555 "${guest-bins}/bin/$b" "$root/bin/$b"
        done
        ln -s ../bin/lyse-guest "$root/sbin/init"
        ${lib.optionalString argsFile ''
          install -Dm444 ${initArgsText} "$root${argsFilePath}"
        ''}

        while read -r p; do
          cp -dR --preserve=mode "$p" "$root/nix/store/"
        done < ${closure}/store-paths

        ${setup}

        chmod -R u+w,go-w,go+rX "$root"
        chmod 1777 "$root/tmp" "$root/scratch"

        mkdir -p "$out/nix-support"
        env -u SOURCE_DATE_EPOCH mksquashfs "$root" "$out/rootfs.squashfs" \
          -noappend -quiet -no-progress \
          -comp zstd -b 131072 \
          -all-root -no-xattrs -no-fragments -no-exports \
          -mkfs-time 0 -all-time 0 -reproducible \
          -p '/dev/console c 0600 0 0 5 1' \
          -p '/dev/null c 0666 0 0 1 3'

        cd "$out"
        sha256sum rootfs.squashfs > rootfs.squashfs.sha256
        hash=$(cut -d' ' -f1 rootfs.squashfs.sha256)
        size=$(stat -c %s rootfs.squashfs)

        cp ${closure}/store-paths nix-support/closure-paths

        jq --arg sha256 "$hash" --argjson size "$size" \
          --arg guestBins ${guest-bins} \
          --rawfile paths nix-support/closure-paths \
          '. + {sha256: $sha256, size_bytes: $size, guest_bins: $guestBins,
                closure: ($paths | split("\n") | map(select(. != "")))}' \
          ${manifestBase} > manifest.json
      '';

  image-zone2a = mkImage {
    name = "zone2a";
    zone = "2a";
    bins = [
      "lyse-guest"
      "lyse-jail"
      "w-native"
      "w-kuna"
      "w-dex"
      "w-apple"
    ];
    storePaths = [ kuna ];
    argsFile = true;
    setup = ''
      ln -s ${kuna}/bin/kuna "$root/bin/kuna"
      mkdir -p "$root/usr/share/licenses"
      ln -s ${kuna}/share/licenses/kuna "$root/usr/share/licenses/kuna"
    '';
    initArgs = [
      "--zone"
      "2a"
      "--jail-bin"
      "/bin/lyse-jail"
      "--jail-ro"
      "${kuna}"
      "--w-native"
      "/bin/w-native"
      "--w-native-arg"
      "--sample"
      "--w-native-arg"
      "/dev/vdb"
      "--w-kuna"
      "/bin/w-kuna"
      "--w-kuna-arg"
      "--sample"
      "--w-kuna-arg"
      "/dev/vdb"
      "--w-dex"
      "/bin/w-dex"
      "--w-dex-arg"
      "--wire"
      "--w-dex-arg"
      "--sample"
      "--w-dex-arg"
      "/dev/vdb"
      "--w-apple"
      "/bin/w-apple"
      "--w-apple-arg"
      "--wire"
      "--w-apple-arg"
      "--sample"
      "--w-apple-arg"
      "/dev/vdb"
    ];
    notes = [
      "kuna ${kuna.version} (static musl) is at /usr/bin/kuna; its compiled SLEIGH specs (${lib.concatStringsSep ", " kuna.passthru.processors}) are at ${kuna}/specs."
      "w-kuna is a jail launcher: lyse-guest starts it directly and every kuna runs under lyse-jail --profile strict-rust."
      "w-dex (APK) and w-apple (IPA) run under lyse-jail --profile strict-rust in wire mode (--wire --sample /dev/vdb); w-native only reports ZipContainerDetected."
      "kuna LICENSE and NOTICE (Apache-2.0) are at /usr/share/licenses/kuna."
      "w-ghidra (T3) ships in the separate image-w-ghidra."
    ];
  };

  image-w-ghidra = mkImage {
    name = "w-ghidra";
    zone = "2a";
    bins = [
      "lyse-guest"
      "lyse-jail"
      "w-ghidra"
    ];
    storePaths = [
      jdk
      ghidra
    ];
    argsFile = true;
    setup = ''
      cp -R ${guest-bins}/share/lyse/ghidra-scripts "$root/usr/share/lyse/ghidra-scripts"
      mkdir -p "$root/usr/share/licenses"
      ln -s ${ghidra}/share/licenses/ghidra "$root/usr/share/licenses/ghidra"
    '';
    initArgs = [
      "--zone"
      "2a"
      "--jail-bin"
      "/bin/lyse-jail"
      "--jail-ro"
      "/nix/store"
      "--jail-ro"
      "/usr/share/lyse/ghidra-scripts"
      "--jail-ro"
      "/proc"
      "--jail-ro"
      "/sys"
      "--jail-ro"
      "/dev/urandom"
      "--jail-ro"
      "/dev/random"
      "--jail-rw"
      "/dev/null"
      "--jail-exec"
      "${jdk}"
      "--jail-exec"
      "${ghidra}"
      "--jail-exec"
      "${glibc}"
      "--w-ghidra"
      "/bin/w-ghidra"
      "--w-ghidra-arg"
      "--sample"
      "--w-ghidra-arg"
      "/dev/vdb"
      "--w-ghidra-arg"
      "--headless"
      "--w-ghidra-arg"
      "${jdk}/bin/java"
      "--w-ghidra-arg"
      "--headless-arg"
      "--w-ghidra-arg"
      "@${ghidra}/lib/ghidra/support/headless.args"
      "--w-ghidra-arg"
      "--script-dir"
      "--w-ghidra-arg"
      "/usr/share/lyse/ghidra-scripts"
      "--w-ghidra-arg"
      "--scratch"
      "--w-ghidra-arg"
      "/scratch"
    ];
    notes = [
      "Ghidra ${ghidra.version} at ${ghidra}/lib/ghidra; decompile built from source for ${ghidra.passthru.osDir}."
      "OpenJDK ${jdk.version} (headless) at ${jdk}."
      "w-ghidra runs under lyse-jail --profile jvm-decompiler and starts java @${ghidra}/lib/ghidra/support/headless.args in the same jail."
      "Java scripts are in /usr/share/lyse/ghidra-scripts; Ghidra's LICENSE and bundled licenses are at /usr/share/licenses/ghidra."
    ];
  };

  image-zone2b = mkImage {
    name = "zone2b";
    zone = "2b";
    bins = [
      "lyse-guest"
      "lyse-jail"
      "w-verify"
    ];
    storePaths = [
      clang
      lld
      ghidra-sleigh-specs
    ];
    setup = ''
      ln -s ${clang}/bin/clang "$root/bin/clang"
      ln -s ${lld}/bin/ld.lld "$root/bin/ld.lld"
      mkdir -p "$root/usr/share/lyse/sleigh"
      ln -s ${ghidra-sleigh-specs}/Ghidra "$root/usr/share/lyse/sleigh/Ghidra"
    '';
    initArgs = [
      "--zone"
      "2b"
      "--jail-bin"
      "/bin/lyse-jail"
      "--w-verify"
      "/bin/w-verify"
    ];
    notes = [
      "clang ${clang.version} (unwrapped) and ld.lld are linked from /bin into /nix/store."
      "SLEIGH specs (${lib.concatStringsSep ", " sleighProcessors}) from Ghidra ${pkgs.ghidra.version} are at /usr/share/lyse/sleigh/Ghidra/Processors."
    ];
  };
in
{
  inherit
    guest-kernel
    guest-bins
    kuna
    ghidra
    image-zone2a
    image-zone2b
    image-w-ghidra
    ;
}
