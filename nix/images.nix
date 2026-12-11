# Linux guest artifacts (ARCHITECTURE.md 9.2). Called from flake.nix as
#   import ./nix/images.nix { pkgs, lib, self, system, hostSystem }
# where `pkgs` and `system` are the guest Linux system. On aarch64-darwin they
# are aarch64-linux, so every derivation here runs on an aarch64-linux builder.
#
# Exports:
#   guest-kernel    nix/kernel.nix (no CONFIG_INET, no CONFIG_IPV6)
#   guest-bins      the guest workspace, statically linked against musl
#   kuna            kuna CLI for w-kuna (nix/kuna.nix)
#   ghidra          headless Ghidra for w-ghidra (nix/ghidra.nix)
#   image-zone2a    Zone 2A analysis root filesystem (SquashFS): w-native,
#                   w-kuna, w-dex, w-apple
#   image-w-ghidra  Zone 2A T3 root filesystem (SquashFS): w-ghidra, Ghidra, JDK
#   image-zone2b    Zone 2B verifier root filesystem (SquashFS)
#
# Each image output contains:
#   rootfs.squashfs         the read-only root disk (INV-VMM-3)
#   rootfs.squashfs.sha256  its SHA-256, in `sha256sum` format
#   manifest.json           hash, size, layout, init arguments, closure
# The store paths copied into an image stay runtime references of the image
# output, so `nix path-info -r` and the license audit see what it ships.
{
  pkgs,
  lib,
  self,
  system,
  hostSystem,
}:

let
  # Directories of `parent` that hold a cargo target/ directory.
  nestedTargets =
    parent:
    lib.pipe (builtins.readDir parent) [
      (lib.filterAttrs (_: type: type == "directory"))
      builtins.attrNames
      (map (name: parent + "/${name}/target"))
      (builtins.filter builtins.pathExists)
    ];

  # The guest workspace plus the one root crate it path-depends on
  # (guest/crates/* -> ../../../crates/lyse-proto), and the root LICENSE that
  # every member names with license-file (INV-LIC-1). No target/ directories.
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

  # lyse's own license (INV-LIC-1, docs/adr/0003-fsl-1.1-alv2.md):
  # FSL-1.1-ALv2, `free = false`. flake.nix allows it for lyse's own packages
  # only (allowUnfreePredicate).
  fsl11Alv2 = lib.licenses.fsl11Asl20;

  guestVersion = (lib.importTOML ../guest/crates/lyse-guest/Cargo.toml).package.version;

  guest-kernel = pkgs.callPackage ./kernel.nix { };

  # kuna v1.1013 for w-kuna (T2), static musl so it runs under strict-rust.
  kuna = pkgs.pkgsStatic.callPackage ./kuna.nix { };

  # Headless Ghidra 12.2 and the JDK it runs on, for w-ghidra (T3).
  jdkFull = pkgs.jdk25_headless;
  ghidra = pkgs.callPackage ./ghidra.nix { jdk = jdkFull; };

  # The JDK that image-w-ghidra ships: jdk25_headless without
  #   lib/openjdk/lib/libjavajpeg.so  the ImageIO JPEG codec, the only file
  #                                   that links libjpeg-turbo (IJG license,
  #                                   not OSI-approved, INV-LIC-5); headless
  #                                   analysis never decodes JPEG
  #   nix-support/                    build-time setup hooks (they reference
  #                                   set-java-classpath-hook)
  # The name has the same length as the original, so its own store path is
  # rewritten in place in every file (RUNPATHs, CDS archive, launchers).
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
  # The C library of the JDK and of Ghidra's decompile: their ELF interpreter
  # must be executable inside the jvm-decompiler Landlock domain.
  glibc = pkgs.stdenv.cc.libc;

  # The SLEIGH language sources icicle-vm compiles at runtime in w-verify.
  # Taken from the Ghidra source pinned by nixpkgs.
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

  # Static musl binaries: the images need no libc, and lyse-guest starts as
  # PID 1 with nothing else in the root filesystem.
  guest-bins = pkgs.pkgsStatic.rustPlatform.buildRustPackage {
    pname = "lyse-guest-bins";
    version = guestVersion;
    src = guestSrc;

    cargoRoot = "guest";
    buildAndTestSubdir = "guest";
    cargoLock = {
      lockFile = ../guest/Cargo.lock;
      # One hash covers every crate of the pinned icicle-emu revision
      # (icicle-vm, icicle-cpu, icicle-jit, icicle-linux, icicle-mem, pcode,
      # sleigh-compile, sleigh-parse, sleigh-runtime).
      outputHashes."icicle-vm-0.3.0" = "sha256-B7GMPzDAH8T/lqX1AQ6Rh1mjNR0X7jQMiinaaOj2ka8=";
    };

    # `cargo build` in guest/ builds the default members: lyse-jail,
    # lyse-guest, w-native, w-kuna, w-verify, w-ghidra, w-dex, w-apple.
    #
    # All guest tests run. The w-verify end-to-end tests compile fixtures
    # with clang and ld.lld and run them in icicle-vm, so they get the same
    # clang, lld and SLEIGH specs that image-zone2b ships.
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

  # A deterministic SquashFS root filesystem (INV-VMM-3, INV-NIX-2).
  #   name         image name
  #   zone         "2a" or "2b"
  #   bins         guest-bins programs installed in /bin
  #   storePaths   store paths whose closure is copied into /nix/store
  #   setup        shell commands that finish the tree in $root
  #   initArgs     lyse-guest arguments the host passes after `--` on the
  #                kernel command line
  #   argsFile     put initArgs in /etc/lyse/init.args (one per line) and
  #                pass only `--args-file /etc/lyse/init.args`. The kernel
  #                hands init at most 32 arguments (CONFIG_INIT_ENV_ARG_LIMIT)
  #                and refuses to boot past that.
  #   notes        free-form notes recorded in manifest.json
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
      # writeText, not builtins.toFile: init arguments may name store paths.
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

        # Runtime closure. `cp -dR --preserve=mode` keeps symlinks but not
        # hard links, so store optimisation on the builder cannot change the
        # image.
        while read -r p; do
          cp -dR --preserve=mode "$p" "$root/nix/store/"
        done < ${closure}/store-paths

        ${setup}

        # Normalise ownership-independent metadata. Times and owners are
        # fixed by mksquashfs below.
        chmod -R u+w,go-w,go+rX "$root"
        chmod 1777 "$root/tmp" "$root/scratch"

        mkdir -p "$out/nix-support"
        # INV-NIX-2: -reproducible orders output independently of the number
        # of compressor threads; times, owners and xattrs are fixed below.
        # stdenv sets SOURCE_DATE_EPOCH, which mksquashfs refuses next to the
        # explicit -mkfs-time and -all-time.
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

        # Keep the copied store paths, and the guest binaries copied into
        # /bin, as runtime references of this output.
        cp ${closure}/store-paths nix-support/closure-paths

        jq --arg sha256 "$hash" --argjson size "$size" \
          --arg guestBins ${guest-bins} \
          --rawfile paths nix-support/closure-paths \
          '. + {sha256: $sha256, size_bytes: $size, guest_bins: $guestBins,
                closure: ($paths | split("\n") | map(select(. != "")))}' \
          ${manifestBase} > manifest.json
      '';

  # Zone 2A analysis image: w-native (T0, T1, mechanical checks, and ZIP
  # detection), w-kuna (T2), w-dex (APK containers), and w-apple (IPA
  # containers). Every worker reads the sample from the read-only /dev/vdb.
  #
  # w-dex and w-apple parse the ZIP container and its entries themselves, so
  # lyse-guest starts each like w-native, under
  #   lyse-jail --profile strict-rust --ro /dev/vdb --rw /scratch ...
  #     -- /bin/w-dex --wire --sample /dev/vdb
  # They answer InspectApk/InspectIpa and ExtractContainerSlice with closed
  # counts, handles, and bounded chunks only.
  #
  # The init arguments pass the kernel's limit of 32, so they are in
  # /etc/lyse/init.args (argsFile).
  #
  # How w-kuna is jailed (INV-2A-5): `kuna` parses the target, so every
  # `kuna` process runs as
  #   lyse-jail --profile strict-rust --ro /dev/vdb --ro <kuna> --rw /scratch
  #     --mem-mb ... --cpu-s ... -- /bin/kuna decompile /dev/vdb <va> --addr --json ...
  # Under strict-rust, lyse-jail lets exactly that one execve through and then
  # denies execve, sockets, and new executable mappings. `kuna decompile
  # --json` decompiles in process and never starts `kuna decomp_dbg`, and the
  # static musl kuna needs no PROT_EXEC mapping after the exec. Landlock lets
  # it read only the sample, its own store path (binary and SLEIGH specs) and
  # the scratch directory. w-kuna itself starts those jails, so lyse-guest
  # starts it directly as a jail launcher, like w-verify in Zone 2B, and
  # hands it the jail options (`--jail-bin`, `--jail-arg`). w-kuna has no
  # unsafe code and no external crates; it hashes the sample and translates
  # kuna's JSON into the closed Token IR.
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
      # /usr/bin/kuna (w-kuna's default) through /usr/bin -> ../bin. kuna
      # finds its compiled SLEIGH tree at ${kuna}/specs, next to its bin/.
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

  # Zone 2A T3 image: w-ghidra with headless Ghidra on OpenJDK 25.
  #
  # lyse-guest starts w-ghidra under `lyse-jail --profile jvm-decompiler`,
  # and w-ghidra starts `java @headless.args` (headless Ghidra, no bash
  # launcher) in the same jail. The JVM then starts Ghidra's native
  # `decompile` through jspawnhelper. Landlock:
  #   read     /nix/store (the JDK and Ghidra closures), the sample, the
  #            Java scripts, /proc, /sys, /dev/urandom, /dev/random
  #   write    /scratch (tmpfs: project, HOME, java.io.tmpdir) and /dev/null
  #   execute  w-ghidra, the JDK, Ghidra (decompile), and glibc (the ELF
  #            interpreter of java and decompile)
  # Sockets are denied by the profile and absent from the kernel (INV-2A-2).
  # w-ghidra copies the /dev/vdb sample into its scratch directory (Java sees
  # a block device as empty), imports with `-readOnly` (saving a program asks
  # FileIDFactory for a ServerSocket), and starts java without its own
  # process group (the profile denies setpgid).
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
      # Unwrapped clang: its resource directory (freestanding headers such as
      # stddef.h and stdint.h) is in its own closure.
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
