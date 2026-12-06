# Linux guest artifacts (ARCHITECTURE.md 9.2). Called from flake.nix as
#   import ./nix/images.nix { pkgs, lib, self, system, hostSystem }
# where `pkgs` and `system` are the guest Linux system. On aarch64-darwin they
# are aarch64-linux, so every derivation here runs on an aarch64-linux builder.
#
# Exports:
#   guest-kernel  nix/kernel.nix (no CONFIG_INET, no CONFIG_IPV6)
#   guest-bins    the guest workspace, statically linked against musl
#   image-zone2a  Zone 2A analysis root filesystem (SquashFS)
#   image-zone2b  Zone 2B verifier root filesystem (SquashFS)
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
    ];
  };

  # lyse's own license (INV-LIC-1, docs/adr/0003-fsl-1.1-alv2.md):
  # FSL-1.1-ALv2, `free = false`. flake.nix allows it for lyse's own packages
  # only (allowUnfreePredicate).
  fsl11Alv2 = lib.licenses.fsl11Asl20;

  guestVersion = (lib.importTOML ../guest/crates/lyse-guest/Cargo.toml).package.version;

  guest-kernel = pkgs.callPackage ./kernel.nix { };

  # The SLEIGH language sources icicle-vm compiles at runtime in w-verify.
  # Taken from the Ghidra source pinned by nixpkgs.
  sleighProcessors = [
    "x86"
    "AARCH64"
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
    # lyse-guest, w-native, w-kuna, w-verify, w-ghidra.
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
  #   notes        free-form notes recorded in manifest.json
  mkImage =
    {
      name,
      zone,
      bins,
      storePaths ? [ ],
      setup ? "",
      initArgs,
      notes ? [ ],
    }:
    let
      closure = pkgs.closureInfo { rootPaths = storePaths; };
      manifestBase = builtins.toFile "lyse-image-${name}-base.json" (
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
          kernel_cmdline = "quiet panic=-1 root=/dev/vda ro rootfstype=squashfs init=/sbin/init -- ${lib.concatStringsSep " " initArgs}";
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

  image-zone2a = mkImage {
    name = "zone2a";
    zone = "2a";
    bins = [
      "lyse-guest"
      "lyse-jail"
      "w-native"
      "w-kuna"
      "w-ghidra"
    ];
    setup = ''
      cp -R ${guest-bins}/share/lyse/ghidra-scripts "$root/usr/share/lyse/ghidra-scripts"
    '';
    initArgs = [
      "--zone"
      "2a"
      "--jail-bin"
      "/bin/lyse-jail"
      "--w-native"
      "/bin/w-native"
    ];
    notes = [
      "w-kuna needs the kuna CLI at /usr/bin/kuna; it is not in this image yet (Step 5)."
      "w-ghidra needs a JDK and Ghidra; they ship in a separate w-ghidra image (Step 7). Its scripts are in /usr/share/lyse/ghidra-scripts."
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
    image-zone2a
    image-zone2b
    ;
}
