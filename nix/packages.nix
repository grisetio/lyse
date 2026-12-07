# Host packages (ARCHITECTURE.md 9.2). Called from flake.nix as
#   import ./nix/packages.nix { pkgs, lib, self, system }
# and built for `system` (aarch64-darwin, aarch64-linux, x86_64-linux).
#
# Each host crate is its own derivation. Only `lyse-vmm` sees
# LIBKRUN_LIB_DIR: its build script emits `rustc-link-lib=krun` from the
# library target, which would otherwise propagate into `lysed`, the one other
# crate that depends on `lyse-vmm`.
{
  pkgs,
  lib,
  self,
  system,
}:

let
  inherit (pkgs) stdenv;
  isDarwin = stdenv.hostPlatform.isDarwin;

  # lyse's own license (INV-LIC-1, docs/adr/0003-fsl-1.1-alv2.md):
  # FSL-1.1-ALv2, `free = false`. flake.nix allows it for lyse's own packages
  # only (allowUnfreePredicate).
  fsl11Alv2 = lib.licenses.fsl11Asl20;

  # libkrun without the libkrunfw loader (INV-LIC-4).
  libkrun = pkgs.callPackage ./libkrun.nix { };

  # Rust sources of the root workspace only, plus the root LICENSE. Never
  # copies target/ (including nested crates/*/target), guest/, spikes/, .work/
  # or .git/ into the store.
  cratesDir = ../crates;
  nestedTargets = lib.pipe (builtins.readDir cratesDir) [
    (lib.filterAttrs (_: type: type == "directory"))
    builtins.attrNames
    (map (name: cratesDir + "/${name}/target"))
    (builtins.filter builtins.pathExists)
  ];
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      # Every member sets license-file = "../../LICENSE" (INV-LIC-1).
      ../LICENSE
      (lib.fileset.difference cratesDir (lib.fileset.unions nestedTargets))
      # lyse-bench embeds tests/perf/queries.sql and tests tests/corpus/manifest.toml.
      ../tests/perf
      ../tests/corpus/manifest.toml
    ];
  };

  version = (lib.importTOML ../crates/lyse-cli/Cargo.toml).package.version;

  # One host crate of the root workspace.
  #   crate      Cargo package name
  #   sqlite     links the nixpkgs SQLite dynamically (INV-CLI-1)
  #   skipTests  test names skipped in the Nix build, each with a reason
  #   unitTestsOnly  run only the lib and bin unit tests. For crates whose
  #              tests/ suites start the real multi-process stack: they need
  #              cargo-built guest and host binaries under target/, short
  #              Unix socket paths and separate UIDs, so they run in
  #              `just test` instead of the Nix sandbox.
  #   extra      buildRustPackage attributes, merged recursively (lists
  #              such as nativeBuildInputs are replaced, not appended)
  mkHostCrate =
    {
      crate,
      sqlite ? false,
      skipTests ? { },
      unitTestsOnly ? false,
      extra ? { },
    }:
    pkgs.rustPlatform.buildRustPackage (
      lib.recursiveUpdate {
        pname = crate;
        inherit version src;

        cargoLock.lockFile = ../Cargo.lock;

        cargoBuildFlags = [
          "--package"
          crate
        ];
        cargoTestFlags = [
          "--package"
          crate
        ]
        ++ lib.optionals unitTestsOnly [
          "--lib"
          "--bins"
        ];
        # Every other selected test runs in the build.
        checkFlags = lib.concatMap (name: [
          "--skip"
          name
        ]) (builtins.attrNames skipTests);

        nativeBuildInputs = lib.optional sqlite pkgs.pkg-config;
        buildInputs = lib.optional sqlite pkgs.sqlite;

        env = lib.optionalAttrs sqlite {
          # rusqlite without `bundled`: libsqlite3-sys links these instead of
          # compiling its bundled copy.
          SQLITE3_LIB_DIR = "${lib.getLib pkgs.sqlite}/lib";
          SQLITE3_INCLUDE_DIR = "${lib.getDev pkgs.sqlite}/include";
        };

        meta = {
          license = fsl11Alv2;
          platforms = [
            "aarch64-darwin"
            "aarch64-linux"
            "x86_64-linux"
          ];
        };
      } extra
    );

  lyse-cli = mkHostCrate {
    crate = "lyse-cli";
    sqlite = true;
    extra.meta.mainProgram = "lyse";
  };

  lyse-daemon = mkHostCrate {
    crate = "lyse-daemon";
    sqlite = true;
    unitTestsOnly = true;
    extra.meta.mainProgram = "lysed";
  };

  lyse-trust = mkHostCrate {
    crate = "lyse-trust";
    sqlite = true;
    unitTestsOnly = true;
    extra.meta.mainProgram = "lyse-trustd";
  };

  lyse-bench = mkHostCrate {
    crate = "lyse-bench";
    sqlite = true;
    skipTests = {
      "forgery::tests::repository_manifest_lists_twelve_checks" =
        "reads tests/forgery, which is not in src";
      "leak::tests::repository_channel_list_is_well_formed" = "reads tests/leak, which is not in src";
    };
    extra.meta.mainProgram = "lyse-bench";
  };

  lyse-shim = mkHostCrate {
    crate = "lyse-shim";
    extra.meta.mainProgram = "lyse-shim";
  };

  lyse-vmm = mkHostCrate {
    crate = "lyse-vmm";
    extra = {
      nativeBuildInputs = lib.optional isDarwin pkgs.darwin.sigtool;
      buildInputs = [ libkrun ];

      # build.rs links libkrun and embeds its directory as an rpath, so
      # lyse-vmm needs no DYLD_LIBRARY_PATH (SIP strips it across
      # sandbox-exec). Never a libkrunfw directory (INV-LIC-4).
      env.LIBKRUN_LIB_DIR = "${lib.getLib libkrun}/lib";

      postInstall = ''
        install -Dm644 ${./seatbelt-vmm.sb} "$out/share/lyse/seatbelt-vmm.sb"
      '';

      # INV-VMM-1: lyse-vmm is the only binary that carries the hypervisor
      # entitlement. Signed ad hoc after strip, with sigtool's codesign, so
      # the build needs neither /usr/bin/codesign nor an unsandboxed builder.
      postFixup = lib.optionalString isDarwin ''
        codesign --force --sign - \
          --identifier lyse-vmm \
          --entitlements ${./entitlements.plist} \
          "$out/bin/lyse-vmm"
      '';

      passthru = { inherit libkrun; };
      meta.mainProgram = "lyse-vmm";
    };
  };

  # The installed host product. lyse-bench is a gate harness, not part of it.
  lyse = pkgs.symlinkJoin {
    name = "lyse-${version}";
    paths = [
      lyse-cli
      lyse-daemon
      lyse-trust
      lyse-vmm
    ];
    passthru = {
      inherit
        lyse-cli
        lyse-daemon
        lyse-trust
        lyse-vmm
        ;
    };
    meta = {
      description = "lyse host binaries and the lyse-vmm Seatbelt profile";
      mainProgram = "lyse";
      inherit (lyse-cli.meta) license platforms;
    };
  };
in
{
  inherit
    libkrun
    lyse-cli
    lyse-daemon
    lyse-trust
    lyse-vmm
    lyse-bench
    lyse-shim
    lyse
    ;
  default = lyse;
}
