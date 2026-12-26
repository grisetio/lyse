{
  pkgs,
  lib,
  self,
  system,
  sleighSpecs,
}:

let
  inherit (pkgs) stdenv;
  isDarwin = stdenv.hostPlatform.isDarwin;

  fsl11Alv2 = lib.licenses.fsl11Asl20;

  libkrun = pkgs.callPackage ./libkrun.nix { };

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
      ../LICENSE
      (lib.fileset.difference cratesDir (lib.fileset.unions nestedTargets))
      ../tests/perf
      ../tests/corpus/manifest.toml
    ];
  };

  version = (lib.importTOML ../crates/lyse-cli/Cargo.toml).package.version;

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
        checkFlags = lib.concatMap (name: [
          "--skip"
          name
        ]) (builtins.attrNames skipTests);

        nativeBuildInputs = lib.optional sqlite pkgs.pkg-config;
        buildInputs = lib.optional sqlite pkgs.sqlite;

        env = lib.optionalAttrs sqlite {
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
      "eval::suite::tests::hard_dev_suite_parses_with_four_tasks_outside_the_holdout_lock" =
        "reads tests/eval, which is not in src";
      "eval::tests::hard_dev_references_pass_their_oracle_and_mutants_fail" =
        "reads tests/eval, which is not in src";
      "eval::suite::tests::hard_tier3_mirror_suite_parses_with_five_tasks_outside_the_holdout_lock" =
        "reads tests/eval, which is not in src";
      "eval::tests::hard_tier3_mirror_references_pass_their_oracle_and_mutants_fail" =
        "reads tests/eval, which is not in src";
      "eval::tests::replay_check_accepts_only_the_exact_bundle" = "reads tests/eval, which is not in src";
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

      env.LIBKRUN_LIB_DIR = "${lib.getLib libkrun}/lib";

      postInstall = ''
        install -Dm644 ${./seatbelt-vmm.sb} "$out/share/lyse/seatbelt-vmm.sb"
      '';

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
  verify-toolchain =
    let
      clang = pkgs.llvmPackages.clang-unwrapped;
      inherit (pkgs) lld;
    in
    pkgs.runCommand "verify-toolchain-${clang.version}"
      {
        passthru = {
          inherit clang lld sleighSpecs;
        };
        meta = {
          description = "Unwrapped clang, ld.lld and SLEIGH specs of the lyse verifier (w-verify)";
          license = [
            lib.licenses.asl20
            lib.licenses.llvm-exception
          ];
          platforms = [
            "aarch64-darwin"
            "aarch64-linux"
            "x86_64-linux"
          ];
        };
      }
      ''
        mkdir -p "$out/bin" "$out/lib" "$out/share/sleigh"
        ln -s ${clang}/bin/clang "$out/bin/clang"
        ln -s ${lld}/bin/ld.lld "$out/bin/ld.lld"
        ln -s ${lib.getLib clang}/lib/clang "$out/lib/clang"
        ln -s ${sleighSpecs}/Ghidra "$out/share/sleigh/Ghidra"

        resource=$("$out/bin/clang" -print-resource-dir)
        test -f "$resource/include/stdint.h"
        for proc in x86 AARCH64; do
          test -d "$out/share/sleigh/Ghidra/Processors/$proc/data/languages"
        done
        cd "$(mktemp -d)"
        printf '#include <stdint.h>\nuint32_t f(uint32_t x) { return x * 3u; }\n' > t.c
        for triple in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu; do
          "$out/bin/clang" --target=$triple -std=c17 -ffreestanding -nostdinc \
            -isystem "$resource/include" -Wall -Wextra -Werror -O2 -c t.c -o t.o
          "$out/bin/ld.lld" -e f -o t.elf t.o
        done
      '';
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
    verify-toolchain
    ;
  default = lyse;
}
