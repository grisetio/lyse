{
  description = "lyse: agent-native reverse engineering in Rust";

  # Pinned nixpkgs: rustc 1.99.0, cargo-deny 0.20.2, hyperfine 2.0.0, sqlite 3.53.3.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/31ecbaca1bdefa45dffc409f0250bd8039ea0010";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;

      # ARCHITECTURE.md 1.1 and 9.2: supported host platforms.
      hostSystems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      # Guest images are always Linux. A macOS host builds the aarch64-linux
      # images through its aarch64-linux remote builder (ARCHITECTURE.md 9.2).
      guestSystemFor =
        system:
        {
          aarch64-darwin = "aarch64-linux";
          aarch64-linux = "aarch64-linux";
          x86_64-linux = "x86_64-linux";
        }
        .${system};

      # lyse's own packages are FSL-1.1-ALv2 (INV-LIC-1,
      # docs/adr/0003-fsl-1.1-alv2.md), which nixpkgs marks `free = false`.
      # Allow exactly these packages, and only under that license. Every other
      # unfree package is still refused.
      lyseOwnPackages = [
        "lyse"
        "lyse-cli"
        "lyse-daemon"
        "lyse-trust"
        "lyse-vmm"
        "lyse-bench"
        "lyse-shim"
        "lyse-guest-bins"
      ];
      allowLyseLicense =
        pkg:
        let
          licenses = lib.toList (pkg.meta.license or [ ]);
        in
        builtins.elem (lib.getName pkg) lyseOwnPackages
        && licenses != [ ]
        && lib.all (l: l == lib.licenses.fsl11Asl20) licenses;

      # nixpkgs for every host and guest system, with that one allowance.
      pkgsFor = lib.genAttrs (hostSystems ++ map guestSystemFor hostSystems) (
        system:
        import nixpkgs {
          inherit system;
          config.allowUnfreePredicate = allowLyseLicense;
        }
      );

      forAllSystems = f: lib.genAttrs hostSystems (system: f system pkgsFor.${system});

      # Wave B hooks. Each file is optional, so `nix flake check` passes before
      # it exists. Contracts:
      #
      #   nix/packages.nix : { pkgs, lib, self, system, sleighSpecs } ->
      #                      attrset of host derivations (lyse-cli,
      #                      lyse-daemon, lyse-trust, lyse-vmm, lyse-bench,
      #                      verify-toolchain, ...). Built for `system`.
      #   nix/images.nix   : { pkgs, lib, self, system, hostSystem } -> attrset
      #                      of Linux guest derivations (guest kernel, Zone 2A
      #                      image, verifier image, ...). `pkgs` and `system`
      #                      are the guest system; `hostSystem` is the system
      #                      the flake output is exposed under.
      #   nix/corpus.nix   : { pkgs, lib, self, system, guestPkgs } -> { corpus }
      #                      the test corpus, built for host `system`.
      #   nix/checks.nix   : { pkgs, lib, self, system, packages } -> attrset of
      #                      extra checks for `system`.
      #
      # Attribute names from these files must not collide; a collision is
      # an evaluation error rather than a silent override.
      importIfExists =
        path: args:
        if builtins.pathExists path then
          let
            value = import path args;
          in
          assert lib.assertMsg (builtins.isAttrs value) "${toString path} must evaluate to an attribute set";
          value
        else
          { };

      mergeDisjoint =
        what: a: b:
        let
          common = builtins.attrNames (builtins.intersectAttrs a b);
        in
        assert lib.assertMsg (common == [ ]) "${what}: duplicate attribute names: ${toString common}";
        a // b;

      hostPackagesFor =
        system: pkgs:
        importIfExists ./nix/packages.nix {
          inherit
            pkgs
            lib
            self
            system
            ;
          sleighSpecs = sleighSpecsFor system pkgs;
        };

      guestImagesFor =
        system:
        let
          guestSystem = guestSystemFor system;
        in
        importIfExists ./nix/images.nix {
          pkgs = pkgsFor.${guestSystem};
          inherit lib self;
          system = guestSystem;
          hostSystem = system;
        };

      # The test corpus (ARCHITECTURE.md 9.5) builds on the host system; its
      # ELF and PE fixtures cross-compile with the host's clang and lld.
      corpusFor =
        system: pkgs:
        importIfExists ./nix/corpus.nix {
          inherit
            pkgs
            lib
            self
            system
            ;
          guestPkgs = pkgsFor.${guestSystemFor system};
        };

      packagesFor =
        system: pkgs:
        lib.foldl' (acc: mergeDisjoint "packages.${system}" acc) { } [
          (hostPackagesFor system pkgs)
          (guestImagesFor system)
          (corpusFor system pkgs)
        ];

      # Files the policy check reads. Kept small so the check does not
      # rebuild when Rust sources change.
      policySrc = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions (
          [
            ./deny.toml
            ./Justfile
            ./licenses
            ./scripts
          ]
          ++ lib.optional (builtins.pathExists ./tests/perf) ./tests/perf
          ++ lib.optional (builtins.pathExists ./tests/corpus) ./tests/corpus
        );
      };
      # SLEIGH processor specs (x86, AARCH64, and ARM) extracted from the nixpkgs
      # Ghidra source tarball so `w-verify` tests run hermetically in `nix develop`
      # on every host without needing `/tmp/lyse-sleigh-specs` or a Linux builder.
      sleighSpecsFor =
        system: pkgs:
        let
          ghidra = pkgsFor.${guestSystemFor system}.ghidra;
        in
        pkgs.runCommand "ghidra-sleigh-specs-${ghidra.version}" { } ''
          for proc in x86 AARCH64 ARM; do
            mkdir -p "$out/Ghidra/Processors/$proc/data"
            cp -R ${ghidra.src}/Ghidra/Processors/"$proc"/data/languages \
              "$out/Ghidra/Processors/$proc/data/"
          done
          cp ${ghidra.src}/LICENSE "$out/LICENSE"
        '';
    in
    {
      devShells = forAllSystems (
        system: pkgs: {
          default = pkgs.mkShell {
            name = "lyse-dev";

            nativeBuildInputs = with pkgs; [
              rustc
              cargo
              clippy
              rustfmt
              cargo-deny
              hyperfine
              pkg-config
              just
              python3
              clang
              lld
              llvmPackages.llvm
              git
              sqlite # sqlite3 CLI for inspecting snapshots
            ];

            # Libraries in buildInputs so the pkg-config setup hook puts
            # sqlite's .pc file on PKG_CONFIG_PATH.
            buildInputs = [ pkgs.sqlite ];

            env = {
              # INV-CLI-1: rusqlite without `bundled` links the nixpkgs SQLite
              # dynamically. libsqlite3-sys reads these instead of compiling
              # its bundled copy.
              SQLITE3_LIB_DIR = "${lib.getLib pkgs.sqlite}/lib";
              SQLITE3_INCLUDE_DIR = "${lib.getDev pkgs.sqlite}/include";
              RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
              LYSE_SLEIGH_DIR = "${sleighSpecsFor system pkgs}/Ghidra/Processors";
              # The Justfile runs recipes directly when this is set, and wraps
              # them in `nix develop` otherwise.
              LYSE_DEVSHELL = "1";
            };
          };
        }
      );

      packages = forAllSystems packagesFor;

      checks = forAllSystems (
        system: pkgs:
        let
          packages = packagesFor system pkgs;
          policy =
            pkgs.runCommand "lyse-policy-check"
              {
                nativeBuildInputs = [
                  pkgs.python3
                  pkgs.just
                ];
              }
              ''
                cd ${policySrc}
                # INV-LIC-5 and INV-LIC-7 need no Cargo workspace or network.
                python3 -I scripts/license-audit.py --repo . --only lic5,lic7
                python3 -I -c 'import ast, sys; [ast.parse(open(p).read(), p) for p in sys.argv[1:]]' scripts/*.py
                just --justfile Justfile --summary >/dev/null
                touch $out
              '';
        in
        mergeDisjoint "checks.${system}" { inherit policy; } (
          importIfExists ./nix/checks.nix {
            inherit
              pkgs
              lib
              self
              system
              packages
              ;
          }
        )
      );

      formatter = forAllSystems (system: pkgs: pkgs.nixfmt);
    };
}
