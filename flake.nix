{
  description = "lyse: agent-native reverse engineering in Rust";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/31ecbaca1bdefa45dffc409f0250bd8039ea0010";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;

      hostSystems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      guestSystemFor =
        system:
        {
          aarch64-darwin = "aarch64-linux";
          aarch64-linux = "aarch64-linux";
          x86_64-linux = "x86_64-linux";
        }
        .${system};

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

      pkgsFor = lib.genAttrs (hostSystems ++ map guestSystemFor hostSystems) (
        system:
        import nixpkgs {
          inherit system;
          config.allowUnfreePredicate = allowLyseLicense;
        }
      );

      forAllSystems = f: lib.genAttrs hostSystems (system: f system pkgsFor.${system});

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
          sleighSpecs = sleighSpecsFor guestSystem pkgsFor.${guestSystem};
        };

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

      policySrc = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions (
          [
            ./Cargo.lock
            ./guest/Cargo.lock
            ./deny.toml
            ./Justfile
            ./licenses
            ./scripts
          ]
          ++ lib.optional (builtins.pathExists ./tests/perf) ./tests/perf
          ++ lib.optional (builtins.pathExists ./tests/corpus) ./tests/corpus
        );
      };
      sleighSpecsFor =
        system: pkgs:
        let
          ghidra = pkgsFor.${guestSystemFor system}.ghidra;
          processors = [
            "x86"
            "AARCH64"
            "ARM"
          ];
        in
        pkgs.runCommand "ghidra-sleigh-specs-${ghidra.version}" { passthru = { inherit processors; }; } ''
          for proc in ${lib.escapeShellArgs processors}; do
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
              sqlite
              actionlint
              shellcheck
              nixfmt
              shfmt
            ];

            buildInputs = [ pkgs.sqlite ];

            env = {
              SQLITE3_LIB_DIR = "${lib.getLib pkgs.sqlite}/lib";
              SQLITE3_INCLUDE_DIR = "${lib.getDev pkgs.sqlite}/include";
              RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
              LYSE_SLEIGH_DIR = "${sleighSpecsFor system pkgs}/Ghidra/Processors";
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
