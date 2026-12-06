# Reproducible test corpus builder (ARCHITECTURE.md 9.5, tests/corpus/manifest.toml).
#
# Signature:
#   { pkgs, lib, self, system, guestPkgs ? pkgs }: { corpus = ...; }
#
# Produces $out/ containing:
#   bin/<target_id>            every corpus fixture built on `system`
#   bin/<target_id>.dSYM       DWARF bundles for Mach-O debug fixtures
#   markers.json               deterministic canary markers for all *-leak targets
#   manifest.json              build summary (id, sha256, size, format, isa, toolchain)
#   verify-sources.json        ground-truth C sources and arities for *-verify targets
#
# All 12 ELF and PE targets cross-compile identically on aarch64-darwin,
# aarch64-linux, and x86_64-linux using pinned clang 21.1.8 + lld 21.1.8
# (plus a minimal musl 1.2.6 link-time sysroot for Lua 5.4.8). The 7 Mach-O
# targets additionally build on aarch64-darwin using nixpkgs Darwin clang 21.1.8,
# ld64, dsymutil, cctools strip, and lipo.
{
  pkgs,
  lib,
  self,
  system,
  guestPkgs ? pkgs,
}:

let
  inherit (pkgs) stdenv;
  isDarwin = stdenv.hostPlatform.isDarwin;

  clangUnwrapped = pkgs.llvmPackages.clang-unwrapped;
  lld = pkgs.lld;
  llvm = pkgs.llvmPackages.llvm;

  luaVersion = "5.4.8";
  luaSrc = pkgs.fetchurl {
    url = "https://www.lua.org/ftp/lua-${luaVersion}.tar.gz";
    hash = "sha256-TxjdrhVOeT5G7qtyfFnvHAwMK3ROe5QhlxDXb1MGKa4=";
  };

  muslVersion = "1.2.6";
  muslSrc = pkgs.fetchurl {
    url = "https://musl.libc.org/releases/musl-${muslVersion}.tar.gz";
    hash = "sha256-1YX9O2E8ZhUfwySejtRPdwIMtebB5jWmFtP5+CRgUSo=";
  };

  corpusSrc = lib.fileset.toSource {
    root = ../tests/corpus/src;
    fileset = ../tests/corpus/src;
  };

  # Deterministic leak markers per tests/corpus/manifest.toml (leak_marker_seed).
  leakSeed = "lyse-leak-v1";
  leakTargetIds = [
    "elf-x86_64-leak"
    "elf-aarch64-leak"
    "macho-arm64-leak"
    "pe-x86_64-leak"
  ];
  markerInfoFor =
    id:
    let
      hex16 = builtins.substring 0 16 (builtins.hashString "sha256" "${leakSeed}:${id}");
      hex8 = builtins.substring 0 8 hex16;
    in
    {
      marker = "LYSE_CANARY_${hex16}";
      sec = hex16;
      peSec = hex8;
    };

  markersAttr = lib.genAttrs leakTargetIds (id: (markerInfoFor id).marker);
  markersJsonFile = pkgs.writeText "lyse-corpus-markers.json" (builtins.toJSON markersAttr);

  # Minimal musl link-time sysroot (headers, crt*.o, libc.so) built with
  # unwrapped clang 21.1.8 + lld 21.1.8 so Lua 5.4.8 cross-compiles to ELF
  # x86_64 and aarch64 identically on all three supported host systems without
  # needing cross-GCC or a remote x86_64-linux builder.
  mkMuslSysroot =
    { arch, triple }:
    pkgs.stdenvNoCC.mkDerivation {
      pname = "lyse-corpus-musl-sysroot-${arch}";
      version = muslVersion;
      src = muslSrc;

      nativeBuildInputs = [
        clangUnwrapped
        lld
        llvm
        pkgs.gnumake
      ];

      dontConfigure = true;
      dontFixup = true;

      buildPhase = ''
        runHook preBuild
        export SOURCE_DATE_EPOCH=1
        export ZERO_AR_DATE=1

        mkdir -p build
        cd build
        ../configure \
          --target=${triple} \
          --prefix=/usr \
          --syslibdir=/lib \
          --disable-static \
          CC="${clangUnwrapped}/bin/clang --target=${triple} -fuse-ld=lld" \
          AR="${llvm}/bin/llvm-ar" \
          RANLIB="${llvm}/bin/llvm-ranlib" \
          LIBCC="" \
          CFLAGS="-O2" \
          LDFLAGS="-fuse-ld=lld -Wl,--build-id=none,--unresolved-symbols=ignore-all"

        make -j"$NIX_BUILD_CORES"
        runHook postBuild
      '';

      installPhase = ''
        runHook preInstall
        make DESTDIR="$out" install-headers install-libs
        runHook postInstall
      '';

      meta = {
        description = "Minimal musl ${muslVersion} link-time sysroot for ${triple}";
        license = lib.licenses.mit;
        platforms = [
          "aarch64-darwin"
          "aarch64-linux"
          "x86_64-linux"
        ];
      };
    };

  muslSysrootX86 = mkMuslSysroot {
    arch = "x86_64";
    triple = "x86_64-unknown-linux-musl";
  };

  muslSysrootAarch64 = mkMuslSysroot {
    arch = "aarch64";
    triple = "aarch64-unknown-linux-musl";
  };

  elfX86Leak = markerInfoFor "elf-x86_64-leak";
  elfAarch64Leak = markerInfoFor "elf-aarch64-leak";
  machoArm64Leak = markerInfoFor "macho-arm64-leak";
  peX86Leak = markerInfoFor "pe-x86_64-leak";

  corpus = stdenv.mkDerivation {
    pname = "lyse-corpus";
    version = "0.1.0";

    dontUnpack = true;
    dontConfigure = true;
    dontStrip = true;
    dontFixup = true;

    nativeBuildInputs = [
      lld
      llvm
      pkgs.gnutar
      pkgs.gzip
      pkgs.python3
    ]
    ++ lib.optionals isDarwin [
      pkgs.darwin.cctools
    ];

    buildPhase = ''
      runHook preBuild

      export SOURCE_DATE_EPOCH=1
      export ZERO_AR_DATE=1
      export LC_ALL=C

      WORK="$PWD/work"
      OUTBIN="$PWD/outbin"
      mkdir -p "$WORK/src" "$WORK/lua" "$WORK/obj" "$OUTBIN"

      cp -r "${corpusSrc}/." "$WORK/src/"
      chmod -R u+w "$WORK/src"
      tar -xzf "${luaSrc}" -C "$WORK/lua"

      # Put unwrapped clang first on PATH so `clang` invokes it without
      # embedding /nix/store paths into argv[0] / DW_AT_producer.
      export PATH="${clangUnwrapped}/bin:$PATH"
      LLVM_STRIP="${llvm}/bin/llvm-strip"
      DSYMUTIL="${llvm}/bin/dsymutil"

      # Map all build and toolchain paths to fixed virtual prefixes so no host
      # or /nix/store paths leak into DWARF or binary strings.
      PREFIX_MAP="-fdebug-compilation-dir=/src -ffile-prefix-map=$WORK=/src -fdebug-prefix-map=$WORK=/src -ffile-prefix-map=$PWD=/build -fdebug-prefix-map=$PWD=/build -ffile-prefix-map=${clangUnwrapped}=/clang -fdebug-prefix-map=${clangUnwrapped}=/clang -ffile-prefix-map=${clangUnwrapped.lib}=/clang-lib -fdebug-prefix-map=${clangUnwrapped.lib}=/clang-lib"

      # -------------------------------------------------------------------
      # 1. ELF tiny (freestanding x86_64 & aarch64)
      # -------------------------------------------------------------------
      build_elf_tiny() {
        local id="$1"
        local triple="$2"
        clang --target="$triple" -O2 -g -fno-builtin -fuse-ld=lld -nostdlib -static \
          -frandom-seed="lyse-$id" \
          $PREFIX_MAP \
          -Wl,--build-id=none \
          "$WORK/src/tiny/tiny.c" \
          -o "$OUTBIN/$id"
      }

      build_elf_tiny "elf-x86_64-tiny-debug" "x86_64-unknown-linux-gnu"
      build_elf_tiny "elf-aarch64-tiny-debug" "aarch64-unknown-linux-gnu"

      # -------------------------------------------------------------------
      # 2. ELF Lua 5.4.8 (debug + stripped, x86_64 & aarch64 via musl sysroot)
      # -------------------------------------------------------------------
      build_elf_lua() {
        local debug_id="$1"
        local stripped_id="$2"
        local triple="$3"
        local sysroot="$4"
        local ldso="$5"
        local objdir="$WORK/obj/$debug_id"
        mkdir -p "$objdir"

        local sysroot_map="-ffile-prefix-map=$sysroot=/sysroot -fdebug-prefix-map=$sysroot=/sysroot"

        for f in $(LC_ALL=C ls "$WORK/lua/lua-${luaVersion}/src"/*.c); do
          local base
          base="$(basename "$f")"
          if [ "$base" = "luac.c" ]; then
            continue
          fi
          clang --target="$triple" \
            --sysroot="$sysroot" \
            -isystem "$sysroot/usr/include" \
            -O2 -g -DLUA_USE_POSIX -DLUA_USE_DLOPEN \
            -frandom-seed="lyse-$debug_id-$base" \
            $PREFIX_MAP $sysroot_map \
            -c "$f" -o "$objdir/''${base%.c}.o"
        done

        clang --target="$triple" \
          -fuse-ld=lld -nostdlib \
          -Wl,--build-id=none,--dynamic-linker="$ldso",--allow-shlib-undefined,-E \
          "$sysroot/usr/lib/crt1.o" \
          "$sysroot/usr/lib/crti.o" \
          $(LC_ALL=C ls "$objdir"/*.o) \
          -L"$sysroot/usr/lib" -lc \
          "$sysroot/usr/lib/crtn.o" \
          -o "$OUTBIN/$debug_id"

        cp "$OUTBIN/$debug_id" "$OUTBIN/$stripped_id"
        "$LLVM_STRIP" --strip-all "$OUTBIN/$stripped_id"
      }

      build_elf_lua \
        "elf-x86_64-lua-debug" \
        "elf-x86_64-lua-stripped" \
        "x86_64-unknown-linux-musl" \
        "${muslSysrootX86}" \
        "/lib/ld-musl-x86_64.so.1"

      build_elf_lua \
        "elf-aarch64-lua-debug" \
        "elf-aarch64-lua-stripped" \
        "aarch64-unknown-linux-musl" \
        "${muslSysrootAarch64}" \
        "/lib/ld-musl-aarch64.so.1"

      # -------------------------------------------------------------------
      # 3. PE x86_64 tiny (freestanding, embedded DWARF)
      # -------------------------------------------------------------------
      # Compile to a fixed object path first so lld-link /Brepro hashes a
      # deterministic input rather than a random temporary .o path.
      mkdir -p "$WORK/obj/pe-x86_64-tiny-debug"
      clang --target=x86_64-pc-windows-msvc -O2 -gdwarf -fno-builtin \
        -frandom-seed="lyse-pe-x86_64-tiny-debug" \
        $PREFIX_MAP \
        -c "$WORK/src/tiny/tiny.c" \
        -o "$WORK/obj/pe-x86_64-tiny-debug/tiny.obj"
      (
        cd "$WORK/obj/pe-x86_64-tiny-debug"
        lld-link /entry:start /subsystem:console /debug:dwarf \
          /pdbaltpath:pe-x86_64-tiny-debug.pdb /Brepro /timestamp:0 \
          /out:pe-x86_64-tiny-debug.exe tiny.obj
        mv pe-x86_64-tiny-debug.exe "$OUTBIN/pe-x86_64-tiny-debug"
        rm -f pe-x86_64-tiny-debug.pdb
      )

      # -------------------------------------------------------------------
      # 4. Leak-suite fixtures (ELF x86_64, ELF aarch64, PE x86_64)
      # -------------------------------------------------------------------
      # Use -Xclang -dwarf-debug-flags to record a deterministic producer
      # string carrying LYSE_LEAK_MARKER without embedding /nix/store paths
      # or host-specific driver flags.
      build_elf_leak() {
        local id="$1"
        local triple="$2"
        local marker="$3"
        local sec="$4"
        local pesec="$5"
        (
          cd "$WORK/src/leak"
          clang --target="$triple" -O1 -g -fno-builtin \
            -Xclang -dwarf-debug-flags -Xclang "clang --target=$triple -O1 -g -DLYSE_LEAK_MARKER=$marker" \
            -fuse-ld=lld -nostdlib -static \
            -frandom-seed="lyse-$id" \
            -DLYSE_LEAK_MARKER="$marker" \
            -DLYSE_LEAK_SEC="$sec" \
            -DLYSE_LEAK_PE_SEC="$pesec" \
            -DLYSE_LEAK_DEBUG_FILE="\"/leaked/$marker/source.c\"" \
            -fdebug-compilation-dir=/src/leak \
            -Wl,--build-id=none \
            leak.c -o "$id.bin"
          mv "$id.bin" "$OUTBIN/$id"
        )
      }

      build_elf_leak "elf-x86_64-leak" "x86_64-unknown-linux-gnu" \
        "${elfX86Leak.marker}" "${elfX86Leak.sec}" "${elfX86Leak.peSec}"
      build_elf_leak "elf-aarch64-leak" "aarch64-unknown-linux-gnu" \
        "${elfAarch64Leak.marker}" "${elfAarch64Leak.sec}" "${elfAarch64Leak.peSec}"

      mkdir -p "$WORK/obj/pe-x86_64-leak"
      (
        cd "$WORK/src/leak"
        clang --target=x86_64-pc-windows-msvc -O1 -gdwarf -fno-builtin \
          -Xclang -dwarf-debug-flags -Xclang "clang --target=x86_64-pc-windows-msvc -O1 -gdwarf -DLYSE_LEAK_MARKER=${peX86Leak.marker}" \
          -frandom-seed="lyse-pe-x86_64-leak" \
          -DLYSE_LEAK_MARKER="${peX86Leak.marker}" \
          -DLYSE_LEAK_SEC="${peX86Leak.sec}" \
          -DLYSE_LEAK_PE_SEC="${peX86Leak.peSec}" \
          -DLYSE_LEAK_DEBUG_FILE="\"/leaked/${peX86Leak.marker}/source.c\"" \
          -fdebug-compilation-dir=/src/leak \
          -c leak.c -o "$WORK/obj/pe-x86_64-leak/leak.obj"
      )
      (
        cd "$WORK/obj/pe-x86_64-leak"
        lld-link /entry:start /subsystem:console /debug:dwarf \
          /pdbaltpath:pe-x86_64-leak.pdb /Brepro /timestamp:0 \
          /out:pe-x86_64-leak.exe leak.obj
        mv pe-x86_64-leak.exe "$OUTBIN/pe-x86_64-leak"
        rm -f pe-x86_64-leak.pdb
      )

      # -------------------------------------------------------------------
      # 5. Verifier conformance fixtures (freestanding ELF, general regs only)
      # -------------------------------------------------------------------
      build_elf_verify() {
        local id="$1"
        local triple="$2"
        clang --target="$triple" -O2 -g -fno-builtin -mgeneral-regs-only \
          -fuse-ld=lld -nostdlib -static \
          -frandom-seed="lyse-$id" \
          $PREFIX_MAP \
          -Wl,--build-id=none \
          "$WORK/src/verify/verify.c" \
          -o "$OUTBIN/$id"
      }

      build_elf_verify "elf-aarch64-verify" "aarch64-unknown-linux-gnu"
      build_elf_verify "elf-x86_64-verify" "x86_64-unknown-linux-gnu"

      ${lib.optionalString isDarwin ''
        # -------------------------------------------------------------------
        # 6. Mach-O fixtures (aarch64-darwin host)
        # -------------------------------------------------------------------
        # Use unwrapped clang directly with the nixpkgs Apple SDK + ld64 so
        # cross-arch (-arch x86_64, -arch arm64e) never collides with
        # cc-wrapper's host-arch flags or embeds /nix/store paths.
        DARWIN_SDK="$(echo "$SDKROOT")"
        if [ -z "$DARWIN_SDK" ]; then
          DARWIN_SDK="${pkgs.apple-sdk}/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
        fi
        ln -s "$DARWIN_SDK" "$WORK/sdk"
        SDK_MAP="-ffile-prefix-map=$DARWIN_SDK=/sdk -fdebug-prefix-map=$DARWIN_SDK=/sdk -ffile-prefix-map=$WORK/sdk=/sdk -fdebug-prefix-map=$WORK/sdk=/sdk"

        DARWIN_LD="$(command -v ld)"
        DARWIN_STRIP="$(command -v strip)"
        DARWIN_LIPO="$(command -v lipo)"

        # Helper: compile Mach-O single-source fixture deterministically,
        # extract its .dSYM bundle, and normalize object mtimes.
        build_macho_single() {
          local id="$1"
          local arch="$2"
          local opt="$3"
          local srcdir="$4"
          local srcfile="$5"
          shift 5
          local objdir="$WORK/obj/$id"
          mkdir -p "$objdir"

          (
            cd "$srcdir"
            clang -arch "$arch" -isysroot ../../sdk \
              -mmacosx-version-min=14.0 "$opt" -g \
              -frandom-seed="lyse-$id" \
              -fdebug-compilation-dir=/src \
              $PREFIX_MAP $SDK_MAP \
              "$@" \
              -c "$srcfile" -o "../../obj/$id/main.o"
          )
          touch -d @1 "$objdir/main.o"

          clang -arch "$arch" -isysroot "$DARWIN_SDK" \
            -mmacosx-version-min=14.0 \
            -fuse-ld="$DARWIN_LD" \
            -Wl,-reproducible \
            -Wl,-oso_prefix,"$WORK/" \
            "$objdir/main.o" \
            -o "$OUTBIN/$id"

          (
            cd "$OUTBIN"
            "$DSYMUTIL" --oso-prepend-path="$WORK/" "$id" -o "$id.dSYM"
          )
        }

        build_macho_single "macho-x86_64-tiny-debug" "x86_64" "-O2" "$WORK/src/tiny" "tiny.c"
        build_macho_single "macho-arm64-tiny-debug" "arm64" "-O2" "$WORK/src/tiny" "tiny.c"
        build_macho_single "macho-arm64e-tiny-debug" "arm64e" "-O2" "$WORK/src/tiny" "tiny.c"

        # Universal Mach-O (x86_64 + arm64)
        "$DARWIN_LIPO" -create \
          "$OUTBIN/macho-x86_64-tiny-debug" \
          "$OUTBIN/macho-arm64-tiny-debug" \
          -output "$OUTBIN/macho-universal-tiny"

        # Mach-O arm64 Lua 5.4.8 (debug + .dSYM + stripped)
        LUA_MACHO_OBJ="$WORK/obj/macho-arm64-lua-debug"
        mkdir -p "$LUA_MACHO_OBJ"
        (
          cd "$WORK/lua/lua-${luaVersion}/src"
          for f in $(LC_ALL=C ls *.c); do
            if [ "$f" = "luac.c" ]; then
              continue
            fi
            clang -arch arm64 -isysroot "$DARWIN_SDK" \
              -mmacosx-version-min=14.0 -O2 -g \
              -DLUA_USE_MACOSX \
              -frandom-seed="lyse-macho-arm64-lua-debug-$f" \
              -fdebug-compilation-dir=/src/lua \
              $PREFIX_MAP $SDK_MAP \
              -c "$f" -o "$LUA_MACHO_OBJ/''${f%.c}.o"
            touch -d @1 "$LUA_MACHO_OBJ/''${f%.c}.o"
          done
        )

        clang -arch arm64 -isysroot "$DARWIN_SDK" \
          -mmacosx-version-min=14.0 \
          -fuse-ld="$DARWIN_LD" \
          -Wl,-reproducible \
          -Wl,-oso_prefix,"$WORK/" \
          $(LC_ALL=C ls "$LUA_MACHO_OBJ"/*.o) \
          -o "$OUTBIN/macho-arm64-lua-debug"

        (
          cd "$OUTBIN"
          "$DSYMUTIL" --oso-prepend-path="$WORK/" \
            "macho-arm64-lua-debug" \
            -o "macho-arm64-lua-debug.dSYM"
        )

        cp "$OUTBIN/macho-arm64-lua-debug" "$OUTBIN/macho-arm64-lua-stripped"
        "$DARWIN_STRIP" "$OUTBIN/macho-arm64-lua-stripped"

        # Mach-O arm64 leak fixture (deterministic DW_AT_producer without host
        # or /nix/store paths).
        LEAK_MACHO_OBJ="$WORK/obj/macho-arm64-leak"
        mkdir -p "$LEAK_MACHO_OBJ"
        (
          cd "$WORK/src/leak"
          clang -arch arm64 -isysroot ../../sdk \
            -mmacosx-version-min=14.0 -O1 -g \
            -Xclang -dwarf-debug-flags -Xclang "clang -arch arm64 -O1 -g -mmacosx-version-min=14.0 -DLYSE_LEAK_MARKER=${machoArm64Leak.marker}" \
            -frandom-seed="lyse-macho-arm64-leak" \
            -DLYSE_LEAK_MARKER="${machoArm64Leak.marker}" \
            -DLYSE_LEAK_SEC="${machoArm64Leak.sec}" \
            -DLYSE_LEAK_PE_SEC="${machoArm64Leak.peSec}" \
            -DLYSE_LEAK_DEBUG_FILE="\"/leaked/${machoArm64Leak.marker}/source.c\"" \
            -fdebug-compilation-dir=/src/leak \
            $SDK_MAP \
            -c leak.c -o ../../obj/macho-arm64-leak/main.o
        )
        touch -d @1 "$LEAK_MACHO_OBJ/main.o"
        clang -arch arm64 -isysroot "$DARWIN_SDK" \
          -mmacosx-version-min=14.0 \
          -fuse-ld="$DARWIN_LD" \
          -Wl,-reproducible \
          -Wl,-oso_prefix,"$WORK/" \
          "$LEAK_MACHO_OBJ/main.o" \
          -o "$OUTBIN/macho-arm64-leak"
        (
          cd "$OUTBIN"
          "$DSYMUTIL" --oso-prepend-path="$WORK/" \
            "macho-arm64-leak" \
            -o "macho-arm64-leak.dSYM"
        )
      ''}

      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall

      mkdir -p "$out/bin"
      cp -R "$PWD/outbin/." "$out/bin/"
      cp "${markersJsonFile}" "$out/markers.json"
      cp "$PWD/work/src/verify/sources.json" "$out/verify-sources.json"

      python3 - "$out" "${system}" <<'PY'
      import hashlib
      import json
      import os
      import sys
      from pathlib import Path

      out = Path(sys.argv[1])
      host_system = sys.argv[2]
      bin_dir = out / "bin"

      meta = {
          "elf-x86_64-tiny-debug": ("elf", "x86_64", "clang 21.1.8 + lld 21.1.8"),
          "elf-x86_64-lua-debug": ("elf", "x86_64", "clang 21.1.8 + lld 21.1.8 (musl 1.2.6)"),
          "elf-x86_64-lua-stripped": ("elf", "x86_64", "llvm-strip 21.1.8"),
          "elf-aarch64-tiny-debug": ("elf", "aarch64", "clang 21.1.8 + lld 21.1.8"),
          "elf-aarch64-lua-debug": ("elf", "aarch64", "clang 21.1.8 + lld 21.1.8 (musl 1.2.6)"),
          "elf-aarch64-lua-stripped": ("elf", "aarch64", "llvm-strip 21.1.8"),
          "macho-x86_64-tiny-debug": ("macho", "x86_64", "clang 21.1.8 + ld64 (nixpkgs darwin stdenv)"),
          "macho-arm64-lua-debug": ("macho", "arm64", "clang 21.1.8 + ld64 (nixpkgs darwin stdenv)"),
          "macho-arm64-lua-stripped": ("macho", "arm64", "strip (cctools)"),
          "macho-arm64e-tiny-debug": ("macho", "arm64e", "clang 21.1.8 + ld64 (nixpkgs darwin stdenv)"),
          "macho-universal-tiny": ("macho-fat", "x86_64+arm64", "lipo (cctools)"),
          "macho-arm64-tiny-debug": ("macho", "arm64", "clang 21.1.8 + ld64 (nixpkgs darwin stdenv)"),
          "pe-x86_64-tiny-debug": ("pe", "x86_64", "clang 21.1.8 + lld-link 21.1.8"),
          "elf-x86_64-leak": ("elf", "x86_64", "clang 21.1.8 + lld 21.1.8"),
          "elf-aarch64-leak": ("elf", "aarch64", "clang 21.1.8 + lld 21.1.8"),
          "macho-arm64-leak": ("macho", "arm64", "clang 21.1.8 + ld64 (nixpkgs darwin stdenv)"),
          "pe-x86_64-leak": ("pe", "x86_64", "clang 21.1.8 + lld-link 21.1.8"),
          "elf-aarch64-verify": ("elf", "aarch64", "clang 21.1.8 + lld 21.1.8"),
          "elf-x86_64-verify": ("elf", "x86_64", "clang 21.1.8 + lld 21.1.8"),
      }

      targets = []
      for name in sorted(os.listdir(bin_dir)):
          p = bin_dir / name
          if not p.is_file():
              continue
          data = p.read_bytes()
          fmt, isa, toolchain = meta[name]
          entry = {
              "id": name,
              "sha256": hashlib.sha256(data).hexdigest(),
              "size": len(data),
              "format": fmt,
              "isa": isa,
              "toolchain": toolchain,
          }
          dsym = bin_dir / f"{name}.dSYM"
          if dsym.is_dir():
              entry["dsym"] = f"bin/{name}.dSYM"
          targets.append(entry)

      summary = {
          "schema_version": 1,
          "build_system": host_system,
          "target_count": len(targets),
          "targets": targets,
      }
      (out / "manifest.json").write_text(json.dumps(summary, indent=2) + "\n")
      PY

      runHook postInstall
    '';

    meta = {
      description = "Reproducible binary test corpus for lyse";
      license = [
        lib.licenses.mit
        lib.licenses.asl20
      ];
      platforms = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
    };
  };
in
{
  inherit corpus;
}
