{
  lib,
  stdenv,
  fetchFromGitHub,
  rustPlatform,
  cargo,
  rustc,
  pkg-config,
  withBlk ? true,
}:

let
  version = "1.19.8";
  abiVersion = "1";
  isDarwin = stdenv.hostPlatform.isDarwin;
  soExt = if isDarwin then "dylib" else "so";
  libBinary =
    if isDarwin then
      "libkrun.${version}.dylib"
    else
      "libkrun.so.${version}";
  libSoname =
    if isDarwin then
      "libkrun.${abiVersion}.dylib"
    else
      "libkrun.so.${abiVersion}";
  libBase = "libkrun.${soExt}";
  cargoFeatures = lib.concatStringsSep "," (lib.optional withBlk "blk");
in
stdenv.mkDerivation (finalAttrs: {
  pname = "libkrun";
  inherit version;

  src = fetchFromGitHub {
    owner = "containers";
    repo = "libkrun";
    tag = "v${finalAttrs.version}";
    hash = "sha256-JcMkgtoNlY2cK32ZjlyGCne2gIWXTSqQSEiOadUSd4E=";
  };

  outputs = [
    "out"
    "dev"
  ];

  cargoDeps = rustPlatform.fetchCargoVendor {
    inherit (finalAttrs) src;
    hash = "sha256-FrHkBeTO1RL/hRT0H6okuGdbGiGNljwUOepBsQvrEug=";
  };

  # INV-LIC-4: Never dlopen or link libkrunfw. External kernels are always
  # supplied as data files through krun_set_kernel().
  postPatch = ''
    substituteInPlace src/libkrun/src/lib.rs \
      --replace-fail \
        'LazyLock::new(|| unsafe { libloading::Library::new(KRUNFW_NAME).ok() });' \
        'LazyLock::new(|| None);'
  '';

  nativeBuildInputs = [
    rustPlatform.cargoSetupHook
    cargo
    rustc
    pkg-config
  ];

  # Build without default features (disables init-blob, which avoids
  # cross-compiling or downloading a Linux sysroot on macOS) and without
  # net/gpu/snd/input/efi/tee.
  buildPhase = ''
    runHook preBuild

    cargo build \
      --release \
      --offline \
      --frozen \
      --package libkrun \
      --no-default-features \
      ${lib.optionalString (cargoFeatures != "") "--features ${cargoFeatures}"}

    sed \
      -e "s|@prefix@|$out|g" \
      -e "s|@libdir@|$out/lib|g" \
      -e "s|@includedir@|$dev/include|g" \
      -e "s|@PACKAGE_NAME@|libkrun|g" \
      -e "s|@PACKAGE_VERSION@|${version}|g" \
      libkrun.pc.in > libkrun.pc

    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall

    install -d "$out/lib"
    install -d "$dev/lib/pkgconfig"
    install -d "$dev/include"

    install -m 644 include/libkrun.h "$dev/include/"
    install -m 644 include/libkrun_display.h "$dev/include/"
    install -m 644 include/libkrun_input.h "$dev/include/"
    install -m 644 libkrun.pc "$dev/lib/pkgconfig/"

    install -m 755 "target/release/${libBase}" "$out/lib/${libBinary}"
    ln -sf "${libBinary}" "$out/lib/${libSoname}"
    ln -sf "${libSoname}" "$out/lib/${libBase}"
  ''
  + lib.optionalString isDarwin ''
    install_name_tool -id "$out/lib/${libSoname}" "$out/lib/${libBinary}"
  ''
  + ''
    runHook postInstall
  '';

  meta = {
    description = "Dynamic library providing Virtualization-based microVM isolation (without libkrunfw)";
    homepage = "https://github.com/containers/libkrun";
    license = lib.licenses.asl20;
    platforms = [
      "aarch64-darwin"
      "aarch64-linux"
      "x86_64-linux"
    ];
  };
})
