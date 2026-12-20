{
  pkgsStatic,
  runCommand,
  cpio,
  gzip,
}:

let
  initBin =
    pkgsStatic.runCommandCC "lyse-spike-guest-init"
      {
        src = ./guest-init.c;
      }
      ''
        "$CC" -O2 -static -Wall -Wextra -Werror "$src" -o "$out"
      '';
in
runCommand "lyse-spike-initramfs.cpio.gz"
  {
    nativeBuildInputs = [
      cpio
      gzip
    ];
  }
  ''
    mkdir -p root/dev root/proc root/sys
    install -m 755 ${initBin} root/init
    (cd root && find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible) | gzip -n -9 > "$out"
  ''
