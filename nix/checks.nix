# Closure and signature checks for the host packages. Called from flake.nix as
#   import ./nix/checks.nix { pkgs, lib, self, system, packages }
# where `packages` is the merged packages.<system> attrset.
#
#   inv-lic-4-no-libkrunfw   no host package has libkrunfw in its runtime
#                            closure, and no Mach-O or ELF file in them loads
#                            it or searches a libkrunfw directory (INV-LIC-4)
#   inv-vmm-1-entitlements   macOS only: lyse-vmm is the one binary with
#                            com.apple.security.hypervisor (INV-VMM-1)
#
# Both checks read files directly with Python and need neither /usr/bin
# tools nor an unsandboxed builder.
{
  pkgs,
  lib,
  self,
  system,
  packages,
}:

let
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;

  # Host packages covered by INV-LIC-4.
  licNames = [
    "lyse"
    "lyse-cli"
    "lyse-daemon"
    "lyse-trust"
    "lyse-vmm"
    "lyse-bench"
    "lyse-shim"
    "libkrun"
  ];
  licPackages = lib.filterAttrs (name: _: builtins.elem name licNames) packages;

  # Mach-O and ELF reader shared by both checks. Standard library only.
  binScan = pkgs.writeText "lyse-binscan.py" ''
    import plistlib
    import struct
    import sys

    LC_REQ_DYLD = 0x80000000
    DYLIB_CMDS = {0xC, 0xD, 0x18 | LC_REQ_DYLD, 0x1F | LC_REQ_DYLD,
                  0x20, 0x23 | LC_REQ_DYLD}
    LC_RPATH = 0x1C | LC_REQ_DYLD
    LC_CODE_SIGNATURE = 0x1D
    CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xFADE7172


    def macho_slices(data):
        """Offsets of the 64-bit little-endian Mach-O images in `data`."""
        if len(data) < 8:
            return []
        if data[:4] == b"\xcf\xfa\xed\xfe":
            return [0]
        if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
            wide = data[3] == 0xBF
            (n,) = struct.unpack_from(">I", data, 4)
            if n > 64:  # Java class files share the 0xcafebabe magic.
                return []
            out, off = [], 8
            for _ in range(n):
                if wide:
                    _, _, o, _, _, _ = struct.unpack_from(">IIQQII", data, off)
                    off += 32
                else:
                    _, _, o, _, _ = struct.unpack_from(">IIIII", data, off)
                    off += 20
                if data[o:o + 4] == b"\xcf\xfa\xed\xfe":
                    out.append(o)
            return out
        return []


    def load_commands(data, base):
        ncmds, = struct.unpack_from("<I", data, base + 16)
        off = base + 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, off)
            yield cmd, off, size
            off += size


    def cstr(data, off, end):
        raw = data[off:end]
        return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


    def macho_deps(data):
        """Dynamic library names and rpaths of every slice."""
        deps = []
        for base in macho_slices(data):
            for cmd, off, size in load_commands(data, base):
                if cmd in DYLIB_CMDS or cmd == LC_RPATH:
                    (name_off,) = struct.unpack_from("<I", data, off + 8)
                    deps.append(cstr(data, off + name_off, off + size))
        return deps


    def elf_deps(data):
        """DT_NEEDED, DT_RPATH and DT_RUNPATH strings of a 64-bit LE ELF."""
        if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            return []
        e_phoff, = struct.unpack_from("<Q", data, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        loads, dyn = [], None
        for i in range(e_phnum):
            p = e_phoff + i * e_phentsize
            p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", data, p)
            if p_type == 1:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2:
                dyn = (p_offset, p_filesz)
        if dyn is None:
            return []

        def v2o(vaddr):
            for va, fo, sz in loads:
                if va <= vaddr < va + sz:
                    return fo + vaddr - va
            return None

        entries, strtab = [], None
        for off in range(dyn[0], dyn[0] + dyn[1], 16):
            tag, val = struct.unpack_from("<qQ", data, off)
            if tag == 0:
                break
            if tag == 5:
                strtab = v2o(val)
            elif tag in (1, 15, 29):
                entries.append(val)
        if strtab is None:
            return []
        return [cstr(data, strtab + v, len(data)) for v in entries]


    def entitlements(data):
        """(xml_dict_or_None, der_bytes_or_None) for each Mach-O slice."""
        out = []
        for base in macho_slices(data):
            xml, der = None, None
            for cmd, off, _ in load_commands(data, base):
                if cmd != LC_CODE_SIGNATURE:
                    continue
                dataoff, _ = struct.unpack_from("<II", data, off + 8)
                sb = base + dataoff
                _, _, count = struct.unpack_from(">III", data, sb)
                for i in range(count):
                    _, boff = struct.unpack_from(">II", data, sb + 12 + 8 * i)
                    magic, length = struct.unpack_from(">II", data, sb + boff)
                    body = data[sb + boff + 8:sb + boff + length]
                    if magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                        xml = plistlib.loads(body)
                    elif magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS:
                        der = body
            out.append((xml, der))
        return out
  '';

  # INV-LIC-4. `exportReferencesGraph` writes the runtime closure of each
  # package to a file named after it; any store path whose name mentions
  # libkrunfw fails the check, and so does any dependency or rpath of a
  # Mach-O or ELF file in those closures that mentions it.
  inv-lic-4-no-libkrunfw =
    pkgs.runCommand "lyse-check-inv-lic-4-no-libkrunfw"
      {
        nativeBuildInputs = [ pkgs.buildPackages.python3 ];
        exportReferencesGraph = lib.concatLists (
          lib.mapAttrsToList (name: drv: [
            "graph-${name}"
            drv
          ]) licPackages
        );
        packageNames = builtins.attrNames licPackages;
      }
      ''
        python3 -I - $packageNames <<'EOF'
        import os
        import sys

        exec(open("${binScan}").read())

        bad, closure = [], set()
        for name in sys.argv[1:]:
            with open(f"graph-{name}") as f:
                paths = {l.strip() for l in f if l.startswith("/nix/store/")}
            hits = sorted(p for p in paths if "krunfw" in p.lower())
            bad += [f"{name}: closure contains {p}" for p in hits]
            print(f"{name}: {len(paths)} store paths in runtime closure")
            closure |= paths

        scanned = 0
        for root in sorted(closure):
            for dirpath, _, files in os.walk(root):
                for fn in files:
                    path = os.path.join(dirpath, fn)
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    with open(path, "rb") as f:
                        head = f.read(4)
                        if head not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                                        b"\xca\xfe\xba\xbf", b"\x7fELF"):
                            continue
                        f.seek(0)
                        data = f.read()
                    scanned += 1
                    deps = elf_deps(data) if head == b"\x7fELF" else macho_deps(data)
                    bad += [f"{path}: loads {d}" for d in deps if "krunfw" in d.lower()]

        print(f"scanned {scanned} Mach-O/ELF files for dynamic libraries and rpaths")
        if bad:
            print("INV-LIC-4 FAILED: libkrunfw is referenced:", *bad, sep="\n  ")
            sys.exit(1)
        print("INV-LIC-4 PASS: no libkrunfw in any closure or load command")
        EOF
        touch $out
      '';

  # INV-VMM-1. Every Mach-O file in the bin/ and lib/ directories of the
  # lyse packages is read; lyse-vmm must carry the hypervisor entitlement and
  # nothing else may carry it. sigtool writes only the XML entitlements blob;
  # hv_vm_create() accepts it (tested on macOS 27), so a DER blob is checked
  # when present but not required.
  vmmPackages = {
    inherit (packages)
      lyse-vmm
      lyse-cli
      lyse-daemon
      lyse-trust
      lyse-bench
      lyse-shim
      libkrun
      ;
  };
  inv-vmm-1-entitlements =
    pkgs.runCommand "lyse-check-inv-vmm-1-entitlements"
      {
        nativeBuildInputs = [ pkgs.buildPackages.python3 ];
        roots = builtins.attrValues vmmPackages;
        expected = "${packages.lyse-vmm}/bin/lyse-vmm";
        installed = "${packages.lyse}/bin";
      }
      ''
        python3 -I - <<'EOF'
        import os
        import sys

        exec(open("${binScan}").read())

        KEY = "com.apple.security.hypervisor"
        expected = os.environ["expected"]
        roots = os.environ["roots"].split()
        installed = os.environ["installed"]

        files = set()
        for root in roots:
            for sub in ("bin", "lib", "libexec"):
                top = os.path.join(root, sub)
                for dirpath, _, names in os.walk(top):
                    for n in names:
                        p = os.path.join(dirpath, n)
                        if not os.path.islink(p):
                            files.add(p)
        files |= {os.path.realpath(os.path.join(installed, n)) for n in os.listdir(installed)}

        bad, carriers, checked = [], [], 0
        for path in sorted(files):
            with open(path, "rb") as f:
                data = f.read()
            slices = entitlements(data)
            if not slices:
                continue
            checked += 1
            has = any((x or {}).get(KEY) is True or (d is not None and KEY.encode() in d)
                      for x, d in slices)
            print(f"{'ENTITLED' if has else 'plain   '} {path}")
            if has:
                carriers.append(path)
            if path == expected:
                for x, d in slices:
                    if (x or {}).get(KEY) is not True:
                        bad.append(f"{path}: XML entitlements lack {KEY} = true")
                    if d is not None and KEY.encode() not in d:
                        bad.append(f"{path}: DER entitlements lack {KEY}")
                    if x and set(x) != {KEY}:
                        bad.append(f"{path}: unexpected entitlements {sorted(set(x) - {KEY})}")

        if expected not in files:
            bad.append(f"{expected} was not found")
        bad += [f"{p}: carries {KEY} but is not lyse-vmm" for p in carriers if p != expected]
        print(f"checked {checked} Mach-O files")
        if bad:
            print("INV-VMM-1 FAILED:", *bad, sep="\n  ")
            sys.exit(1)
        print("INV-VMM-1 PASS: only lyse-vmm carries the hypervisor entitlement")
        EOF
        touch $out
      '';
in
{
  inherit inv-lic-4-no-libkrunfw;
}
// lib.optionalAttrs isDarwin { inherit inv-vmm-1-entitlements; }
