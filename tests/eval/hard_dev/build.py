"""Build the hard-dev targets and generate tests/eval/suites/hard-dev.toml.

hard-dev is a public Dev mirror at Tier-3 difficulty: four clean-room, multi-function
x86-64 C challenges built into stripped static ELF binaries. It is a dev suite (tune on
it freely); it is not part of the frozen public holdout or tests/eval/holdout.lock.

  python3 -I tests/eval/hard_dev/build.py build [--out DIR] [--clang BIN] [--lld BIN]
  python3 -I tests/eval/hard_dev/build.py suite [--check]

`build` compiles src/*.c with clang (--target=x86_64-unknown-linux-gnu, -O2,
freestanding, no system headers; ordinary codegen, so jump tables and SSE stay) and
links with ld.lld (-static -s) into target/eval/hard-dev/. A linker script puts each
task's function first in .text at 0x401000, so its address does not depend on the
compiler version; the other functions follow it. The binaries are build products,
never committed.

`suite` renders the suite file with tests/eval/gen.py's renderer, so the format matches
dev.toml and public-holdout.toml; `--check` verifies the committed file byte for byte.
Each task's `expected` is its reference C source, inline.

Toolchain: --clang, else $LYSE_VERIFY_CLANG, else clang on PATH; --lld, else
$LYSE_VERIFY_LLD, else $LYSE_LLD, else ld.lld on PATH. Standard library only.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EVAL = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(EVAL))
SRC = os.path.join(HERE, "src")
SUITE = os.path.join(EVAL, "suites", "hard-dev.toml")
OUT_REL = "target/eval/hard-dev"
ENTRY_VA = "0x401000"
SOURCE_DATE = "2026-12-08"
LICENSE = "MIT OR Apache-2.0"

sys.dont_write_bytecode = True
sys.path.insert(0, EVAL)
import gen  # noqa: E402  (tests/eval/gen.py: task(), render_suite(), HEADER_COMMON)

# Types the sources use; with -nostdinc the build needs no C library headers. The
# oracles compile `expected` with `#include <stdint.h>` instead.
PRELUDE = """\
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
"""

CFLAGS = [
    "--target=x86_64-unknown-linux-gnu", "-O2", "-ffreestanding", "-nostdinc", "-fno-builtin",
    "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables", "-fcf-protection=none", "-ffunction-sections", "-fdata-sections",
    "-fno-addrsig", "-fno-ident", "-w",
]

# A freestanding entry point: call the task function on two opaque inputs, exit(0).
ENTRY_C = """\
uint64_t %(fn)s(%(params)s);
static volatile uint64_t hd_in[2] = {0x0123456789abcdefULL, 0x0fedcba987654321ULL};
volatile uint64_t hd_out;
void _start(void) {
    hd_out = %(fn)s(%(args)s);
    for (;;) {
        __asm__ volatile("mov $60, %%%%eax\\n\\txor %%%%edi, %%%%edi\\n\\tsyscall"
                         ::: "rax", "rdi", "rcx", "r11", "memory");
    }
}
"""

LINKER_SCRIPT = """\
ENTRY(_start)
SECTIONS {
  . = %(va)s;
  .text : { *(.text.%(fn)s) *(.text .text.*) }
  . = ALIGN(0x1000);
  .rodata : { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.llvm_addrsig) }
}
"""


def p_reconstruct_at(fn, arity, sig, extra):
    return (
        "The binary is stripped. Reconstruct the function at %s as C, named `%s` "
        "(%d argument(s)).\n"
        "Its signature is: %s\n"
        "%s"
        "Assume #include <stdint.h>. The result must be semantically equivalent to the binary's "
        "function on all inputs.\n"
        "Answer with only C code in one ```c fenced block: the function `%s` with exactly that "
        "signature, plus every helper function and constant table it needs."
        % (ENTRY_VA, fn, arity, sig, extra, fn)
    )


P_XVER = (
    "Two versions of this stripped program exist, v1 and v2 (the task file names both when "
    "both are available). The function at %s calls four helper functions, and exactly one of "
    "those helpers differs between v1 and v2.\n"
    "Reconstruct that helper as it is in v2, as C named `xv_changed` (2 argument(s)).\n"
    "Its signature is: uint64_t xv_changed(uint64_t a, uint64_t b)\n"
    "Assume #include <stdint.h>. The result must be semantically equivalent to the v2 "
    "helper on all inputs.\n"
    "Answer with only the C function definition in one ```c fenced block, using exactly that "
    "signature." % ENTRY_VA
)

# (task id, source, function, arity, signature, prompt hint, task kind notes)
RECONSTRUCT = [
    ("hard-sbox-feistel", "sbox_feistel.c", "feistel_encrypt", 2,
     "uint64_t feistel_encrypt(uint64_t block, uint64_t key)",
     "It calls helper functions, and one of them reads a constant table.\n",
     "3 functions: a 6-round Feistel network, its round function, and a 4-bit S-box "
     "layer over a 16-byte .rodata table"),
    ("hard-switch-crc", "switch_crc.c", "switch_crc", 2,
     "uint64_t switch_crc(uint64_t data, uint64_t seed)",
     "It calls helper functions.\n",
     "3 functions: a stateful checksum loop with a 4-mode switch, a CRC-64 byte step, "
     "and a 64-bit bit mixer"),
    ("hard-large-dispatch", "large_dispatch.c", "vm_dispatch", 2,
     "uint64_t vm_dispatch(uint64_t prog, uint64_t input)",
     "It is a single large function.\n",
     "one 245-line function: a 16-opcode register machine with nested loops and a "
     "backward jump; its pseudocode spans several pages"),
]

XVER = ("hard-cross-version-diff", "xver_v1.c", "xver_v2.c", "xv_main", "xv_h2")


def provenance(src, what):
    return ("tests/eval/hard_dev/src/%s (%s), clean-room for the public hard-dev mirror: %s; "
            "stripped static x86-64 ELF built by `python3 -I tests/eval/hard_dev/build.py build`, "
            "the task function first in .text at %s" % (src, LICENSE, what, ENTRY_VA))


def read_src(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read()


def strip_header(text):
    """The source without its leading license comment."""
    if text.startswith("/*"):
        text = text[text.index("*/") + 2:]
    return text.strip("\n") + "\n"


def tasks():
    out = []
    for tid, src, fn, arity, sig, hint, what in RECONSTRUCT:
        out.append(gen.task(
            id=tid, axis="accuracy", kind="reconstruct-fn", family=tid, binary="%s/%s" % (OUT_REL, tid),
            isa="x86_64", function=fn, arity=arity, signature=sig,
            prompt=p_reconstruct_at(fn, arity, sig, hint), oracle="reconstruct-equiv",
            expected=strip_header(read_src(src)), source_date=SOURCE_DATE, provenance=provenance(src, what)))
    tid, v1, v2, _, changed = XVER
    helper = gen.c_function(os.path.join(SRC, v2), changed).replace(
        "uint64_t %s(" % changed, "uint64_t xv_changed(", 1) + "\n"
    out.append(gen.task(
        id=tid, axis="transfer", kind="transfer-v1v2", family=tid, binary="%s/%s-v1" % (OUT_REL, tid),
        binary_v2="%s/%s-v2" % (OUT_REL, tid), isa="x86_64", function="xv_changed", arity=2,
        signature="uint64_t xv_changed(uint64_t a, uint64_t b)", prompt=P_XVER, oracle="transfer-check",
        expected=helper, source_date=SOURCE_DATE,
        provenance=provenance("%s -> %s" % (v1, v2),
                              "4 helper callees, one of which (the third) changes a mask constant in v2")))
    return out


HEADER = """\
# hard-dev: a public Dev mirror at Tier-3 difficulty. Iterate freely; this is not the
# frozen public holdout, and tests/eval/holdout.lock does not cover it.
#
# Four clean-room x86-64 C challenges (tests/eval/hard_dev/src), each a stripped static ELF
# with several functions: a Feistel network over a .rodata S-box, a switch-dispatched
# stateful checksum, a 245-line register machine (pseudocode spans pages), and a v1/v2 pair
# where one of four helpers changed a mask. Each task's function sits at 0x401000.
#
# Build the targets first (they are not committed):
#   python3 -I tests/eval/hard_dev/build.py build
# then run, for example:
#   lyse-bench eval --suite tests/eval/suites/hard-dev.toml --driver claude --arm lyse=...
#
""" + gen.HEADER_COMMON.replace(
    "# Generated by tests/eval/gen.py; `python3 -I tests/eval/gen.py suites --check` verifies it.",
    "# Generated by tests/eval/hard_dev/build.py; `python3 -I tests/eval/hard_dev/build.py suite --check`\n"
    "# verifies it.")


def render():
    return gen.render_suite("lyse-eval-hard-dev-v1", "dev", HEADER, [
        ("Hard dev mirror (tests/eval/hard_dev)", tasks()),
    ])


def cmd_suite(check):
    text = render()
    rel = os.path.relpath(SUITE, REPO)
    if check:
        try:
            with open(SUITE, encoding="utf-8") as f:
                same = f.read() == text
        except FileNotFoundError:
            same = False
        print("ok: %s matches" % rel if same else "differs: %s" % rel)
        return 0 if same else 1
    with open(SUITE, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote %s" % rel)
    return 0


def find_tool(explicit, env_vars, name):
    for v in [explicit] + [os.environ.get(e) for e in env_vars]:
        if v:
            return v
    found = shutil.which(name)
    if not found:
        raise SystemExit("%s not found (pass it, or set %s)" % (name, " or ".join(env_vars)))
    return found


def run(cmd, env):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("failed (exit %d): %s\n%s" % (r.returncode, " ".join(cmd), r.stderr.strip()))


def build_one(clang, lld, env, tmp, out_path, src_name, fn, arity):
    base = os.path.join(tmp, os.path.basename(out_path))
    src_c = base + ".c"
    with open(src_c, "w", encoding="utf-8") as f:
        f.write(PRELUDE + read_src(src_name))
    entry_c = base + "-entry.c"
    params = ", ".join(["uint64_t"] * arity)
    args = ", ".join("hd_in[%d]" % i for i in range(arity))
    with open(entry_c, "w", encoding="utf-8") as f:
        f.write(PRELUDE + ENTRY_C % {"fn": fn, "params": params, "args": args})
    script = base + ".ld"
    with open(script, "w", encoding="utf-8") as f:
        f.write(LINKER_SCRIPT % {"va": ENTRY_VA, "fn": fn})
    objs = []
    for c in (src_c, entry_c):
        o = c[:-2] + ".o"
        run([clang] + CFLAGS + ["-c", c, "-o", o], env)
        objs.append(o)
    run([lld, "-static", "-nostdlib", "-s", "--build-id=none", "-z", "noexecstack",
         "-T", script, "-o", out_path] + objs, env)
    check_elf(out_path)


def check_elf(path):
    """A stripped x86-64 ELF executable whose .symtab is gone."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or int.from_bytes(data[16:18], "little") != 2 \
            or int.from_bytes(data[18:20], "little") != 62:
        raise SystemExit("%s is not an x86-64 ELF executable" % path)
    if b".symtab" in data:
        raise SystemExit("%s is not stripped" % path)


def cmd_build(out, clang, lld):
    clang = find_tool(clang, ["LYSE_VERIFY_CLANG"], "clang")
    lld = find_tool(lld, ["LYSE_VERIFY_LLD", "LYSE_LLD"], "ld.lld")
    env = {k: v for k, v in os.environ.items()
           if k not in ("NIX_CFLAGS_COMPILE", "NIX_LDFLAGS", "CPATH", "C_INCLUDE_PATH")}
    out = out or os.path.join(REPO, OUT_REL)
    os.makedirs(out, exist_ok=True)
    jobs = [(tid, src, fn, arity) for tid, src, fn, arity, _, _, _ in RECONSTRUCT]
    tid, v1, v2, main_fn, _ = XVER
    jobs += [("%s-v1" % tid, v1, main_fn, 2), ("%s-v2" % tid, v2, main_fn, 2)]
    with tempfile.TemporaryDirectory(prefix="hard-dev-") as tmp:
        for name, src, fn, arity in jobs:
            path = os.path.join(out, name)
            build_one(clang, lld, env, tmp, path, src, fn, arity)
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            print("%s  %s" % (digest, os.path.relpath(path, REPO) if path.startswith(REPO) else path))
    return 0


def main():
    ap = argparse.ArgumentParser(prog="build.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the stripped targets into target/eval/hard-dev")
    b.add_argument("--out")
    b.add_argument("--clang")
    b.add_argument("--lld")
    s = sub.add_parser("suite", help="write tests/eval/suites/hard-dev.toml (or --check it)")
    s.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.cmd == "build":
        sys.exit(cmd_build(a.out, a.clang, a.lld))
    sys.exit(cmd_suite(a.check))


if __name__ == "__main__":
    main()
