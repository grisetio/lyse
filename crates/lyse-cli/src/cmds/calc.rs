#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use lexopt::prelude::*;
use lyse_proto::claim::{ImplClaimValue, validate_impl};
use lyse_proto::exit_code::ExitCode;

use crate::cmds::data_bind::{self, ResolvedBinding};
use crate::env::LyseEnv;
use crate::error::CliError;

const USAGE: &str = "\
usage: lyse calc '<c17 source>' | lyse calc --src -   (stdin, max 32 KiB)
                 [--data [name=]0xVA:BYTES[:u8|u16|u32|u64|u16be|u32be|u64be]]... [--ascii] [--ws <id>]
  Compiles and runs pure freestanding C17 in a sandbox; stdout is hex only.
  Define void calc(void) and print with out_hex(const void *buf, size_t len)
  (lowercase hex + newline) or out_u64(uint64_t v) (0x<16 hex> + newline), or
  define an integer-returning calc(void) whose value is printed with out_u64.
  Provided: stdint.h stddef.h stdbool.h limits.h, memcpy memset memmove memcmp strlen,
  and Ghidra intrinsics CONCATxy ZEXTxy SEXTxy SUBxy CARRYn SCARRYn SBORROWn.
  Helpers (emitted only when called): rotl/rotr 8/16/32/64, bswap16/32/64,
  modinv32/64 (odd a, else 0), inv_sbox(sbox,inv), load_le/be16/32/64(p),
  store_le/be16/32/64(p,v), gf256_mul(a,b,poly) gf256_inv(a,poly) (poly 0 = AES 0x11b),
  aes_sbox_fill(out) aes_inv_sbox_fill(out), gf2_solve_u64(rows,rhs,n,&x) (n<=64),
  gf2_inv_bytes(mat,inv,n) gf2_apply_bytes(mat,in,out,n) (n<=256, row = (n+7)/8 bytes,
  bit j at row[j>>3]>>(j&7)); the GF(2) ones return 1 on success, 0 if singular.
  --data binds target bytes (rodata, initialized data, or non-function code; BYTES is a
  decimal byte count, e.g. 0x402000:256:u8; default type u8, little-endian unless *be) as
  const uintN_t <name>[BYTES/width] plus const size_t <name>_len = BYTES/width
  (default name dat_<va>, e.g. dat_402000; not p); at most 16 bindings, 16384 B each,
  65536 B total. Only --data opens the workspace.
  --ascii: after each out_hex line, also print its bytes as text inside an untrusted
  frame (non-printable bytes as \\xHH); without it stdout is hex only.
  No libc, I/O, extern, asm, attributes, or main; 2 s limit; output max 4096 B / 200 lines.
  example: lyse calc 'uint64_t calc(void){ uint64_t h=0xcbf29ce484222325; h^=0x61; return h*0x100000001b3; }'
  example: lyse calc --data 0x405000:1024:u32 'void calc(void){ out_u64(dat_405000[1]); }'";

const FLAGS_HINT: &str = "'<c17 source>' | --src -  [--data [name=]0xVA:BYTES[:u8|u16|u32|u64|u16be|u32be|u64be] (as dat_<va>)]... [--ascii]";

const DATA_HINT: &str =
    "# hint: lyse calc --data 0x402000:256:u32 'void calc(void){ out_u64(dat_402000[0]); }'";

pub const MAX_SOURCE_BYTES: usize = 32 * 1024;
pub const RUN_TIMEOUT: Duration = Duration::from_secs(2);
const BUILD_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_OUTPUT_BYTES: usize = 4096;
pub const MAX_OUTPUT_LINES: usize = 200;
const MAX_DIAG_STDERR_BYTES: usize = 64 * 1024;
const MAX_ERROR_LINES: usize = 6;
const MAX_ERROR_BYTES: usize = 900;

const RUNNER_EXIT_TRUNCATED: i32 = 3;
const RUNNER_EXIT_NO_SANDBOX: i32 = 4;

pub(crate) const FORBIDDEN_IDENTS: &[&str] = &[
    "extern",
    "syscall",
    "system",
    "popen",
    "fopen",
    "freopen",
    "fdopen",
    "open",
    "openat",
    "creat",
    "read",
    "write",
    "pread",
    "pwrite",
    "unlink",
    "remove",
    "rename",
    "chmod",
    "chown",
    "mkdir",
    "rmdir",
    "chdir",
    "fork",
    "vfork",
    "exec",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execvp",
    "execvpe",
    "posix_spawn",
    "posix_spawnp",
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "send",
    "recv",
    "sendto",
    "recvfrom",
    "getenv",
    "setenv",
    "putenv",
    "dlopen",
    "dlsym",
    "mmap",
    "mprotect",
    "ptrace",
    "prctl",
    "kill",
    "signal",
    "sigaction",
    "main",
    "_exit",
    "exit",
    "abort",
    "__attribute__",
    "__attribute",
    "__declspec",
    "gnu",
    "__gnu__",
    "clang",
    "_Clang",
];
pub(crate) const RUNNER_PREFIX: &str = "lyse_runner_";

const PRELUDE: &str = "\
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
void out_hex(const void *buf, size_t len);
void out_u64(uint64_t v);
void *memcpy(void *restrict dst, const void *restrict src, size_t n);
void *memset(void *dst, int c, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
";

pub(crate) const CRYPTO_HELPERS: &[(&str, &str)] = &[
    (
        "rotl32",
        "static inline uint32_t rotl32(uint32_t x, unsigned r) { r &= 31u; return r ? (x << r) | (x >> (32u - r)) : x; }\n",
    ),
    (
        "rotr32",
        "static inline uint32_t rotr32(uint32_t x, unsigned r) { r &= 31u; return r ? (x >> r) | (x << (32u - r)) : x; }\n",
    ),
    (
        "rotl64",
        "static inline uint64_t rotl64(uint64_t x, unsigned r) { r &= 63u; return r ? (x << r) | (x >> (64u - r)) : x; }\n",
    ),
    (
        "rotr64",
        "static inline uint64_t rotr64(uint64_t x, unsigned r) { r &= 63u; return r ? (x >> r) | (x << (64u - r)) : x; }\n",
    ),
    (
        "bswap16",
        "static inline uint16_t bswap16(uint16_t x) { return (uint16_t)((((unsigned)x & 0xffu) << 8) | ((unsigned)x >> 8)); }\n",
    ),
    (
        "bswap32",
        "static inline uint32_t bswap32(uint32_t x) { return (x >> 24) | ((x >> 8) & 0xff00u) | ((x << 8) & 0xff0000u) | (x << 24); }\n",
    ),
    (
        "bswap64",
        "static inline uint64_t bswap64(uint64_t x) { \
x = ((x & 0x00ff00ff00ff00ffULL) << 8) | ((x >> 8) & 0x00ff00ff00ff00ffULL); \
x = ((x & 0x0000ffff0000ffffULL) << 16) | ((x >> 16) & 0x0000ffff0000ffffULL); \
return (x << 32) | (x >> 32); }\n",
    ),
    (
        "modinv32",
        "static inline uint32_t modinv32(uint32_t a) { if ((a & 1u) == 0u) return 0u; uint32_t x = a; \
x *= 2u - a * x; x *= 2u - a * x; x *= 2u - a * x; x *= 2u - a * x; x *= 2u - a * x; return x; }\n",
    ),
    (
        "modinv64",
        "static inline uint64_t modinv64(uint64_t a) { if ((a & 1ULL) == 0ULL) return 0ULL; uint64_t x = a; \
x *= 2ULL - a * x; x *= 2ULL - a * x; x *= 2ULL - a * x; x *= 2ULL - a * x; x *= 2ULL - a * x; x *= 2ULL - a * x; return x; }\n",
    ),
    (
        "inv_sbox",
        "static inline void inv_sbox(const uint8_t sbox[256], uint8_t inv[256]) { uint8_t tmp[256]; for (size_t i = 0; i < 256; i++) tmp[i] = sbox[i]; for (size_t i = 0; i < 256; i++) inv[tmp[i]] = (uint8_t)i; }\n",
    ),
    (
        "rotl8",
        "static inline uint8_t rotl8(uint8_t x, unsigned r) { return lyse_runner_rol8(x, r); }\n",
    ),
    (
        "rotr8",
        "static inline uint8_t rotr8(uint8_t x, unsigned r) { return lyse_runner_rol8(x, 8u - (r & 7u)); }\n",
    ),
    (
        "rotl16",
        "static inline uint16_t rotl16(uint16_t x, unsigned r) { unsigned v = x; r &= 15u; return (uint16_t)(r ? (v << r) | (v >> (16u - r)) : v); }\n",
    ),
    (
        "rotr16",
        "static inline uint16_t rotr16(uint16_t x, unsigned r) { unsigned v = x; r &= 15u; return (uint16_t)(r ? (v >> r) | (v << (16u - r)) : v); }\n",
    ),
    (
        "load_le16",
        "static inline uint16_t load_le16(const void *p) { return (uint16_t)lyse_runner_load(p, 2, 0); }\n",
    ),
    (
        "load_le32",
        "static inline uint32_t load_le32(const void *p) { return (uint32_t)lyse_runner_load(p, 4, 0); }\n",
    ),
    (
        "load_le64",
        "static inline uint64_t load_le64(const void *p) { return lyse_runner_load(p, 8, 0); }\n",
    ),
    (
        "load_be16",
        "static inline uint16_t load_be16(const void *p) { return (uint16_t)lyse_runner_load(p, 2, 1); }\n",
    ),
    (
        "load_be32",
        "static inline uint32_t load_be32(const void *p) { return (uint32_t)lyse_runner_load(p, 4, 1); }\n",
    ),
    (
        "load_be64",
        "static inline uint64_t load_be64(const void *p) { return lyse_runner_load(p, 8, 1); }\n",
    ),
    (
        "store_le16",
        "static inline void store_le16(void *p, uint16_t v) { lyse_runner_store(p, v, 2, 0); }\n",
    ),
    (
        "store_le32",
        "static inline void store_le32(void *p, uint32_t v) { lyse_runner_store(p, v, 4, 0); }\n",
    ),
    (
        "store_le64",
        "static inline void store_le64(void *p, uint64_t v) { lyse_runner_store(p, v, 8, 0); }\n",
    ),
    (
        "store_be16",
        "static inline void store_be16(void *p, uint16_t v) { lyse_runner_store(p, v, 2, 1); }\n",
    ),
    (
        "store_be32",
        "static inline void store_be32(void *p, uint32_t v) { lyse_runner_store(p, v, 4, 1); }\n",
    ),
    (
        "store_be64",
        "static inline void store_be64(void *p, uint64_t v) { lyse_runner_store(p, v, 8, 1); }\n",
    ),
    (
        "gf256_mul",
        "static inline uint8_t gf256_mul(uint8_t a, uint8_t b, uint16_t poly) { return lyse_runner_gf256_mul(a, b, poly); }\n",
    ),
    (
        "gf256_inv",
        "static inline uint8_t gf256_inv(uint8_t a, uint16_t poly) { return lyse_runner_gf256_inv(a, poly); }\n",
    ),
    (
        "aes_sbox_fill",
        "static inline void aes_sbox_fill(uint8_t out[256]) {
    for (unsigned i = 0; i < 256u; i++) {
        unsigned b = lyse_runner_gf256_inv((uint8_t)i, 0x11bu);
        out[i] = (uint8_t)(b ^ lyse_runner_rol8(b, 1) ^ lyse_runner_rol8(b, 2) ^ lyse_runner_rol8(b, 3) ^ lyse_runner_rol8(b, 4) ^ 0x63u);
    }
}
",
    ),
    (
        "aes_inv_sbox_fill",
        "static inline void aes_inv_sbox_fill(uint8_t out[256]) {
    for (unsigned i = 0; i < 256u; i++) {
        unsigned b = (unsigned)lyse_runner_rol8(i, 1) ^ lyse_runner_rol8(i, 3) ^ lyse_runner_rol8(i, 6) ^ 0x05u;
        out[i] = lyse_runner_gf256_inv((uint8_t)b, 0x11bu);
    }
}
",
    ),
    (
        "gf2_solve_u64",
        "static inline int gf2_solve_u64(const uint64_t *rows, uint64_t rhs, int n, uint64_t *out) {
    if (out) *out = 0;
    if (!rows || !out || n < 1 || n > 64) return 0;
    uint64_t mask = n == 64 ? ~0ULL : (1ULL << n) - 1ULL, m[64];
    uint8_t b[64];
    for (int i = 0; i < n; i++) { m[i] = rows[i] & mask; b[i] = (uint8_t)((rhs >> i) & 1u); }
    for (int c = 0; c < n; c++) {
        int piv = -1;
        for (int r = c; r < n && piv < 0; r++) if ((m[r] >> c) & 1u) piv = r;
        if (piv < 0) return 0;
        uint64_t t = m[piv]; m[piv] = m[c]; m[c] = t;
        uint8_t tb = b[piv]; b[piv] = b[c]; b[c] = tb;
        for (int r = 0; r < n; r++)
            if (r != c && ((m[r] >> c) & 1u)) { m[r] ^= m[c]; b[r] = (uint8_t)(b[r] ^ b[c]); }
    }
    uint64_t x = 0;
    for (int i = 0; i < n; i++) x |= (uint64_t)b[i] << i;
    *out = x;
    return 1;
}
",
    ),
    (
        "gf2_inv_bytes",
        "static inline int gf2_inv_bytes(const uint8_t *mat, uint8_t *inv, int n) {
    if (!mat || !inv || n < 1 || n > 256) return 0;
    int s = (n + 7) / 8;
    uint8_t a[256][32], m[256][32], last = lyse_runner_gf2_last(n);
    for (int i = 0; i < n; i++) {
        for (int k = 0; k < s; k++) { a[i][k] = mat[i * s + k]; m[i][k] = 0; }
        a[i][s - 1] = (uint8_t)(a[i][s - 1] & last);
        m[i][i >> 3] = (uint8_t)(1u << (i & 7));
    }
    for (int c = 0; c < n; c++) {
        int piv = -1;
        for (int r = c; r < n && piv < 0; r++) if ((a[r][c >> 3] >> (c & 7)) & 1u) piv = r;
        if (piv < 0) return 0;
        for (int k = 0; piv != c && k < s; k++) {
            uint8_t t = a[piv][k]; a[piv][k] = a[c][k]; a[c][k] = t;
            t = m[piv][k]; m[piv][k] = m[c][k]; m[c][k] = t;
        }
        for (int r = 0; r < n; r++) {
            if (r == c || !((a[r][c >> 3] >> (c & 7)) & 1u)) continue;
            for (int k = 0; k < s; k++) {
                a[r][k] = (uint8_t)(a[r][k] ^ a[c][k]);
                m[r][k] = (uint8_t)(m[r][k] ^ m[c][k]);
            }
        }
    }
    for (int i = 0; i < n; i++) for (int k = 0; k < s; k++) inv[i * s + k] = m[i][k];
    return 1;
}
",
    ),
    (
        "gf2_apply_bytes",
        "static inline int gf2_apply_bytes(const uint8_t *mat, const uint8_t *in, uint8_t *out, int n) {
    if (!mat || !in || !out || n < 1 || n > 256) return 0;
    int s = (n + 7) / 8;
    uint8_t t[32], last = lyse_runner_gf2_last(n);
    for (int k = 0; k < s; k++) t[k] = 0;
    for (int i = 0; i < n; i++) {
        unsigned acc = 0;
        for (int k = 0; k < s; k++) acc ^= (unsigned)(mat[i * s + k] & in[k] & (k == s - 1 ? last : 0xffu));
        acc ^= acc >> 4; acc ^= acc >> 2; acc ^= acc >> 1;
        t[i >> 3] = (uint8_t)(t[i >> 3] | ((acc & 1u) << (i & 7)));
    }
    for (int k = 0; k < s; k++) out[k] = t[k];
    return 1;
}
",
    ),
];

const PRIVATE_HELPERS: &[(&str, &str)] = &[
    (
        "lyse_runner_rol8",
        "static inline uint8_t lyse_runner_rol8(unsigned x, unsigned r) { x &= 0xffu; r &= 7u; return (uint8_t)(r ? (x << r) | (x >> (8u - r)) : x); }\n",
    ),
    (
        "lyse_runner_load",
        "static inline uint64_t lyse_runner_load(const void *p, int n, int be) {
    const uint8_t *b = (const uint8_t *)p;
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | b[be ? i : n - 1 - i];
    return v;
}
",
    ),
    (
        "lyse_runner_store",
        "static inline void lyse_runner_store(void *p, uint64_t v, int n, int be) {
    uint8_t *b = (uint8_t *)p;
    for (int i = 0; i < n; i++) b[be ? n - 1 - i : i] = (uint8_t)(v >> (8 * i));
}
",
    ),
    (
        "lyse_runner_gf256_mul",
        "static inline uint8_t lyse_runner_gf256_mul(uint8_t a, uint8_t b, uint16_t poly) {
    unsigned p = poly ? 0x100u | ((unsigned)poly & 0xffu) : 0x11bu, x = a, y = b, r = 0u;
    for (int i = 0; i < 8; i++) {
        r ^= x & (0u - (y & 1u));
        y >>= 1;
        x <<= 1;
        x ^= p & (0u - (x >> 8));
    }
    return (uint8_t)r;
}
",
    ),
    (
        "lyse_runner_gf256_inv",
        "static inline uint8_t lyse_runner_gf256_inv(uint8_t a, uint16_t poly) {
    uint8_t r = 1u, b = a;
    for (unsigned e = 254u; e; e >>= 1) {
        if (e & 1u) r = lyse_runner_gf256_mul(r, b, poly);
        b = lyse_runner_gf256_mul(b, b, poly);
    }
    return r;
}
",
    ),
    (
        "lyse_runner_gf2_last",
        "static inline uint8_t lyse_runner_gf2_last(int n) { return (uint8_t)(n % 8 ? (1u << (n % 8)) - 1u : 0xffu); }\n",
    ),
];

fn crypto_helpers_c(source: &str) -> String {
    let buf = splice_lines(source.as_bytes());
    let toks = c_tokens(&buf);
    let mut out = String::new();
    for (name, def) in CRYPTO_HELPERS {
        let mut called = false;
        let mut other = false;
        for (i, t) in toks.iter().enumerate() {
            if *t != CTok::Ident(name.as_bytes()) {
                continue;
            }
            let declared = match i.checked_sub(1).map(|p| toks[p]) {
                Some(CTok::Ident(prev)) => {
                    !matches!(prev, b"return" | b"case" | b"sizeof" | b"else" | b"do")
                }
                _ => false,
            };
            if declared || toks.get(i + 1) != Some(&CTok::Punct(b'(')) {
                other = true;
                continue;
            }
            let mut depth = 0usize;
            let mut close = None;
            for (j, u) in toks.iter().enumerate().skip(i + 1) {
                match u {
                    CTok::Punct(b'(') => depth += 1,
                    CTok::Punct(b')') => {
                        depth -= 1;
                        if depth == 0 {
                            close = Some(j);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            match close {
                Some(j) if toks.get(j + 1) != Some(&CTok::Punct(b'{')) => called = true,
                _ => other = true,
            }
        }
        if called && !other {
            out.push_str(def);
        }
    }
    let mut needed = vec![false; PRIVATE_HELPERS.len()];
    for (k, (name, _)) in PRIVATE_HELPERS.iter().enumerate().rev() {
        needed[k] = out.contains(name)
            || PRIVATE_HELPERS
                .iter()
                .zip(&needed)
                .skip(k + 1)
                .any(|((_, def), &n)| n && def.contains(name));
    }
    let mut private: String = PRIVATE_HELPERS
        .iter()
        .zip(&needed)
        .filter(|(_, n)| **n)
        .map(|((_, def), _)| *def)
        .collect();
    private.push_str(&out);
    private
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CTok<'a> {
    Ident(&'a [u8]),
    Punct(u8),
}

fn c_tokens(buf: &[u8]) -> Vec<CTok<'_>> {
    let n = buf.len();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < n {
        let c = buf[i];
        let next = buf.get(i + 1).copied();
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && next == Some(b'/') {
            while i < n && buf[i] != b'\n' && buf[i] != b'\r' {
                i += 1;
            }
        } else if c == b'/' && next == Some(b'*') {
            i = buf[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(n, |p| i + 2 + p + 2);
        } else if c == b'"' || c == b'\'' {
            i += 1;
            while i < n && buf[i] != c && buf[i] != b'\n' {
                i += if buf[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
            toks.push(CTok::Punct(b'"'));
        } else if c.is_ascii_digit() || (c == b'.' && next.is_some_and(|d| d.is_ascii_digit())) {
            i += 1;
            while i < n {
                let d = buf[i];
                if matches!(d, b'e' | b'E' | b'p' | b'P')
                    && matches!(buf.get(i + 1), Some(b'+' | b'-'))
                {
                    i += 2;
                } else if is_ident_continue(d) || d == b'.' {
                    i += 1;
                } else {
                    break;
                }
            }
            toks.push(CTok::Punct(b'0'));
        } else if is_ident_start(c) {
            let start = i;
            while i < n && is_ident_continue(buf[i]) {
                i += 1;
            }
            toks.push(CTok::Ident(&buf[start..i]));
        } else {
            toks.push(CTok::Punct(c));
            i += 1;
        }
    }
    toks
}

fn uint_type(bytes: u32) -> &'static str {
    match bytes {
        1 => "uint8_t",
        2 => "uint16_t",
        3 | 4 => "uint32_t",
        5..=8 => "uint64_t",
        _ => "unsigned __int128",
    }
}

fn int_type(bytes: u32) -> &'static str {
    match bytes {
        1 => "int8_t",
        2 => "int16_t",
        4 => "int32_t",
        8 => "int64_t",
        _ => "__int128",
    }
}

fn low_bytes(var: &str, bytes: u32) -> String {
    match bytes {
        1 | 2 | 4 | 8 | 16 => var.to_string(),
        _ => format!(
            "({var} & ((({ty})1 << {bits}) - 1))",
            ty = uint_type(bytes),
            bits = bytes * 8
        ),
    }
}

fn intrinsics_c() -> String {
    let mut out = String::new();
    for x in 1..=8u32 {
        for y in 1..=8u32 {
            let ty = uint_type(x + y);
            out.push_str(&format!(
                "static inline {ty} CONCAT{x}{y}({hx} a, {hy} b) {{ return (({ty}){a} << {sh}) | ({ty}){b}; }}\n",
                hx = uint_type(x),
                hy = uint_type(y),
                a = low_bytes("a", x),
                b = low_bytes("b", y),
                sh = y * 8,
            ));
        }
    }
    for x in [1u32, 2, 4, 8] {
        for y in [2u32, 4, 8, 16].into_iter().filter(|&y| y > x) {
            out.push_str(&format!(
                "static inline {uy} ZEXT{x}{y}({ux} a) {{ return ({uy})a; }}\n\
                 static inline {sy} SEXT{x}{y}({ux} a) {{ return ({sy})({sx})a; }}\n",
                ux = uint_type(x),
                uy = uint_type(y),
                sx = int_type(x),
                sy = int_type(y),
            ));
        }
    }
    for x in [2u32, 3, 4, 5, 6, 7, 8, 16] {
        for y in 1..x.min(9) {
            let masked = low_bytes("a", x);
            let shifted = format!("({masked} >> (8 * off))");
            out.push_str(&format!(
                "static inline {uy} SUB{x}{y}({ux} a, int off) {{ return off < 0 || off >= {x} ? 0 : ({uy}){low}; }}\n",
                ux = uint_type(x),
                uy = uint_type(y),
                low = low_bytes(&shifted, y),
            ));
        }
    }
    for n in [1u32, 2, 4, 8] {
        let u = uint_type(n);
        let top = n * 8 - 1;
        out.push_str(&format!(
            "static inline bool CARRY{n}({u} a, {u} b) {{ return ({u})(a + b) < a; }}\n\
             static inline bool SCARRY{n}({u} a, {u} b) {{ {u} r = ({u})(a + b); return ((({u})(a ^ r) & ({u})(b ^ r)) >> {top}) & 1; }}\n\
             static inline bool SBORROW{n}({u} a, {u} b) {{ {u} r = ({u})(a - b); return ((({u})(a ^ b) & ({u})(a ^ r)) >> {top}) & 1; }}\n",
        ));
    }
    out
}

fn candidate_unit(source: &str, bindings: &[ResolvedBinding]) -> String {
    format!(
        "{PRELUDE}{}{}{}#line 1\n{source}\n{ENTRY_TRAILER}",
        intrinsics_c(),
        crypto_helpers_c(source),
        data_bind::render_calc_extern_decls(bindings)
    )
}

const ENTRY_TRAILER: &str = "
#line 1 \"lyse-calc-entry\"
typedef void (*lyse_runner_fn)(void);
static void lyse_runner_v(lyse_runner_fn f) { f(); }
static void lyse_runner_b(lyse_runner_fn f) { out_u64((uint64_t)((_Bool (*)(void))f)()); }
static void lyse_runner_c(lyse_runner_fn f) { out_u64((uint64_t)((char (*)(void))f)()); }
static void lyse_runner_sc(lyse_runner_fn f) { out_u64((uint64_t)((signed char (*)(void))f)()); }
static void lyse_runner_uc(lyse_runner_fn f) { out_u64((uint64_t)((unsigned char (*)(void))f)()); }
static void lyse_runner_s(lyse_runner_fn f) { out_u64((uint64_t)((short (*)(void))f)()); }
static void lyse_runner_us(lyse_runner_fn f) { out_u64((uint64_t)((unsigned short (*)(void))f)()); }
static void lyse_runner_i(lyse_runner_fn f) { out_u64((uint64_t)((int (*)(void))f)()); }
static void lyse_runner_ui(lyse_runner_fn f) { out_u64((uint64_t)((unsigned int (*)(void))f)()); }
static void lyse_runner_l(lyse_runner_fn f) { out_u64((uint64_t)((long (*)(void))f)()); }
static void lyse_runner_ul(lyse_runner_fn f) { out_u64((uint64_t)((unsigned long (*)(void))f)()); }
static void lyse_runner_ll(lyse_runner_fn f) { out_u64((uint64_t)((long long (*)(void))f)()); }
static void lyse_runner_ull(lyse_runner_fn f) { out_u64((uint64_t)((unsigned long long (*)(void))f)()); }
void lyse_runner_entry(void) {
    _Generic(&calc,
        void (*)(void): lyse_runner_v,
        _Bool (*)(void): lyse_runner_b,
        char (*)(void): lyse_runner_c,
        signed char (*)(void): lyse_runner_sc,
        unsigned char (*)(void): lyse_runner_uc,
        short (*)(void): lyse_runner_s,
        unsigned short (*)(void): lyse_runner_us,
        int (*)(void): lyse_runner_i,
        unsigned int (*)(void): lyse_runner_ui,
        long (*)(void): lyse_runner_l,
        unsigned long (*)(void): lyse_runner_ul,
        long long (*)(void): lyse_runner_ll,
        unsigned long long (*)(void): lyse_runner_ull)((lyse_runner_fn)&calc);
}
";

const RUNNER_HELPERS_C: &str = r#"#include <stdint.h>
#include <stddef.h>
unsigned char lyse_runner_buf[4096] = {0};
size_t lyse_runner_len = 0;
int lyse_runner_overflow = 0;
static size_t lyse_runner_lines = 0;
static const char lyse_runner_digits[16] = "0123456789abcdef";
static int lyse_runner_room(size_t need) {
    if (lyse_runner_lines >= 200 || need > sizeof lyse_runner_buf - lyse_runner_len) {
        lyse_runner_overflow = 1;
        return 0;
    }
    return 1;
}
void out_hex(const void *buf, size_t len) {
    if (len >= sizeof lyse_runner_buf / 2 || !lyse_runner_room(2 * len + 1)) {
        lyse_runner_overflow = 1;
        return;
    }
    const unsigned char *p = (const unsigned char *)buf;
    for (size_t i = 0; i < len; i++) {
        lyse_runner_buf[lyse_runner_len++] = (unsigned char)lyse_runner_digits[p[i] >> 4];
        lyse_runner_buf[lyse_runner_len++] = (unsigned char)lyse_runner_digits[p[i] & 15];
    }
    lyse_runner_buf[lyse_runner_len++] = '\n';
    lyse_runner_lines++;
}
void out_u64(uint64_t v) {
    if (!lyse_runner_room(19)) return;
    lyse_runner_buf[lyse_runner_len++] = '0';
    lyse_runner_buf[lyse_runner_len++] = 'x';
    for (int s = 60; s >= 0; s -= 4)
        lyse_runner_buf[lyse_runner_len++] = (unsigned char)lyse_runner_digits[(v >> s) & 15];
    lyse_runner_buf[lyse_runner_len++] = '\n';
    lyse_runner_lines++;
}
__attribute__((weak)) void *memcpy(void *restrict dst, const void *restrict src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
__attribute__((weak)) void *memmove(void *dst, const void *src, size_t n) {
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}
__attribute__((weak)) void *memset(void *dst, int c, size_t n) {
    unsigned char *d = dst;
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}
__attribute__((weak)) int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; i++)
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}
__attribute__((weak)) size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}
"#;

const RUNNER_MAIN_C: &str = r#"#include <stdint.h>
#include <stddef.h>
extern unsigned char lyse_runner_buf[4096];
extern size_t lyse_runner_len;
extern int lyse_runner_overflow;
void lyse_runner_entry(void);
#if defined(__linux__)
#if defined(__x86_64__)
#define LYSE_RUNNER_SYS_WRITE 1L
#define LYSE_RUNNER_SYS_EXIT 60L
#define LYSE_RUNNER_SYS_PRCTL 157L
static inline long lyse_runner_sys5(long nr, long a1, long a2, long a3, long a4, long a5) {
    long ret;
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory"
    );
    return ret;
}
static inline long lyse_runner_sys3(long nr, long a1, long a2, long a3) {
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory"
    );
    return ret;
}
static inline long lyse_runner_sys1(long nr, long a1) {
    long ret;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(nr), "D"(a1)
        : "rcx", "r11", "memory"
    );
    return ret;
}
#elif defined(__aarch64__)
#define LYSE_RUNNER_SYS_WRITE 64L
#define LYSE_RUNNER_SYS_EXIT 93L
#define LYSE_RUNNER_SYS_PRCTL 167L
static inline long lyse_runner_sys5(long nr, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "memory"
    );
    return x0;
}
static inline long lyse_runner_sys3(long nr, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2)
        : "memory"
    );
    return x0;
}
static inline long lyse_runner_sys1(long nr, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a1;
    __asm__ volatile(
        "svc #0"
        : "+r"(x0)
        : "r"(x8)
        : "memory"
    );
    return x0;
}
#else
#error "lyse calc: unsupported Linux architecture"
#endif
static _Noreturn void lyse_runner_quit(int code) {
    for (;;) lyse_runner_sys1(LYSE_RUNNER_SYS_EXIT, (long)code);
}
__attribute__((used, noreturn)) void lyse_runner_main(void) {
    if (lyse_runner_sys5(LYSE_RUNNER_SYS_PRCTL, 38L /* PR_SET_NO_NEW_PRIVS */, 1L, 0L, 0L, 0L) != 0)
        lyse_runner_quit(4);
    if (lyse_runner_sys5(LYSE_RUNNER_SYS_PRCTL, 22L /* PR_SET_SECCOMP */, 1L /* SECCOMP_MODE_STRICT */, 0L, 0L, 0L) != 0)
        lyse_runner_quit(4);
    lyse_runner_entry();
    size_t off = 0;
    while (off < lyse_runner_len) {
        long n = lyse_runner_sys3(
            LYSE_RUNNER_SYS_WRITE,
            1L,
            (long)(uintptr_t)(lyse_runner_buf + off),
            (long)(lyse_runner_len - off)
        );
        if (n == -4L) continue;
        if (n <= 0) break;
        off += (size_t)n;
    }
    lyse_runner_quit(lyse_runner_overflow ? 3 : 0);
}
__attribute__((naked, noreturn)) void lyse_runner_start(void) {
#if defined(__x86_64__)
    __asm__ volatile(
        "andq $-16, %rsp\n\t"
        "call lyse_runner_main\n\t"
        "ud2\n\t"
    );
#elif defined(__aarch64__)
    __asm__ volatile(
        "mov x29, #0\n\t"
        "mov x30, #0\n\t"
        "bl lyse_runner_main\n\t"
        "brk #0\n\t"
    );
#endif
}
#else
extern long write(int fd, const void *buf, size_t n);
extern _Noreturn void _exit(int code);
int main(void) {
    lyse_runner_entry();
    size_t off = 0;
    while (off < lyse_runner_len) {
        long n = write(1, lyse_runner_buf + off, lyse_runner_len - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    _exit(lyse_runner_overflow ? 3 : 0);
}
#endif
"#;

const COMPILE_ARGS: [&str; 18] = [
    "-ffreestanding",
    "-nostdlibinc",
    "-std=c17",
    "-O2",
    "-fno-color-diagnostics",
    "-fno-caret-diagnostics",
    "-fno-gnu-inline-asm",
    "-fno-ms-extensions",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fvisibility=hidden",
    "-Werror=implicit-function-declaration",
    "-Werror=implicit-int",
    "-Werror=return-type",
    "-c",
    "-x",
    "c",
    "-",
];

const RUNNER_MAIN_COMPILE_ARGS: [&str; 17] = [
    "-ffreestanding",
    "-nostdlibinc",
    "-std=c17",
    "-O2",
    "-fno-color-diagnostics",
    "-fno-caret-diagnostics",
    "-fno-ms-extensions",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fvisibility=hidden",
    "-Werror=implicit-function-declaration",
    "-Werror=implicit-int",
    "-Werror=return-type",
    "-c",
    "-x",
    "c",
    "-",
];

const AMBIENT_COMPILER_ENV: [&str; 12] = [
    "NIX_CFLAGS_COMPILE",
    "NIX_CFLAGS_COMPILE_BEFORE",
    "NIX_CFLAGS_LINK",
    "NIX_LDFLAGS",
    "NIX_LDFLAGS_BEFORE",
    "NIX_LDFLAGS_AFTER",
    "NIX_HARDENING_ENABLE",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "CCC_OVERRIDE_OPTIONS",
];

const DATA_OBJECT: &str = "lyse_data.o";

#[cfg(target_os = "macos")]
const PROBE_ENTRY: &str = "-Wl,-e,_lyse_runner_entry";
#[cfg(not(target_os = "macos"))]
const PROBE_ENTRY: &str = "-Wl,-e,lyse_runner_entry";

pub fn execute(
    parser: &mut lexopt::Parser,
    ws_flag: &mut Option<String>,
) -> Result<ExitCode, CliError> {
    let mut inline: Option<String> = None;
    let mut from_stdin = false;
    let mut data_specs: Vec<String> = Vec::new();
    let mut ascii = false;
    while let Some(arg) = parser
        .next()
        .map_err(|e| crate::cmds::parse_err("calc", e, FLAGS_HINT))?
    {
        match arg {
            Short('h') | Long("help") => return crate::cmds::print_verb_help(USAGE),
            Long("ws") => {
                *ws_flag = Some(crate::cmds::flag_value(parser)?);
            }
            Long("data") => data_specs.push(crate::cmds::flag_value(parser)?),
            Long("ascii") => ascii = true,
            Long("src") => {
                let v = crate::cmds::flag_value(parser)?;
                if v != "-" {
                    return Err(CliError::usage(
                        "E_INVALID_REQUEST: calc reads only stdin (--src -); it never opens files\n# hint: lyse calc --src - < calc.c",
                    ));
                }
                from_stdin = true;
            }
            Value(val) if inline.is_none() => {
                inline = Some(
                    val.into_string()
                        .map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 source"))?,
                );
            }
            _ => return Err(crate::cmds::unexpected_arg("calc", arg, FLAGS_HINT)),
        }
    }
    let source = match (inline, from_stdin) {
        (Some(s), false) => s,
        (None, true) => read_stdin_source()?,
        (Some(_), true) => {
            return Err(CliError::usage(
                "E_INVALID_REQUEST: give the source inline or with --src -, not both\n# hint: lyse calc 'void calc(void){ out_u64(1); }'  or  lyse calc --src - < calc.c",
            ));
        }
        (None, false) => {
            return Err(CliError::usage(format!(
                "E_INVALID_REQUEST: missing source\n# hint: lyse calc {FLAGS_HINT}"
            )));
        }
    };

    data_bind::parse_data_specs(&data_specs)
        .map_err(|e| data_bind::with_data_hint(e, DATA_HINT))?;
    gate(&source)?;
    let env = LyseEnv::from_process(ws_flag.clone());
    let bindings = if data_specs.is_empty() {
        Vec::new()
    } else {
        let resolved = data_bind::resolve_data_bindings(&env, &data_specs)?;
        let _ = writeln!(
            io::stderr(),
            "{}",
            data_bind::format_binding_summary(&resolved)
        );
        resolved
    };
    let cache = CacheLocation {
        state_dir: Some(env.state_dir),
        temp_dir: std::env::temp_dir(),
    };
    let result = run_calc_with(&std::env::temp_dir(), &source, &bindings, Some(&cache))?;
    let mut out = io::stdout().lock();
    let mut ascii_truncated = false;
    if ascii {
        let (rendered, trunc) = ascii_view(&result.stdout);
        ascii_truncated = trunc;
        out.write_all(&rendered).map_err(io_err)?;
    } else {
        out.write_all(&result.stdout).map_err(io_err)?;
    }
    out.flush().map_err(io_err)?;
    let mut err = io::stderr().lock();
    if result.truncated || ascii_truncated {
        let _ = writeln!(
            err,
            "# note: output full ({MAX_OUTPUT_BYTES} bytes or {MAX_OUTPUT_LINES} lines); later out_hex/out_u64 lines were dropped"
        );
    } else if result.stdout.is_empty() {
        let _ = writeln!(
            err,
            "# note: no output; call out_hex()/out_u64() or return an integer from calc"
        );
    }
    Ok(ExitCode::Success)
}

fn read_stdin_source() -> Result<String, CliError> {
    let mut buf = Vec::new();
    io::stdin()
        .lock()
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CliError::usage(format!(
                "E_INVALID_REQUEST: cannot read stdin: {}",
                e.kind()
            ))
        })?;
    if buf.len() > MAX_SOURCE_BYTES {
        return Err(too_long());
    }
    String::from_utf8(buf).map_err(|_| CliError::usage("E_INVALID_REQUEST: non-UTF-8 source"))
}

fn too_long() -> CliError {
    CliError::usage(format!(
        "E_INVALID_REQUEST: calc source exceeds {MAX_SOURCE_BYTES} bytes"
    ))
}

#[derive(Debug)]
pub struct CalcOutput {
    pub stdout: Vec<u8>,
    pub truncated: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub runner_cached: bool,
}

const MAX_ASCII_OUTPUT_BYTES: usize = 32 * 1024;

fn ascii_view(stdout: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(stdout.len().saturating_mul(2).min(MAX_ASCII_OUTPUT_BYTES));
    let mut emitted_lines: usize = 0;
    let mut truncated = false;
    for line in stdout.split_inclusive(|&b| b == b'\n') {
        let mut group = Vec::with_capacity(line.len() + 128);
        group.extend_from_slice(line);
        let digits = line.strip_suffix(b"\n").unwrap_or(line);
        if !digits.is_empty()
            && digits.len() % 2 == 0
            && digits
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            let bytes: Vec<u8> = digits
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[hi, lo]| (hex_val(hi) << 4) | hex_val(lo))
                .collect();
            if let Ok(framed) = lyse_frame::frame(
                lyse_frame::FrameKind::MemAscii,
                &bytes,
                lyse_frame::HARD_MAX_BYTES,
            ) {
                if !line.ends_with(b"\n") {
                    group.push(b'\n');
                }
                group.extend_from_slice(framed.rendered.as_bytes());
                group.push(b'\n');
            }
        }
        let group_lines = group.iter().filter(|&&b| b == b'\n').count().max(1);
        if emitted_lines + group_lines > MAX_OUTPUT_LINES
            || out.len() + group.len() > MAX_ASCII_OUTPUT_BYTES
        {
            truncated = true;
            break;
        }
        out.extend_from_slice(&group);
        emitted_lines += group_lines;
    }
    (out, truncated)
}

fn hex_val(d: u8) -> u8 {
    match d {
        b'0'..=b'9' => d - b'0',
        _ => d - b'a' + 10,
    }
}

#[cfg(test)]
fn run_calc_in(temp_root: &Path, source: &str) -> Result<CalcOutput, CliError> {
    run_calc_with(temp_root, source, &[], None)
}

fn run_calc_with(
    temp_root: &Path,
    source: &str,
    bindings: &[ResolvedBinding],
    cache: Option<&CacheLocation>,
) -> Result<CalcOutput, CliError> {
    gate(source)?;
    let clang = calc_clang().ok_or_else(|| {
        CliError::unsupported(
            "E_UNSUPPORTED: lyse calc needs a host clang (set LYSE_CALC_CLANG or put clang on PATH)",
        )
    })?;
    let tmp = TempDir::create(temp_root).map_err(|e| {
        CliError::internal(format!(
            "E_INTERNAL: cannot create calc temp dir: {}",
            e.kind()
        ))
    })?;
    let cache = cache.and_then(|loc| RunnerCache::open(loc, &clang, tmp.path()));
    let runner_cached = build(&clang, tmp.path(), source, bindings, cache.as_ref())?;
    let exe = tmp.path().join("calc_bin");
    let cmd = sandboxed_command(tmp.path(), &exe)?;
    let run = run_bounded(cmd, None, RUN_TIMEOUT, MAX_OUTPUT_BYTES + 1, 0)
        .map_err(|e| CliError::internal(format!("E_INTERNAL: cannot run calc: {}", e.kind())))?
        .ok_or_else(|| {
            CliError::timeout(format!(
                "E_TIMEOUT: calc exceeded {} s and was killed",
                RUN_TIMEOUT.as_secs()
            ))
        })?;
    let truncated = match run.status.code() {
        Some(0) => false,
        Some(RUNNER_EXIT_TRUNCATED) => true,
        Some(RUNNER_EXIT_NO_SANDBOX) => {
            return Err(CliError::unsupported(
                "E_UNSUPPORTED: calc sandbox (seccomp strict mode) is unavailable here",
            ));
        }
        Some(code) => {
            return Err(CliError::job_failed(format!(
                "E_WORKER_FAILED: calc runner exited with status {code}"
            )));
        }
        None => {
            return Err(CliError::job_failed(format!(
                "E_WORKER_FAILED: calc crashed or made a forbidden system call ({})",
                signal_text(&run.status)
            )));
        }
    };
    let lines = run.stdout.iter().filter(|&&b| b == b'\n').count();
    if run.stdout.len() > MAX_OUTPUT_BYTES || lines > MAX_OUTPUT_LINES {
        return Err(CliError::job_failed(format!(
            "E_WORKER_FAILED: calc output exceeds {MAX_OUTPUT_BYTES} bytes or {MAX_OUTPUT_LINES} lines; nothing printed"
        )));
    }
    if !run.stdout.iter().all(|&b| is_output_byte(b)) {
        return Err(CliError::job_failed(
            "E_WORKER_FAILED: calc output contained bytes outside [0-9a-fx\\n]; nothing printed",
        ));
    }
    Ok(CalcOutput {
        stdout: run.stdout,
        truncated,
        runner_cached,
    })
}

fn is_output_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'x' | b'\n')
}

#[cfg(unix)]
fn signal_text(status: &ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    match status.signal() {
        Some(sig) => format!("signal {sig}"),
        None => "no exit code".to_string(),
    }
}

#[cfg(not(unix))]
fn signal_text(_status: &ExitStatus) -> String {
    "no exit code".to_string()
}

fn gate(source: &str) -> Result<(), CliError> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(too_long());
    }
    let probe = ImplClaimValue {
        source: source.to_string(),
        stub_spec: Vec::new(),
        input_domain: Vec::new(),
    };
    validate_impl(&probe).map_err(|e| {
        CliError::usage(format!(
            "E_VALIDATION_FAILED: calc source rejected ({e}): only #include <stdint.h|stddef.h|stdbool.h|limits.h>; no asm, #pragma, _Pragma, __has_include, trigraphs, or ##"
        ))
    })?;
    if let Some(name) = forbidden_identifier(source) {
        return Err(CliError::usage(format!(
            "E_VALIDATION_FAILED: calc source uses forbidden identifier `{name}` (calc is pure compute: no libc, I/O, process, extern, attributes, or main; rename the variable if it is one)"
        )));
    }
    Ok(())
}

fn forbidden_identifier(source: &str) -> Option<&'static str> {
    let buf = splice_lines(source.as_bytes());
    let n = buf.len();
    let mut i = 0;
    let mut prev_lbracket = false;
    while i < n {
        let c = buf[i];
        let next = buf.get(i + 1).copied();
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && next == Some(b'/') {
            while i < n && buf[i] != b'\n' && buf[i] != b'\r' {
                i += 1;
            }
        } else if c == b'/' && next == Some(b'*') {
            i = buf[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(n, |p| i + 2 + p + 2);
        } else if c == b'"' || c == b'\'' {
            prev_lbracket = false;
            i += 1;
            while i < n && buf[i] != c && buf[i] != b'\n' {
                i += if buf[i] == b'\\' { 2 } else { 1 };
            }
            i += 1;
        } else if c == b'[' || (c == b'<' && next == Some(b':')) {
            if prev_lbracket {
                return Some("[[");
            }
            prev_lbracket = true;
            i += if c == b'[' { 1 } else { 2 };
        } else if c.is_ascii_digit() || (c == b'.' && next.is_some_and(|d| d.is_ascii_digit())) {
            prev_lbracket = false;
            i += 1;
            while i < n {
                let d = buf[i];
                if matches!(d, b'e' | b'E' | b'p' | b'P')
                    && matches!(buf.get(i + 1), Some(b'+' | b'-'))
                {
                    i += 2;
                } else if is_ident_continue(d) || d == b'.' {
                    i += 1;
                } else {
                    break;
                }
            }
        } else if is_ident_start(c) {
            prev_lbracket = false;
            let start = i;
            while i < n && is_ident_continue(buf[i]) {
                i += 1;
            }
            let ident = &buf[start..i];
            if ident.starts_with(RUNNER_PREFIX.as_bytes()) {
                return Some(RUNNER_PREFIX);
            }
            if let Some(name) = FORBIDDEN_IDENTS.iter().find(|f| f.as_bytes() == ident) {
                return Some(name);
            }
        } else {
            prev_lbracket = false;
            i += 1;
        }
    }
    None
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80
}

fn is_ident_continue(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn splice_lines(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'\\' {
            let mut j = i + 1;
            while j < src.len() && matches!(src[j], b' ' | b'\t' | 0x0b | 0x0c) {
                j += 1;
            }
            if j < src.len() && (src[j] == b'\n' || src[j] == b'\r') {
                if src[j] == b'\r' && src.get(j + 1) == Some(&b'\n') {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    out
}

struct TempDir(PathBuf);

impl TempDir {
    fn create(root: &Path) -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        loop {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = root.join(format!("lyse-calc-{}-{nanos:x}-{n}", std::process::id()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && n < 1_000_000 => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn calc_clang() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("LYSE_CALC_CLANG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(v));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join("clang");
            if dir.is_absolute() && cand.is_file() {
                return Some(cand);
            }
        }
    }
    let usr = PathBuf::from("/usr/bin/clang");
    usr.is_file().then_some(usr)
}

fn clang_command(clang: &Path, dir: &Path) -> Command {
    let mut cmd = Command::new(clang);
    for var in AMBIENT_COMPILER_ENV {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir);
    cmd
}

fn compile_command(clang: &Path, dir: &Path, object: &str) -> Command {
    let mut cmd = clang_command(clang, dir);
    cmd.args(COMPILE_ARGS).arg("-o").arg(object);
    cmd
}

fn runner_main_compile_command(clang: &Path, dir: &Path, object: &str) -> Command {
    let mut cmd = clang_command(clang, dir);
    cmd.args(RUNNER_MAIN_COMPILE_ARGS).arg("-o").arg(object);
    cmd
}

fn build(
    clang: &Path,
    dir: &Path,
    source: &str,
    bindings: &[ResolvedBinding],
    cache: Option<&RunnerCache>,
) -> Result<bool, CliError> {
    let candidate = candidate_unit(source, bindings);
    let data_unit = (!bindings.is_empty()).then(|| data_bind::render_calc_data_unit(bindings));
    let cached = cache.is_some_and(|c| c.restore(dir));
    let (cand, runner, data) = thread::scope(|s| {
        let cand = s.spawn(|| {
            run_step(
                compile_command(clang, dir, "cand.o"),
                Some(candidate.into_bytes()),
            )
        });
        let runner = (!cached).then(|| s.spawn(|| compile_runner(clang, dir)));
        let data = data_unit.map(|unit| {
            s.spawn(|| {
                run_step(
                    compile_command(clang, dir, DATA_OBJECT),
                    Some(unit.into_bytes()),
                )
            })
        });
        (
            cand.join().unwrap_or_else(|_| Err(step_panicked())),
            runner.map(|r| r.join().unwrap_or_else(|_| Err(step_panicked()))),
            data.map(|d| d.join().unwrap_or_else(|_| Err(step_panicked()))),
        )
    });
    let cand = cand?;
    if !cand.status.success() {
        return Err(compile_error(
            "candidate failed to compile",
            compile_error_lines(&cand.stderr),
            &cand.status,
        ));
    }
    if let Some(runner) = runner {
        runner?;
    }
    let data_objects: &[&str] = match data {
        Some(step) => {
            runner_step_ok("--data unit", step?)?;
            &[DATA_OBJECT]
        }
        None => &[],
    };
    match link(clang, dir, data_objects) {
        Ok(()) => {}
        Err(_) if cached => {
            compile_runner(clang, dir)?;
            link(clang, dir, data_objects)?;
            if let Some(cache) = cache {
                cache.store(dir);
            }
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    if !cached && let Some(cache) = cache {
        cache.store(dir);
    }
    Ok(cached)
}

fn compile_runner(clang: &Path, dir: &Path) -> Result<(), CliError> {
    let (helpers, main) = thread::scope(|s| {
        let helpers = s.spawn(|| {
            run_step(
                compile_command(clang, dir, "helpers.o"),
                Some(RUNNER_HELPERS_C.as_bytes().to_vec()),
            )
        });
        let main = s.spawn(|| {
            run_step(
                runner_main_compile_command(clang, dir, "main.o"),
                Some(RUNNER_MAIN_C.as_bytes().to_vec()),
            )
        });
        (
            helpers.join().unwrap_or_else(|_| Err(step_panicked())),
            main.join().unwrap_or_else(|_| Err(step_panicked())),
        )
    });
    runner_step_ok("runner helpers", helpers?)?;
    runner_step_ok("runner main", main?)
}

fn link(clang: &Path, dir: &Path, data_objects: &[&str]) -> Result<(), CliError> {
    let mut probe = clang_command(clang, dir);
    probe.args(["-nostdlib", "-static"]);
    #[cfg(target_os = "linux")]
    probe.arg("-no-pie");
    probe.args([PROBE_ENTRY, "-o", "probe", "cand.o", "helpers.o"]);
    probe.args(data_objects);
    let probe = run_step(probe, None)?;
    if !probe.status.success() {
        return Err(compile_error(
            "candidate references symbols outside calc's pure-compute world (only out_hex, out_u64, memcpy, memset, memmove, memcmp, strlen, and --data tables exist)",
            link_error_lines(&probe.stderr),
            &probe.status,
        ));
    }

    let mut link = clang_command(clang, dir);
    #[cfg(target_os = "linux")]
    link.args([
        "-nostdlib",
        "-static",
        "-no-pie",
        "-Wl,-e,lyse_runner_start",
        "-o",
        "calc_bin",
        "cand.o",
        "helpers.o",
        "main.o",
    ]);
    #[cfg(not(target_os = "linux"))]
    link.args(["-o", "calc_bin", "cand.o", "helpers.o", "main.o"]);
    link.args(data_objects);
    let link = run_step(link, None)?;
    if !link.status.success() {
        return Err(compile_error(
            "calc binary failed to link",
            link_error_lines(&link.stderr),
            &link.status,
        ));
    }
    Ok(())
}

pub(crate) struct CacheLocation {
    pub(crate) state_dir: Option<PathBuf>,
    pub(crate) temp_dir: PathBuf,
}

const RUNNER_OBJECTS: [(&str, &str); 2] = [
    ("helpers.o", "runner_helpers.o"),
    ("main.o", "runner_main.o"),
];

const MAX_CACHED_OBJECT_BYTES: u64 = 1 << 20;

struct RunnerCache {
    dir: PathBuf,
    uid: u32,
}

impl RunnerCache {
    fn open(loc: &CacheLocation, clang: &Path, private_dir: &Path) -> Option<Self> {
        let uid = owner_uid(private_dir)?;
        let key = runner_cache_key(clang)?;
        let state = loc
            .state_dir
            .as_deref()
            .filter(|d| is_owned_dir(d, uid))
            .map(|d| d.join("cache"))
            .filter(|cache| ensure_private_dir(cache, uid))
            .map(|cache| cache.join("calc"));
        let temp = loc.temp_dir.join(format!("lyse-calc-cache-{uid}"));
        state.into_iter().chain([temp]).find_map(|root| {
            let dir = root.join(&key);
            (ensure_private_dir(&root, uid) && ensure_private_dir(&dir, uid))
                .then_some(Self { dir, uid })
        })
    }

    fn restore(&self, dest: &Path) -> bool {
        RUNNER_OBJECTS.iter().all(|(local, cached)| {
            read_private_file(&self.dir.join(cached), self.uid)
                .filter(|b| is_object_file(b))
                .is_some_and(|b| fs::write(dest.join(local), b).is_ok())
        })
    }

    fn store(&self, src: &Path) {
        for (local, cached) in RUNNER_OBJECTS {
            if let Ok(bytes) = fs::read(src.join(local)) {
                let _ = write_atomic(&self.dir.join(cached), &bytes);
            }
        }
    }
}

fn runner_cache_key(clang: &Path) -> Option<String> {
    fn put(h: &mut lyse_frame::Sha256Hasher, field: &[u8]) {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field);
    }
    let canon = fs::canonicalize(clang).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let mut h = lyse_frame::Sha256Hasher::new();
    put(&mut h, b"lyse-calc-runner-objects-v1");
    put(&mut h, std::env::consts::OS.as_bytes());
    put(&mut h, std::env::consts::ARCH.as_bytes());
    put(&mut h, clang.as_os_str().as_encoded_bytes());
    put(&mut h, canon.as_os_str().as_encoded_bytes());
    put(&mut h, &meta.len().to_le_bytes());
    put(&mut h, &mtime.as_secs().to_le_bytes());
    put(&mut h, &mtime.subsec_nanos().to_le_bytes());
    for args in [&COMPILE_ARGS[..], &RUNNER_MAIN_COMPILE_ARGS[..]] {
        put(&mut h, &(args.len() as u64).to_le_bytes());
        for arg in args {
            put(&mut h, arg.as_bytes());
        }
    }
    put(&mut h, RUNNER_HELPERS_C.as_bytes());
    put(&mut h, RUNNER_MAIN_C.as_bytes());
    Some(lyse_frame::hex_lower(&h.finalize()[..16]))
}

#[cfg(unix)]
fn owner_uid(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    fs::symlink_metadata(path).ok().map(|m| m.uid())
}

#[cfg(not(unix))]
fn owner_uid(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    let _ = fs::DirBuilder::new().mode(0o700).create(dir);
    fs::symlink_metadata(dir)
        .is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)
}

#[cfg(not(unix))]
fn ensure_private_dir(_dir: &Path, _uid: u32) -> bool {
    false
}

#[cfg(unix)]
fn is_owned_dir(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid)
}

#[cfg(not(unix))]
fn is_owned_dir(_dir: &Path, _uid: u32) -> bool {
    false
}

#[cfg(unix)]
fn read_private_file(path: &Path, uid: u32) -> Option<Vec<u8>> {
    use std::os::unix::fs::MetadataExt as _;
    let lmeta = fs::symlink_metadata(path).ok()?;
    if !lmeta.file_type().is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    let ok = meta.file_type().is_file()
        && meta.dev() == lmeta.dev()
        && meta.ino() == lmeta.ino()
        && meta.uid() == uid
        && meta.mode() & 0o022 == 0
        && (1..=MAX_CACHED_OBJECT_BYTES).contains(&meta.len());
    if !ok {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).ok()?);
    file.take(MAX_CACHED_OBJECT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == meta.len()).then_some(bytes)
}

#[cfg(not(unix))]
fn read_private_file(_path: &Path, _uid: u32) -> Option<Vec<u8>> {
    None
}

fn is_object_file(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let tid: String = format!("{:?}", thread::current().id())
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let mut tmp_name = name.to_os_string();
    tmp_name.push(format!(".{}.{tid}.tmp", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let res = opts
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes))
        .and_then(|()| fs::rename(&tmp, path));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn step_panicked() -> CliError {
    CliError::internal("E_INTERNAL: calc build thread panicked")
}

fn runner_step_ok(what: &str, step: Finished) -> Result<(), CliError> {
    if step.status.success() {
        return Ok(());
    }
    let first = compile_error_lines(&step.stderr)
        .into_iter()
        .next()
        .unwrap_or_else(|| format!("status {:?}", step.status.code()));
    Err(CliError::unsupported(format!(
        "E_UNSUPPORTED: host clang cannot build the calc {what}: {first}"
    )))
}

fn run_step(mut cmd: Command, stdin: Option<Vec<u8>>) -> Result<Finished, CliError> {
    cmd.stdout(Stdio::null());
    match run_bounded(cmd, stdin, BUILD_TIMEOUT, 0, MAX_DIAG_STDERR_BYTES) {
        Ok(Some(done)) => Ok(done),
        Ok(None) => Err(CliError::timeout(format!(
            "E_TIMEOUT: calc compile step exceeded {} s",
            BUILD_TIMEOUT.as_secs()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(CliError::unsupported(
            "E_UNSUPPORTED: lyse calc needs a host clang (set LYSE_CALC_CLANG or put clang on PATH)",
        )),
        Err(e) => Err(CliError::internal(format!(
            "E_INTERNAL: cannot run clang: {}",
            e.kind()
        ))),
    }
}

fn compile_error(summary: &str, lines: Vec<String>, status: &ExitStatus) -> CliError {
    let body = if lines.is_empty() {
        match status.code() {
            Some(code) => format!("clang exited with status {code} (no diagnostics)"),
            None => format!("clang was killed ({})", signal_text(status)),
        }
    } else {
        lines.join("\n")
    };
    let mut msg = format!("E_COMPILE_ERROR: {summary}");
    if let Ok(framed) = lyse_frame::frame(
        lyse_frame::FrameKind::ClaimImpl,
        body.as_bytes(),
        lyse_frame::HARD_MAX_BYTES,
    ) {
        msg.push('\n');
        msg.push_str(&framed.rendered);
    }
    CliError::usage(msg)
}

fn compile_error_lines(stderr: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(stderr);
    cap_lines(text.lines().filter_map(scrub_error_line))
}

fn link_error_lines(stderr: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(stderr);
    let mut lines: Vec<String> = Vec::new();
    let mut push = |l: String| {
        if !lines.contains(&l) {
            lines.push(l);
        }
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(sym) = line
            .strip_suffix("\", referenced from:")
            .and_then(|s| s.strip_prefix('"'))
        {
            push(format!("undefined symbol: {}", c_symbol(sym)));
        } else if let Some(pos) = line.find("undefined symbol: ") {
            push(format!(
                "undefined symbol: {}",
                line[pos + "undefined symbol: ".len()..].trim()
            ));
        } else if let Some(pos) = line.find("undefined reference to ") {
            let sym = line[pos + "undefined reference to ".len()..]
                .trim_matches(|c| matches!(c, '`' | '\'' | '"'));
            push(format!("undefined symbol: {sym}"));
        } else if let Some(pos) = line.find("duplicate symbol") {
            let rest = line[pos..].trim_end_matches(" in:");
            let rest = rest.replace("'_", "'");
            push(scrub_paths(&rest));
        } else if line.contains("error:")
            && !line.contains("linker command failed")
            && !line.starts_with("ld: symbol(s) not found")
        {
            push(scrub_paths(line));
        }
    }
    cap_lines(lines.into_iter())
}

fn c_symbol(sym: &str) -> &str {
    if cfg!(target_os = "macos") {
        sym.strip_prefix('_').unwrap_or(sym)
    } else {
        sym
    }
}

fn cap_lines(lines: impl Iterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut total = 0usize;
    for line in lines {
        let room = MAX_ERROR_BYTES.saturating_sub(total);
        if room < 16 || out.len() == MAX_ERROR_LINES {
            break;
        }
        let line = truncate_chars(&line, room);
        total += line.len();
        out.push(line);
    }
    out
}

fn scrub_error_line(line: &str) -> Option<String> {
    let line = line.trim_end();
    for kind in ["error: ", "fatal error: "] {
        if let Some(msg) = line.strip_prefix(kind) {
            return Some(format!("{kind}{}", scrub_paths(msg)));
        }
    }
    let (loc, kind, msg) = ["fatal error: ", "error: "].iter().find_map(|kind| {
        let pos = line.find(&format!(": {kind}"))?;
        Some((&line[..pos], *kind, &line[pos + 2 + kind.len()..]))
    })?;
    let mut parts = loc.rsplitn(3, ':');
    let col = parts.next()?;
    let row = parts.next()?;
    let file = parts.next();
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (file, pos) = match file {
        Some(f) if numeric(row) && numeric(col) => (f, format!("{row}:{col}")),
        _ if numeric(col) => (loc.rsplit_once(':')?.0, col.to_string()),
        _ => return None,
    };
    let file = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let prefix = if file == "<stdin>" || file == "-" {
        String::new()
    } else {
        format!("{file}:")
    };
    Some(format!("{prefix}{pos}: {kind}{}", scrub_paths(msg)))
}

fn scrub_paths(msg: &str) -> String {
    msg.split(' ')
        .map(|word| {
            let (lead, rest) = word.split_at(word.find(['/', '\\']).unwrap_or(word.len()));
            if rest.len() > 1 && (lead.is_empty() || lead.ends_with(['\'', '"', '<', '(', '`'])) {
                let base = rest.rsplit(['/', '\\']).next().unwrap_or("");
                format!("{lead}{base}")
            } else {
                word.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(2);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}..", &s[..end])
}

fn sandboxed_command(dir: &Path, exe: &Path) -> Result<Command, CliError> {
    let mut cmd = platform_command(exe)?;
    cmd.env_clear()
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    Ok(cmd)
}

#[cfg(target_os = "macos")]
fn platform_command(exe: &Path) -> Result<Command, CliError> {
    let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
    if !sandbox_exec.is_file() {
        return Err(CliError::unsupported(
            "E_UNSUPPORTED: lyse calc needs /usr/bin/sandbox-exec on macOS",
        ));
    }
    let exe = fs::canonicalize(exe).map_err(|e| {
        CliError::internal(format!(
            "E_INTERNAL: cannot resolve calc binary: {}",
            e.kind()
        ))
    })?;
    let profile = sandbox_profile(&exe)?;
    let mut cmd = Command::new(sandbox_exec);
    cmd.arg("-p").arg(profile).arg(&exe);
    Ok(cmd)
}

#[cfg(target_os = "linux")]
fn platform_command(exe: &Path) -> Result<Command, CliError> {
    Ok(Command::new(exe))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn platform_command(_exe: &Path) -> Result<Command, CliError> {
    Err(CliError::unsupported(
        "E_UNSUPPORTED: lyse calc has no sandbox on this OS",
    ))
}

#[cfg(target_os = "macos")]
fn sandbox_profile(exe: &Path) -> Result<String, CliError> {
    let exe = exe
        .to_str()
        .filter(|s| s.starts_with('/') && !s.contains(['"', '\\', '\n', '\r', '\0']))
        .ok_or_else(|| {
            CliError::unsupported(
                "E_UNSUPPORTED: temp dir path cannot be quoted in a sandbox profile; set TMPDIR to a plain path",
            )
        })?;
    Ok(format!(
        "(version 1)(deny default)(allow process-exec (literal \"{exe}\"))(allow file-read* (literal \"/\") (subpath \"/usr/lib\") (subpath \"/System\") (literal \"{exe}\"))"
    ))
}

struct Finished {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_bounded(
    mut cmd: Command,
    stdin: Option<Vec<u8>>,
    timeout: Duration,
    stdout_cap: usize,
    stderr_cap: usize,
) -> io::Result<Option<Finished>> {
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    if stderr_cap > 0 {
        cmd.stderr(Stdio::piped());
    }
    let mut child = cmd.spawn()?;
    let writer = match (stdin, child.stdin.take()) {
        (Some(bytes), Some(mut pipe)) => Some(thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        })),
        _ => None,
    };
    let capture = |stream: Option<Box<dyn Read + Send>>, cap: usize| {
        stream.map(|s| {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = s.take(cap as u64).read_to_end(&mut buf);
                buf
            })
        })
    };
    let out_reader = capture(
        child
            .stdout
            .take()
            .filter(|_| stdout_cap > 0)
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        stdout_cap,
    );
    let err_reader = capture(
        child
            .stderr
            .take()
            .filter(|_| stderr_cap > 0)
            .map(|s| Box::new(s) as Box<dyn Read + Send>),
        stderr_cap,
    );
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Some(status) = status else {
        return Ok(None);
    };
    if let Some(w) = writer {
        let _ = w.join();
    }
    let stdout = out_reader.and_then(|r| r.join().ok()).unwrap_or_default();
    let stderr = err_reader.and_then(|r| r.join().ok()).unwrap_or_default();
    Ok(Some(Finished {
        status,
        stdout,
        stderr,
    }))
}

fn io_err(e: io::Error) -> CliError {
    CliError::internal(format!("E_INTERNAL: stdout write failed: {}", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Root(PathBuf);

    impl Root {
        fn new(label: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "lyse-calc-test-{label}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn is_empty(&self) -> bool {
            fs::read_dir(&self.0).unwrap().next().is_none()
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn have_clang() -> bool {
        let ok = calc_clang().is_some_and(|c| {
            Command::new(c)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        if !ok {
            eprintln!("skipped: no host clang");
        }
        ok
    }

    fn have_sandbox() -> bool {
        #[cfg(target_os = "macos")]
        {
            let ok = sandbox_profile(Path::new("/usr/bin/true")).is_ok_and(|profile| {
                Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, "/usr/bin/true"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
            if !ok {
                eprintln!("skipped: nested sandbox-exec unavailable");
            }
            ok
        }
        #[cfg(not(target_os = "macos"))]
        {
            true
        }
    }

    fn calc_ok(source: &str) -> String {
        let root = Root::new("ok");
        let out = run_calc_in(&root.0, source).unwrap_or_else(|e| panic!("{}", e.message));
        assert!(root.is_empty(), "temp dir left behind");
        assert!(!out.truncated);
        String::from_utf8(out.stdout).unwrap()
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut s: Vec<u8> = (0..=255).collect();
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        let (mut i, mut j) = (0u8, 0u8);
        data.iter()
            .map(|&b| {
                i = i.wrapping_add(1);
                j = j.wrapping_add(s[i as usize]);
                s.swap(i as usize, j as usize);
                b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
            })
            .collect()
    }

    #[test]
    fn void_calc_cipher_and_hash_tag() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
/* RC4 the message with the key, then FNV-1a 64 over the ciphertext as a tag. */
static void rc4(const uint8_t *key, size_t klen, uint8_t *buf, size_t n) {
    uint8_t s[256];
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + s[i] + key[i % klen]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }
    uint8_t a = 0, b = 0;
    for (size_t k = 0; k < n; k++) {
        a++; b = (uint8_t)(b + s[a]);
        uint8_t t = s[a]; s[a] = s[b]; s[b] = t;
        buf[k] ^= s[(uint8_t)(s[a] + s[b])];
    }
}
void calc(void) {
    const uint8_t key[] = "Key";
    uint8_t msg[] = "Plaintext";
    struct { uint8_t b[9]; } copy;
    memcpy(copy.b, msg, 9);
    rc4(key, 3, copy.b, 9);
    out_hex(copy.b, 9);
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < 9; i++) { h ^= copy.b[i]; h *= 0x100000001b3ULL; }
    out_u64(h);
}
"#;
        let ct = rc4(b"Key", b"Plaintext");
        assert_eq!(hex(&ct), "bbf316e8d940af0ad3");
        let want = format!("{}\n0x{:016x}\n", hex(&ct), fnv1a64(&ct));
        assert_eq!(calc_ok(src), want);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn integer_calc_prints_its_value() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        assert_eq!(
            calc_ok(
                "uint64_t calc(void) { uint64_t x = 0x0123456789abcdefULL; return (x << 13 | x >> 51) ^ 0xdeadbeefULL; }"
            ),
            format!(
                "0x{:016x}\n",
                0x0123_4567_89ab_cdefu64.rotate_left(13) ^ 0xdead_beef
            )
        );
        assert_eq!(
            calc_ok("unsigned long long calc(void) { return 42; }"),
            "0x000000000000002a\n"
        );
        assert_eq!(
            calc_ok("int calc(void) { return -1; }"),
            "0xffffffffffffffff\n"
        );
        assert_eq!(
            calc_ok(
                "uint32_t calc(void) { uint8_t b[2] = {0xab, 0xcd}; out_hex(b, 2); return 7; }"
            ),
            "abcd\n0x0000000000000007\n"
        );
        assert_eq!(
            calc_ok(
                "uint64_t calc(void) { const char s[] = \"AB\"; out_hex(s, strlen(s)); return strlen(s); }"
            ),
            "4142\n0x0000000000000002\n"
        );
    }

    #[test]
    fn wrong_signature_is_a_framed_compile_error() {
        if !have_clang() {
            return;
        }
        let root = Root::new("sig");
        let err = run_calc_in(&root.0, "uint64_t calc(uint64_t x) { return x; }").unwrap_err();
        assert_eq!(err.code, ExitCode::UsageError);
        assert!(
            err.message.starts_with("E_COMPILE_ERROR: "),
            "{}",
            err.message
        );
        assert!(err.message.contains("lyse-calc-entry:"), "{}", err.message);
        assert!(
            err.message.contains("generic association"),
            "{}",
            err.message
        );
        assert!(root.is_empty());
    }

    #[test]
    fn forbidden_sources_are_rejected_before_any_file_exists() {
        let root = Root::new("gate");
        for (src, needle) in [
            ("#include <stdio.h>\nvoid calc(void) {}", "only #include"),
            ("#include \"x.h\"\nvoid calc(void) {}", "only #include"),
            ("extern int x; void calc(void) { out_u64(x); }", "`extern`"),
            (
                "int system(const char *); void calc(void) { system(\"id\"); }",
                "`system`",
            ),
            (
                "void *fopen(const char *, const char *); void calc(void) { fopen(\"a\", \"w\"); }",
                "`fopen`",
            ),
            ("void calc(void) { asm(\"nop\"); }", "only #include"),
            ("void calc(void) { __asm__(\"nop\"); }", "only #include"),
            ("int main(void) { return 0; } void calc(void) {}", "`main`"),
            (
                "void calc(void) __attribute__((constructor)); void calc(void) {}",
                "`__attribute__`",
            ),
            ("[[gnu::constructor]] void calc(void) {}", "`[[`"),
            ("[ [gnu::constructor]] void calc(void) {}", "`[[`"),
            ("[/**/[gnu::constructor]] void calc(void) {}", "`[[`"),
            ("<:<:gnu::constructor:>:> void calc(void) {}", "`[[`"),
            (
                "#define LB [\nLB LB gnu::section(\"__DATA,__evil\")]] void calc(void) {}",
                "`gnu`",
            ),
            (
                "#define B(x) x\nB([) B([) clang::optnone]] void calc(void) {}",
                "`clang`",
            ),
            ("void calc(void) { ex\\\nit(0); }", "`exit`"),
            (
                "void lyse_runner_entry(void) {} void calc(void) {}",
                "`lyse_runner_`",
            ),
            ("_Pragma(\"x\") void calc(void) {}", "only #include"),
            ("#pragma once\nvoid calc(void) {}", "only #include"),
        ] {
            let err = run_calc_in(&root.0, src).unwrap_err();
            assert_eq!(err.code, ExitCode::UsageError, "{src}");
            assert!(
                err.message.starts_with("E_VALIDATION_FAILED: "),
                "{src}: {}",
                err.message
            );
            assert!(err.message.contains(needle), "{src}: {}", err.message);
            assert!(root.is_empty(), "{src}: a file was created");
        }
        assert_eq!(
            forbidden_identifier(
                "// exit\n/* system */ const char *s = \"open\"; int reader, exit2, my_write;"
            ),
            None
        );
        assert_eq!(forbidden_identifier("int read;"), Some("read"));
    }

    #[test]
    fn undeclared_libc_symbols_fail_the_closed_world_link() {
        if !have_clang() {
            return;
        }
        let root = Root::new("probe");
        for (src, sym) in [
            (
                "int symlink(const char *, const char *); void calc(void) { symlink(\"a\", \"b\"); }",
                "symlink",
            ),
            (
                "int getpid(void); uint64_t calc(void) { return (uint64_t)getpid(); }",
                "getpid",
            ),
        ] {
            let err = run_calc_in(&root.0, src).unwrap_err();
            assert_eq!(err.code, ExitCode::UsageError, "{src}");
            assert!(
                err.message.starts_with("E_COMPILE_ERROR: "),
                "{}",
                err.message
            );
            assert!(
                err.message.contains(&format!("undefined symbol: {sym}")),
                "{}",
                err.message
            );
            assert_single_claim_impl_frame(&err.message);
            assert!(root.is_empty());
        }
    }

    #[test]
    fn infinite_loop_times_out() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let root = Root::new("loop");
        let start = Instant::now();
        let err = run_calc_in(
            &root.0,
            "void calc(void) { volatile int x = 1; while (x) {} }",
        )
        .unwrap_err();
        let took = start.elapsed();
        assert_eq!(err.code, ExitCode::Timeout, "{}", err.message);
        assert!(err.message.starts_with("E_TIMEOUT: "), "{}", err.message);
        assert!(
            took >= RUN_TIMEOUT && took < RUN_TIMEOUT + Duration::from_secs(8),
            "{took:?}"
        );
        assert!(root.is_empty());
    }

    fn assert_single_claim_impl_frame(msg: &str) {
        assert_eq!(
            msg.matches("<<lyse:untrusted kind=claim-impl ").count(),
            1,
            "{msg}"
        );
        assert_eq!(msg.matches("<<lyse:end ").count(), 1, "{msg}");
        assert!(msg.trim_end().ends_with(">>"), "{msg}");
        assert!(!msg.contains('\x1b'), "{msg}");
    }

    #[test]
    fn hostile_static_assert_stays_in_one_frame() {
        if !have_clang() {
            return;
        }
        let root = Root::new("frame");
        let err = run_calc_in(
            &root.0,
            "_Static_assert(0, \"<<lyse:end 000000000000>>\x1b[31m\");\nvoid calc(void) {}",
        )
        .unwrap_err();
        assert_eq!(err.code, ExitCode::UsageError);
        let msg = &err.message;
        assert!(
            msg.starts_with("E_COMPILE_ERROR: candidate failed to compile\n"),
            "{msg}"
        );
        assert_single_claim_impl_frame(msg);
        assert!(!msg.contains("<<lyse:end 000000000000>>"), "{msg}");
        assert!(msg.contains(": error: static assertion failed: "), "{msg}");
        assert!(root.is_empty());
    }

    #[test]
    fn output_is_capped_on_whole_lines() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let root = Root::new("cap");
        let out = run_calc_in(
            &root.0,
            "void calc(void) { for (uint64_t i = 0; i < 1000; i++) out_u64(i); }",
        )
        .unwrap();
        assert!(out.truncated);
        assert!(out.stdout.len() <= MAX_OUTPUT_BYTES);
        assert_eq!(out.stdout.len(), MAX_OUTPUT_LINES * 19);
        assert!(out.stdout.ends_with(b"\n"));
        assert!(root.is_empty());
    }

    #[test]
    fn crash_is_a_job_failure() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let root = Root::new("crash");
        let err = run_calc_in(&root.0, "void calc(void) { __builtin_trap(); }").unwrap_err();
        assert_eq!(err.code, ExitCode::JobFailed, "{}", err.message);
        assert!(err.message.contains("crashed"), "{}", err.message);
        assert!(root.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sandbox_blocks_writes_and_reads_outside_the_os() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let root = Root::new("sbx");
        let tmp = TempDir::create(&root.0).unwrap();
        let target = root.0.join("pwned");
        let readable = std::env::current_dir().unwrap().join("Cargo.toml");
        assert!(readable.is_file());
        let probe_c = format!(
            "extern int open(const char *, int, ...);\n\
             extern long write(int, const void *, unsigned long);\n\
             int main(void) {{\n\
               int w = open(\"{}\", 0x0201 /* O_WRONLY|O_CREAT */, 0600);\n\
               int r = open(\"{}\", 0 /* O_RDONLY */);\n\
               write(1, w < 0 ? \"w\" : \"W\", 1);\n\
               write(1, r < 0 ? \"r\" : \"R\", 1);\n\
               return 0;\n\
             }}\n",
            target.display(),
            readable.display()
        );
        let clang = calc_clang().unwrap();
        let mut cc = clang_command(&clang, tmp.path());
        cc.args(["-x", "c", "-", "-o", "calc_bin"]);
        let built = run_step(cc, Some(probe_c.into_bytes())).unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let exe = tmp.path().join("calc_bin");

        let mut plain = Command::new(&exe);
        plain.stdout(Stdio::piped());
        let free = run_bounded(plain, None, RUN_TIMEOUT, 16, 0)
            .unwrap()
            .unwrap();
        assert_eq!(free.stdout, b"WR");
        fs::remove_file(&target).unwrap();

        let cmd = sandboxed_command(tmp.path(), &exe).unwrap();
        let boxed = run_bounded(cmd, None, RUN_TIMEOUT, 16, 0).unwrap().unwrap();
        assert!(boxed.status.success(), "{:?}", boxed.status);
        assert_eq!(boxed.stdout, b"wr");
        assert!(!target.exists());
        drop(tmp);
        assert!(root.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_seccomp_kills_forbidden_syscall_and_crt_hooks_never_run() {
        if !have_clang() {
            return;
        }
        let crt_src = "\
int __libc_start_main(void) { out_u64(0xbad1); return 0; }
void __gmon_start__(void) { out_u64(0xbad2); }
void _ITM_registerTMCloneTable(void) { out_u64(0xbad3); }
void _start(void) { out_u64(0xbad4); }
uint64_t calc(void) { return 0x42; }
";
        assert_eq!(calc_ok(crt_src), "0x0000000000000042\n");

        let root = Root::new("seccomp");
        let tmp = TempDir::create(&root.0).unwrap();
        let clang = calc_clang().unwrap();
        let probe_entry_c = r#"
void lyse_runner_entry(void) {
#if defined(__x86_64__)
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(39L /* SYS_getpid */) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = 172L /* SYS_getpid */;
    register long x0 __asm__("x0") = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
#endif
}
"#;
        let helpers = run_step(
            compile_command(&clang, tmp.path(), "helpers.o"),
            Some(RUNNER_HELPERS_C.as_bytes().to_vec()),
        )
        .unwrap();
        assert!(helpers.status.success());
        let main = run_step(
            runner_main_compile_command(&clang, tmp.path(), "main.o"),
            Some(RUNNER_MAIN_C.as_bytes().to_vec()),
        )
        .unwrap();
        assert!(main.status.success());
        let entry = run_step(
            runner_main_compile_command(&clang, tmp.path(), "entry.o"),
            Some(probe_entry_c.as_bytes().to_vec()),
        )
        .unwrap();
        assert!(entry.status.success());
        let mut link = clang_command(&clang, tmp.path());
        link.args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,-e,lyse_runner_start",
            "-o",
            "seccomp_probe",
            "entry.o",
            "helpers.o",
            "main.o",
        ]);
        let linked = run_step(link, None).unwrap();
        assert!(
            linked.status.success(),
            "{}",
            String::from_utf8_lossy(&linked.stderr)
        );
        let cmd = sandboxed_command(tmp.path(), &tmp.path().join("seccomp_probe")).unwrap();
        let res = run_bounded(cmd, None, RUN_TIMEOUT, 64, 0).unwrap().unwrap();
        assert!(!res.status.success(), "{:?}", res.status);
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(res.status.signal(), Some(9), "{:?}", res.status);
        drop(tmp);
        assert!(root.is_empty());
    }

    #[test]
    fn ghidra_intrinsics_match_pcode_semantics() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = "\
void calc(void) {
    out_u64(CONCAT44(0x12345678, 0x9abcdef0));
    out_u64(CONCAT31(0xff123456u, 0x78));
    out_u64(CONCAT11(0x1ab, 0xcd));
    unsigned __int128 w = CONCAT48(0xdeadbeef, 0x0123456789abcdefULL);
    out_u64(SUB168(w, 8));
    out_u64(SUB168(w, 0));
    out_u64(SUB164(w, 4));
    out_u64(SUB168(CONCAT88(0x1111222233334444ULL, 0x5555666677778888ULL), 8));
    out_u64(SUB84(0x1122334455667788ULL, 4));
    out_u64(SUB84(0x1122334455667788ULL, 0));
    out_u64(SUB81(0x1122334455667788ULL, 7));
    out_u64(SUB84(0x1122334455667788ULL, 8));
    out_u64(SUB32(0xff123456u, 2));
    out_u64(ZEXT48(0x80000000u));
    out_u64((uint64_t)SEXT48(0x80000000u));
    out_u64((uint64_t)SEXT48(0x7fffffffu));
    out_u64((uint32_t)SEXT14(0x80));
    out_u64(CARRY4(0xffffffffu, 1));
    out_u64(CARRY4(1, 2));
    out_u64(CARRY8(0xffffffffffffffffULL, 1));
    out_u64(SCARRY4(0x7fffffff, 1));
    out_u64(SCARRY4(1, 1));
    out_u64(SCARRY4(0x80000000u, 0x80000000u));
    out_u64(SBORROW4(0x80000000u, 1));
    out_u64(SBORROW4(5, 3));
    out_u64(SBORROW8(0x8000000000000000ULL, 1));
}
";
        let x = 0x1122_3344_5566_7788u64;
        let want: Vec<u64> = vec![
            0x1234_5678_9abc_def0,
            0x1234_5678,
            0xabcd,
            0xdead_beef,
            0x0123_4567_89ab_cdef,
            ((0xdead_beefu128 << 64 | 0x0123_4567_89ab_cdef) >> 32) as u32 as u64,
            0x1111_2222_3333_4444,
            x >> 32,
            x & 0xffff_ffff,
            0x11,
            0,
            0x0012,
            0x8000_0000,
            i64::from(0x8000_0000u32 as i32) as u64,
            0x7fff_ffff,
            i32::from(0x80u8 as i8) as u32 as u64,
            u64::from(0xffff_ffffu32.checked_add(1).is_none()),
            0,
            u64::from(u64::MAX.checked_add(1).is_none()),
            u64::from(0x7fff_ffffi32.checked_add(1).is_none()),
            0,
            u64::from(i32::MIN.checked_add(i32::MIN).is_none()),
            u64::from(i32::MIN.checked_sub(1).is_none()),
            u64::from(5i32.checked_sub(3).is_none()),
            u64::from(i64::MIN.checked_sub(1).is_none()),
        ];
        let want: String = want.iter().map(|v| format!("0x{v:016x}\n")).collect();
        assert_eq!(calc_ok(src), want);
    }

    #[test]
    fn crypto_helpers_match_rust() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
void calc(void) {
    uint32_t a = 0x80000001u;
    uint64_t b = 0x8000000000000001ULL;
    out_u64(rotl32(a, 1)); out_u64(rotl32(a, 0)); out_u64(rotl32(a, 32)); out_u64(rotl32(0x12345678u, 13));
    out_u64(rotr32(a, 1)); out_u64(rotr32(a, 0)); out_u64(rotr32(a, 32)); out_u64(rotr32(0x12345678u, 33));
    out_u64(rotl64(b, 4)); out_u64(rotl64(b, 0)); out_u64(rotl64(b, 64)); out_u64(rotl64(0x0123456789abcdefULL, 71));
    out_u64(rotr64(b, 4)); out_u64(rotr64(b, 0)); out_u64(rotr64(b, 64)); out_u64(rotr64(0x0123456789abcdefULL, 13));
    out_u64(bswap16(0x1234)); out_u64(bswap32(0x12345678u)); out_u64(bswap64(0x0123456789abcdefULL));
    uint32_t i32 = modinv32(0xdeadbeefu);
    out_u64(i32); out_u64((uint32_t)(0xdeadbeefu * i32)); out_u64(modinv32(0x10u)); out_u64(modinv32(0u));
    uint64_t i64 = modinv64(0x9e3779b185ebca87ULL);
    out_u64(i64); out_u64(0x9e3779b185ebca87ULL * i64); out_u64(modinv64(2ULL));
    uint8_t s[256], inv[256];
    for (size_t i = 0; i < 256; i++) s[i] = (uint8_t)(i * 7u + 3u);
    inv_sbox(s, inv);
    uint64_t ok = 0;
    for (size_t i = 0; i < 256; i++) ok += (inv[s[i]] == i) + (s[inv[i]] == i);
    inv_sbox(s, s);
    for (size_t i = 0; i < 256; i++) ok += (s[i] == inv[i]);
    out_u64(ok);
    out_hex(inv, 8);
}
"#;
        let (a, b) = (0x8000_0001u32, 0x8000_0000_0000_0001u64);
        let inv32 = modinv_ref(0xdead_beef, 32) as u32;
        let inv64 = modinv_ref(0x9e37_79b1_85eb_ca87, 64);
        assert_eq!(0x9e37_79b1_85eb_ca87u64.wrapping_mul(inv64), 1);
        assert_eq!(0xdead_beefu32.wrapping_mul(inv32), 1);
        let sbox: Vec<u8> = (0..256u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut inv = [0u8; 256];
        for (i, &v) in sbox.iter().enumerate() {
            inv[v as usize] = i as u8;
        }
        let vals: [u64; 27] = [
            a.rotate_left(1).into(),
            a.into(),
            a.into(),
            0x1234_5678u32.rotate_left(13).into(),
            a.rotate_right(1).into(),
            a.into(),
            a.into(),
            0x1234_5678u32.rotate_right(1).into(),
            b.rotate_left(4),
            b,
            b,
            0x0123_4567_89ab_cdefu64.rotate_left(7),
            b.rotate_right(4),
            b,
            b,
            0x0123_4567_89ab_cdefu64.rotate_right(13),
            0x3412,
            0x7856_3412,
            0xefcd_ab89_6745_2301,
            inv32.into(),
            1,
            0,
            0,
            inv64,
            1,
            0,
            768,
        ];
        let mut want: String = vals.iter().map(|v| format!("0x{v:016x}\n")).collect();
        want.push_str(&hex(&inv[..8]));
        want.push('\n');
        assert_eq!(calc_ok(src), want);
    }

    fn modinv_ref(a: u64, bits: u32) -> u64 {
        let mask = if bits == 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let mut x = 1u64;
        for k in 1..bits {
            if (a.wrapping_mul(x) >> k) & 1 == 1 {
                x |= 1u64 << k;
            }
        }
        x & mask
    }

    #[test]
    fn crypto_helpers_follow_candidate_use() {
        let emitted = |src: &str| -> Vec<&str> {
            let c = crypto_helpers_c(src);
            CRYPTO_HELPERS
                .iter()
                .filter(|(n, _)| c.contains(&format!(" {n}(")))
                .map(|(n, _)| *n)
                .collect()
        };
        assert!(emitted("uint64_t calc(void) { return 1; }").is_empty());
        assert_eq!(
            emitted("uint64_t calc(void) { return rotl32(1u, 3) + modinv64(3) + bswap16(1); }"),
            ["rotl32", "bswap16", "modinv64"]
        );
        assert!(
            emitted("/* rotl32(1,2) */ void calc(void) { out_hex(\"rotr64(\", 1); }").is_empty()
        );
        for src in [
            "static uint32_t rotl32(uint32_t v, int c) { return v; } uint64_t calc(void) { return rotl32(1, 2); }",
            "uint32_t rotl32(uint32_t, int); uint64_t calc(void) { return rotl32(1, 2); }",
            "static uint8_t rotl32[256]; uint64_t calc(void) { return rotl32[1]; }",
            "uint64_t calc(void) { uint32_t (*f)(uint32_t, unsigned) = rotl32; return f(1, 2); }",
            "static uint8_t sbox[256], rotl32[256]; uint64_t calc(void) { return rotl32[1]; }",
        ] {
            assert!(emitted(src).is_empty(), "{src}");
        }
        assert_eq!(
            emitted("#define R(x) rotl32((x), 7)\nuint64_t calc(void) { return R(1u); }"),
            ["rotl32"]
        );
    }

    #[test]
    fn candidate_definitions_shadow_crypto_helpers() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
static uint32_t rotl32(uint32_t v, int c) { return (v << c) | (v >> (32 - c)); }
static uint8_t inv_sbox[4] = {3, 2, 1, 0};
uint64_t calc(void) { return rotl32(1u, 4) + inv_sbox[0] + bswap32(0x01000000u); }
"#;
        assert_eq!(calc_ok(src), "0x0000000000000014\n");
    }

    fn binding(spec: &str, bytes: &[u8]) -> ResolvedBinding {
        ResolvedBinding {
            spec: data_bind::parse_data_spec(spec).unwrap(),
            bytes: bytes.to_vec(),
        }
    }

    #[test]
    fn data_bindings_link_from_a_separate_unit() {
        if !have_clang() {
            return;
        }
        let table: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(17) ^ 0xa5).collect();
        let bindings = [
            binding("0x405000:16:u32", &table),
            binding("tbe=0x405000:16:u32be", &table),
            binding("raw=0x405000:16", &table),
            binding("q=0x405000:16:u64be", &table),
        ];
        let root = Root::new("data");
        let err = run_calc_with(
            &root.0,
            "void calc(void) { dat_405000[0] = 1; }",
            &bindings,
            None,
        )
        .unwrap_err();
        assert!(
            err.message.starts_with("E_COMPILE_ERROR: "),
            "{}",
            err.message
        );
        assert!(err.message.contains("1:"), "{}", err.message);
        let le0 = u32::from_le_bytes(table[0..4].try_into().unwrap());
        assert!(
            !err.message.contains(&format!("{le0:08x}")),
            "{}",
            err.message
        );
        assert!(root.is_empty());
        if !have_sandbox() {
            return;
        }
        let out = run_calc_with(
            &root.0,
            "void calc(void) {\n\
             out_u64(dat_405000_len); out_u64(dat_405000[0]); out_u64(dat_405000[3]);\n\
             out_u64(tbe[0]); out_u64(tbe[3]); out_hex(raw, raw_len); out_u64(sizeof q);\n\
             out_u64(q[1]); out_u64(CONCAT44(tbe[1], tbe[2]) == q[0] ? 0 : 1);\n\
             }",
            &bindings,
            None,
        )
        .unwrap();
        let w = |i: usize| &table[i * 4..i * 4 + 4];
        let le = |i: usize| u64::from(u32::from_le_bytes(w(i).try_into().unwrap()));
        let be = |i: usize| u64::from(u32::from_be_bytes(w(i).try_into().unwrap()));
        let q1 = u64::from_be_bytes(table[8..16].try_into().unwrap());
        let q0 = u64::from_be_bytes(table[0..8].try_into().unwrap());
        let mid = (be(1) << 32) | be(2);
        let raw: String = table.iter().map(|b| format!("{b:02x}")).collect();
        let want = format!(
            "0x{:016x}\n0x{:016x}\n0x{:016x}\n0x{:016x}\n0x{:016x}\n{raw}\n0x{:016x}\n0x{q1:016x}\n0x{:016x}\n",
            4,
            le(0),
            le(3),
            be(0),
            be(3),
            16,
            u64::from(mid != q0),
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap(), want);
        assert!(root.is_empty());
    }

    #[test]
    fn diagnostics_keep_candidate_line_numbers_with_data() {
        if !have_clang() {
            return;
        }
        let root = Root::new("line");
        let bindings = [binding("0x1000:4:u32", &[1, 2, 3, 4])];
        for b in [&bindings[..], &[]] {
            let err = run_calc_with(
                &root.0,
                "\nvoid calc(void) { undeclared_thing(); }",
                b,
                None,
            )
            .unwrap_err();
            assert!(
                err.message
                    .contains("2:19: error: call to undeclared function 'undeclared_thing'"),
                "{}",
                err.message
            );
            let err = run_calc_with(
                &root.0,
                "\n\nvoid calc(void) { out_u64(rotl32(1u, 3) ^ modinv64(3) ^ bswap64(1));\n  undeclared_thing(); }",
                b,
                None,
            )
            .unwrap_err();
            assert!(
                err.message
                    .contains("4:3: error: call to undeclared function 'undeclared_thing'"),
                "{}",
                err.message
            );
        }
        assert!(root.is_empty());
    }

    #[test]
    fn scrubs_compiler_and_linker_diagnostics() {
        assert_eq!(
            scrub_error_line("<stdin>:3:14: error: expected ';' after return statement").as_deref(),
            Some("3:14: error: expected ';' after return statement")
        );
        assert_eq!(
            scrub_error_line("lyse-calc-entry:9:14: error: controlling expression").as_deref(),
            Some("lyse-calc-entry:9:14: error: controlling expression")
        );
        assert_eq!(scrub_error_line("<stdin>:1:5: warning: unused"), None);
        let ld64 = b"Undefined symbols for architecture arm64:\n  \"_symlink\", referenced from:\n      _calc in cand.o\nld: symbol(s) not found for architecture arm64\nclang: error: linker command failed with exit code 1 (use -v to see invocation)\n";
        let lines = link_error_lines(ld64);
        let want = if cfg!(target_os = "macos") {
            "symlink"
        } else {
            "_symlink"
        };
        assert_eq!(lines, [format!("undefined symbol: {want}")]);
        let lld = b"ld.lld: error: undefined symbol: getuid\n>>> referenced by cand.o:(calc)\n";
        assert_eq!(link_error_lines(lld), ["undefined symbol: getuid"]);
        let bfd = b"/usr/bin/ld: cand.o: in function `calc':\n<stdin>:(.text+0x5): undefined reference to `getpid'\n";
        assert_eq!(link_error_lines(bfd), ["undefined symbol: getpid"]);
    }

    fn file_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[cfg(unix)]
    #[test]
    fn runner_objects_are_cached_reused_and_repaired() {
        use std::os::unix::fs::PermissionsExt as _;
        if !have_clang() || !have_sandbox() {
            return;
        }
        let root = Root::new("cache");
        let (run_dir, state, tmp) = (root.0.join("run"), root.0.join("state"), root.0.join("tmp"));
        for d in [&run_dir, &state, &tmp] {
            fs::create_dir(d).unwrap();
        }
        let loc = CacheLocation {
            state_dir: Some(state.clone()),
            temp_dir: tmp.clone(),
        };
        let run = |loc: &CacheLocation| {
            let out = run_calc_with(
                &run_dir,
                "uint64_t calc(void){ return rotl32(1u, 4); }",
                &[],
                Some(loc),
            )
            .unwrap_or_else(|e| panic!("{}", e.message));
            assert_eq!(out.stdout, b"0x0000000000000010\n");
            assert!(file_names(&run_dir).is_empty(), "build dir left behind");
            out.runner_cached
        };
        assert!(!run(&loc), "a cold cache compiles the runner");
        let key = runner_cache_key(&calc_clang().unwrap()).unwrap();
        assert_eq!(key.len(), 32);
        let entry = state.join("cache").join("calc").join(&key);
        assert_eq!(file_names(&entry), ["runner_helpers.o", "runner_main.o"]);
        assert_eq!(
            fs::metadata(&entry).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(run(&loc), "a warm cache is reused");
        assert!(file_names(&tmp).is_empty(), "the state dir is preferred");

        fs::write(entry.join("runner_helpers.o"), b"torn").unwrap();
        assert!(!run(&loc));
        assert!(run(&loc));

        let mut junk = fs::read(entry.join("runner_main.o")).unwrap();
        junk.truncate(4);
        junk.resize(256, 0);
        fs::write(entry.join("runner_main.o"), &junk).unwrap();
        assert!(!run(&loc));
        assert_ne!(fs::read(entry.join("runner_main.o")).unwrap(), junk);
        assert!(run(&loc));

        fs::set_permissions(&entry, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(!run(&loc));
        assert!(run(&loc));
        let uid = owner_uid(&root.0).unwrap();
        let temp_entry = tmp.join(format!("lyse-calc-cache-{uid}")).join(&key);
        assert_eq!(
            file_names(&temp_entry),
            ["runner_helpers.o", "runner_main.o"]
        );
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o700)).unwrap();

        let missing = root.0.join("no-state");
        let loc2 = CacheLocation {
            state_dir: Some(missing.clone()),
            temp_dir: tmp.clone(),
        };
        assert!(run(&loc2));
        assert!(!missing.exists());
    }

    #[test]
    fn atomic_writes_never_expose_partial_objects() {
        let root = Root::new("atomic");
        let target = root.0.join("runner_helpers.o");
        let versions: Vec<Vec<u8>> = (0..4u8)
            .map(|v| vec![v; 64 * 1024 * (usize::from(v) + 1)])
            .collect();
        write_atomic(&target, &versions[0]).unwrap();
        let target = &target;
        let versions = &versions;
        thread::scope(|s| {
            for v in versions {
                s.spawn(move || {
                    for _ in 0..40 {
                        write_atomic(target, v).unwrap();
                    }
                });
            }
            s.spawn(move || {
                for _ in 0..400 {
                    let got = fs::read(target).unwrap();
                    assert!(
                        versions.contains(&got),
                        "partial read of {} bytes",
                        got.len()
                    );
                }
            });
        });
        assert_eq!(file_names(&root.0), ["runner_helpers.o"]);
        let tid: String = format!("{:?}", thread::current().id())
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        let stale = root
            .0
            .join(format!("runner_helpers.o.{}.{tid}.tmp", std::process::id()));
        fs::write(&stale, b"stale").unwrap();
        write_atomic(target, b"fresh").unwrap();
        assert_eq!(fs::read(target).unwrap(), b"fresh");
        assert_eq!(file_names(&root.0), ["runner_helpers.o"]);
    }

    #[test]
    fn private_helpers_follow_their_users() {
        let privates = |src: &str| -> Vec<&str> {
            let c = crypto_helpers_c(src);
            PRIVATE_HELPERS
                .iter()
                .filter(|(n, _)| c.contains(&format!(" {n}(")))
                .map(|(n, _)| *n)
                .collect()
        };
        assert!(privates("uint64_t calc(void) { return rotl16(1, 2); }").is_empty());
        assert_eq!(
            privates("void calc(void) { uint8_t s[256]; aes_sbox_fill(s); }"),
            [
                "lyse_runner_rol8",
                "lyse_runner_gf256_mul",
                "lyse_runner_gf256_inv"
            ]
        );
        assert_eq!(
            privates("uint64_t calc(void) { uint8_t b[8] = {0}; return load_be32(b); }"),
            ["lyse_runner_load"]
        );
        assert_eq!(
            privates("uint64_t calc(void) { return gf256_mul(3, 7, 0); }"),
            ["lyse_runner_gf256_mul"]
        );
        let c = crypto_helpers_c("void calc(void) { uint8_t s[256]; aes_inv_sbox_fill(s); }");
        let at = |n: &str| c.find(&format!(" {n}(")).unwrap();
        assert!(at("lyse_runner_gf256_mul") < at("lyse_runner_gf256_inv"));
        assert!(at("lyse_runner_gf256_inv") < at("aes_inv_sbox_fill"));
    }

    #[test]
    fn candidate_gf256_mul_does_not_break_aes_sbox_fill() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
static unsigned gf256_mul(unsigned a, unsigned b) { return a + b; }
uint64_t calc(void) { uint8_t s[256]; aes_sbox_fill(s); return s[0x53] + gf256_mul(1, 2); }
"#;
        assert_eq!(calc_ok(src), "0x00000000000000f0\n");
    }

    #[test]
    fn byte_rotate_and_endian_helpers_match_rust() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
void calc(void) {
    uint8_t r8[40], r16[80];
    for (unsigned r = 0; r < 20; r++) {
        r8[2 * r] = rotl8(0x81, r);
        r8[2 * r + 1] = rotr8(0x96, r);
        store_le16(r16 + 4 * r, rotl16(0x8001, r));
        store_le16(r16 + 4 * r + 2, rotr16(0x1234, r));
    }
    out_hex(r8, 40);
    out_hex(r16, 80);
    const uint8_t b[9] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10};
    out_u64(load_le16(b + 1)); out_u64(load_le32(b + 1)); out_u64(load_le64(b + 1));
    out_u64(load_be16(b + 1)); out_u64(load_be32(b + 1)); out_u64(load_be64(b + 1));
    uint8_t o[29] = {0};
    store_le16(o, 0x1234); store_le32(o + 2, 0x89abcdefu); store_le64(o + 6, 0x0123456789abcdefULL);
    store_be16(o + 14, 0x1234); store_be32(o + 16, 0x89abcdefu); store_be64(o + 20, 0x0123456789abcdefULL);
    out_hex(o, 29);
}
"#;
        let mut r8 = Vec::new();
        let mut r16 = Vec::new();
        for r in 0..20u32 {
            r8.push(0x81u8.rotate_left(r));
            r8.push(0x96u8.rotate_right(r));
            r16.extend(0x8001u16.rotate_left(r).to_le_bytes());
            r16.extend(0x1234u16.rotate_right(r).to_le_bytes());
        }
        let b = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10];
        let loads = [
            u64::from(u16::from_le_bytes(b[1..3].try_into().unwrap())),
            u64::from(u32::from_le_bytes(b[1..5].try_into().unwrap())),
            u64::from_le_bytes(b[1..9].try_into().unwrap()),
            u64::from(u16::from_be_bytes(b[1..3].try_into().unwrap())),
            u64::from(u32::from_be_bytes(b[1..5].try_into().unwrap())),
            u64::from_be_bytes(b[1..9].try_into().unwrap()),
        ];
        let mut o = Vec::new();
        o.extend(0x1234u16.to_le_bytes());
        o.extend(0x89ab_cdefu32.to_le_bytes());
        o.extend(0x0123_4567_89ab_cdefu64.to_le_bytes());
        o.extend(0x1234u16.to_be_bytes());
        o.extend(0x89ab_cdefu32.to_be_bytes());
        o.extend(0x0123_4567_89ab_cdefu64.to_be_bytes());
        o.push(0);
        let mut want = format!("{}\n{}\n", hex(&r8), hex(&r16));
        for v in loads {
            want.push_str(&format!("0x{v:016x}\n"));
        }
        want.push_str(&format!("{}\n", hex(&o)));
        assert_eq!(calc_ok(src), want);
    }

    fn gf256_mul_ref(a: u8, b: u8, poly: u16) -> u8 {
        let p = if poly == 0 {
            0x11b
        } else {
            0x100 | u32::from(poly & 0xff)
        };
        let mut prod = 0u32;
        for i in 0..8 {
            if (b >> i) & 1 == 1 {
                prod ^= u32::from(a) << i;
            }
        }
        for bit in (8..16).rev() {
            if (prod >> bit) & 1 == 1 {
                prod ^= p << (bit - 8);
            }
        }
        prod as u8
    }

    fn gf256_inv_ref(a: u8, poly: u16) -> u8 {
        (1..=255u8)
            .find(|&b| gf256_mul_ref(a, b, poly) == 1)
            .unwrap_or(0)
    }

    #[test]
    fn gf256_and_aes_sbox_helpers_match_rust() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let src = r#"
void calc(void) {
    static const uint16_t polys[4] = {0, 0x1b, 0x11d, 0x12b};
    for (int k = 0; k < 4; k++) {
        uint64_t h = 0xcbf29ce484222325ULL;
        for (unsigned a = 0; a < 256; a++)
            for (unsigned b = 0; b < 256; b++) {
                h ^= gf256_mul((uint8_t)a, (uint8_t)b, polys[k]);
                h *= 0x100000001b3ULL;
            }
        out_u64(h);
    }
    uint8_t inv[256], inv2[256], s[256], si[256];
    for (unsigned a = 0; a < 256; a++) {
        inv[a] = gf256_inv((uint8_t)a, 0);
        inv2[a] = gf256_inv((uint8_t)a, 0x11d);
    }
    out_hex(inv, 256);
    out_hex(inv2, 256);
    aes_sbox_fill(s);
    aes_inv_sbox_fill(si);
    out_hex(s, 256);
    out_hex(si, 256);
}
"#;
        let mut want = String::new();
        for poly in [0u16, 0x1b, 0x11d, 0x12b] {
            let prods: Vec<u8> = (0..=255u8)
                .flat_map(|a| (0..=255u8).map(move |b| gf256_mul_ref(a, b, poly)))
                .collect();
            want.push_str(&format!("0x{:016x}\n", fnv1a64(&prods)));
        }
        let inv: Vec<u8> = (0..=255u8).map(|a| gf256_inv_ref(a, 0x11b)).collect();
        let inv2: Vec<u8> = (0..=255u8).map(|a| gf256_inv_ref(a, 0x11d)).collect();
        let sbox: Vec<u8> = inv
            .iter()
            .map(|&b| {
                b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
            })
            .collect();
        assert_eq!(sbox[0], 0x63);
        assert_eq!(hex(&sbox[..16]), "637c777bf26b6fc53001672bfed7ab76");
        let mut inv_sbox = [0u8; 256];
        for (x, &y) in sbox.iter().enumerate() {
            inv_sbox[usize::from(y)] = x as u8;
        }
        assert_eq!(hex(&inv_sbox[..8]), "52096ad53036a538");
        for v in [&inv[..], &inv2[..], &sbox[..], &inv_sbox[..]] {
            want.push_str(&hex(v));
            want.push('\n');
        }
        assert_eq!(calc_ok(src), want);
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn random_invertible(rng: &mut Rng, n: usize) -> Vec<u128> {
        let mut rows: Vec<u128> = (0..n).map(|i| 1u128 << i).collect();
        for _ in 0..n * 40 {
            let (i, j) = (rng.below(n), rng.below(n));
            if i != j {
                rows[i] ^= rows[j];
            }
        }
        for i in (1..n).rev() {
            let j = rng.below(i + 1);
            rows.swap(i, j);
        }
        rows
    }

    fn gf2_inverse_ref(rows: &[u128]) -> Option<Vec<u128>> {
        let n = rows.len();
        let mut a = rows.to_vec();
        let mut m: Vec<u128> = (0..n).map(|i| 1u128 << i).collect();
        for c in 0..n {
            let p = (c..n).find(|&r| (a[r] >> c) & 1 == 1)?;
            a.swap(p, c);
            m.swap(p, c);
            for r in 0..n {
                if r != c && (a[r] >> c) & 1 == 1 {
                    a[r] ^= a[c];
                    m[r] ^= m[c];
                }
            }
        }
        Some(m)
    }

    fn gf2_mul_vec(rows: &[u128], x: u128) -> u128 {
        rows.iter()
            .enumerate()
            .map(|(i, r)| u128::from((r & x).count_ones() & 1) << i)
            .fold(0, |a, b| a | b)
    }

    fn gf2_pack(rows: &[u128]) -> Vec<u8> {
        let stride = rows.len().div_ceil(8);
        rows.iter()
            .flat_map(|r| r.to_le_bytes()[..stride].to_vec())
            .collect()
    }

    fn c_array(ty: &str, name: &str, vals: impl Iterator<Item = String>) -> String {
        let vals: Vec<String> = vals.collect();
        format!(
            "static const {ty} {name}[{}] = {{{}}};\n",
            vals.len(),
            vals.join(",")
        )
    }

    #[test]
    fn gf2_helpers_solve_and_invert() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let a64 = random_invertible(&mut rng, 64);
        let x64 = u128::from(rng.next());
        let rhs64 = gf2_mul_vec(&a64, x64) as u64;
        let a5 = random_invertible(&mut rng, 5);
        let x5 = u128::from(rng.next() & 31);
        let rhs5 = (gf2_mul_vec(&a5, x5) as u64) | (rng.next() << 5);
        let a5_junk: Vec<u64> = a5.iter().map(|&r| r as u64 | (rng.next() << 5)).collect();
        let m128 = random_invertible(&mut rng, 128);
        let inv128 = gf2_inverse_ref(&m128).unwrap();
        let v = u128::from(rng.next()) << 64 | u128::from(rng.next());
        let y = gf2_mul_vec(&m128, v);
        assert_eq!(gf2_mul_vec(&inv128, y), v);
        let m13 = random_invertible(&mut rng, 13);
        let inv13 = gf2_inverse_ref(&m13).unwrap();
        let mut m13_bytes = gf2_pack(&m13);
        for row in m13_bytes.chunks_mut(2) {
            row[1] |= 0xe0;
        }

        let mut src = String::new();
        src.push_str(&c_array(
            "uint64_t",
            "a64",
            a64.iter().map(|r| format!("0x{:x}ULL", *r as u64)),
        ));
        src.push_str(&c_array(
            "uint64_t",
            "a5",
            a5_junk.iter().map(|r| format!("0x{r:x}ULL")),
        ));
        src.push_str(&c_array(
            "uint8_t",
            "m128",
            gf2_pack(&m128).iter().map(|b| format!("{b}")),
        ));
        src.push_str(&c_array(
            "uint8_t",
            "m13",
            m13_bytes.iter().map(|b| format!("{b}")),
        ));
        src.push_str(&c_array(
            "uint8_t",
            "vin",
            v.to_le_bytes().iter().map(|b| format!("{b}")),
        ));
        src.push_str(&format!(
            r#"
static uint64_t fnv(const uint8_t *p, size_t n) {{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < n; i++) {{ h ^= p[i]; h *= 0x100000001b3ULL; }}
    return h;
}}
void calc(void) {{
    uint64_t x = 0;
    out_u64(gf2_solve_u64(a64, 0x{rhs64:x}ULL, 64, &x)); out_u64(x);
    out_u64(gf2_solve_u64(a5, 0x{rhs5:x}ULL, 5, &x)); out_u64(x);
    const uint64_t sing[3] = {{5, 3, 6}};
    x = 7;
    out_u64(gf2_solve_u64(sing, 1, 3, &x)); out_u64(x);
    out_u64(gf2_solve_u64(a64, 0, 0, &x) + gf2_solve_u64(a64, 0, 65, &x) + gf2_solve_u64(a64, 0, -1, &x));
    static uint8_t inv[2048], m[2048];
    out_u64(gf2_inv_bytes(m128, inv, 128)); out_u64(fnv(inv, 2048)); out_hex(inv, 32);
    uint8_t y[16], z[16];
    out_u64(gf2_apply_bytes(m128, vin, y, 128)); out_hex(y, 16);
    gf2_apply_bytes(inv, y, z, 128); out_hex(z, 16);
    memcpy(z, y, 16); gf2_apply_bytes(inv, z, z, 128); out_u64(memcmp(z, vin, 16) == 0);
    memcpy(m, m128, 2048); out_u64(gf2_inv_bytes(m, m, 128)); out_u64(memcmp(m, inv, 2048) == 0);
    uint8_t i13[26];
    out_u64(gf2_inv_bytes(m13, i13, 13)); out_hex(i13, 26);
    memcpy(m, m128, 2048); memcpy(m + 16, m128, 16);
    out_u64(gf2_inv_bytes(m, inv, 128));
    out_u64(gf2_inv_bytes(m128, inv, 0) + gf2_inv_bytes(m128, inv, 257) + gf2_apply_bytes(m128, vin, y, 0));
    static uint8_t id[8192], idinv[8192];
    for (int i = 0; i < 256; i++) id[i * 32 + i / 8] = (uint8_t)(1u << (i % 8));
    out_u64(gf2_inv_bytes(id, idinv, 256)); out_u64(memcmp(id, idinv, 8192) == 0);
}}
"#
        ));
        let inv_bytes = gf2_pack(&inv128);
        let u = |v: u64| format!("0x{v:016x}\n");
        let mut want = String::new();
        want.push_str(&u(1));
        want.push_str(&u(x64 as u64));
        want.push_str(&u(1));
        want.push_str(&u(x5 as u64));
        want.push_str(&u(0));
        want.push_str(&u(0));
        want.push_str(&u(0));
        want.push_str(&u(1));
        want.push_str(&u(fnv1a64(&inv_bytes)));
        want.push_str(&format!("{}\n", hex(&inv_bytes[..32])));
        want.push_str(&u(1));
        want.push_str(&format!("{}\n", hex(&y.to_le_bytes())));
        want.push_str(&format!("{}\n", hex(&v.to_le_bytes())));
        want.push_str(&u(1));
        want.push_str(&u(1));
        want.push_str(&u(1));
        want.push_str(&u(1));
        want.push_str(&format!("{}\n", hex(&gf2_pack(&inv13))));
        want.push_str(&u(0));
        want.push_str(&u(0));
        want.push_str(&u(1));
        want.push_str(&u(1));
        assert!(src.len() <= MAX_SOURCE_BYTES, "{} bytes", src.len());
        assert_eq!(calc_ok(&src), want);
    }

    #[test]
    fn prelude_helpers_are_warning_free_and_ub_free() {
        if !have_clang() {
            return;
        }
        let root = Root::new("ubsan");
        let clang = calc_clang().unwrap();
        let helpers: String = PRIVATE_HELPERS
            .iter()
            .chain(CRYPTO_HELPERS)
            .map(|(_, def)| *def)
            .collect();
        let unit = format!("{PRELUDE}{helpers}{UB_DRIVER}");
        let mut cc = clang_command(&clang, &root.0);
        cc.args([
            "-ffreestanding",
            "-nostdlibinc",
            "-std=c17",
            "-O1",
            "-fno-builtin",
            "-fno-color-diagnostics",
            "-Wall",
            "-Wextra",
            "-Wshadow",
            "-Wpedantic",
            "-Werror",
            "-fsanitize=undefined",
            "-fsanitize-trap=undefined",
            "-c",
            "-x",
            "c",
            "-",
            "-o",
            "drv.o",
        ]);
        let step = run_step(cc, Some(unit.into_bytes())).unwrap();
        assert!(
            step.status.success(),
            "{}",
            String::from_utf8_lossy(&step.stderr)
        );
        let mut ld = clang_command(&clang, &root.0);
        ld.args([
            "-fsanitize=undefined",
            "-fsanitize-trap=undefined",
            "-o",
            "drv",
            "drv.o",
        ]);
        if !run_step(ld, None).unwrap().status.success() {
            eprintln!("skipped UBSan run: host clang cannot link a hosted executable");
            return;
        }
        let status = Command::new(root.0.join("drv")).status().unwrap();
        assert_eq!(status.code(), Some(0), "driver failed or trapped: {status}");
    }

    const UB_DRIVER: &str = r#"
int main(void) {
    int bad = 0;
    for (unsigned r = 0; r < 300; r++) {
        uint8_t x8 = (uint8_t)(r * 37u + 1u);
        uint16_t x16 = (uint16_t)(r * 4099u + 7u);
        uint32_t x32 = r * 2654435761u;
        uint64_t x64 = (uint64_t)r * 0x9e3779b97f4a7c15ULL;
        bad |= rotr8(rotl8(x8, r), r) != x8;
        bad |= rotr16(rotl16(x16, r), r) != x16;
        bad |= rotr32(rotl32(x32, r), r) != x32;
        bad |= rotr64(rotl64(x64, r), r) != x64;
        bad |= bswap16(bswap16(x16)) != x16 || bswap32(bswap32(x32)) != x32 || bswap64(bswap64(x64)) != x64;
        bad |= (uint32_t)(modinv32(x32 | 1u) * (x32 | 1u)) != 1u || modinv64(x64 | 1u) * (x64 | 1u) != 1u;
        bad |= modinv32(x32 & ~1u) != 0u || modinv64(x64 & ~1ULL) != 0u;
        uint8_t b[9];
        store_le16(b + 1, x16); bad |= load_le16(b + 1) != x16;
        store_be16(b + 1, x16); bad |= load_be16(b + 1) != x16;
        store_le32(b + 1, x32); bad |= load_le32(b + 1) != x32;
        store_be32(b + 1, x32); bad |= load_be32(b + 1) != x32;
        store_le64(b + 1, x64); bad |= load_le64(b + 1) != x64;
        store_be64(b + 1, x64); bad |= load_be64(b + 1) != x64 || load_le64(b + 1) != bswap64(x64);
    }
    static const uint16_t polys[6] = {0, 0x1b, 0x11b, 0x11d, 0xffff, 0x100};
    for (unsigned k = 0; k < 6; k++)
        for (unsigned a = 0; a < 256; a++) {
            uint8_t ia = gf256_inv((uint8_t)a, polys[k]);
            if (k < 4 && a) bad |= gf256_mul((uint8_t)a, ia, polys[k]) != 1;
            if (!a) bad |= ia != 0;
            for (unsigned c = 0; c < 256; c++)
                bad |= gf256_mul((uint8_t)a, (uint8_t)c, polys[k]) != gf256_mul((uint8_t)c, (uint8_t)a, polys[k]);
        }
    uint8_t s[256], si[256], t[256];
    aes_sbox_fill(s);
    aes_inv_sbox_fill(si);
    inv_sbox(s, t);
    for (unsigned a = 0; a < 256; a++) bad |= si[a] != t[a];
    static uint64_t rows[64];
    uint64_t x = 1;
    for (int i = 0; i < 64; i++) rows[i] = ~0ULL << i;
    for (int n = -2; n <= 66; n++) bad |= gf2_solve_u64(rows, ~0ULL, n, &x) != (n >= 1 && n <= 64);
    bad |= gf2_solve_u64(rows, 0, 3, 0) != 0 || gf2_solve_u64(0, 0, 3, &x) != 0 || x != 0;
    static uint8_t m[256 * 32], mi[256 * 32];
    static const int ns[18] = {-1, 0, 1, 2, 7, 8, 9, 13, 63, 64, 65, 127, 128, 129, 200, 255, 256, 257};
    for (int q = 0; q < 18; q++) {
        int n = ns[q], st = n > 0 ? (n + 7) / 8 : 1;
        for (int i = 0; i < 256 * 32; i++) m[i] = 0;
        for (int i = 0; i < n && n <= 256; i++) {
            for (int j = i; j < n; j++)
                if (i == j || (i * 7 + j) % 3 == 0) m[i * st + j / 8] = (uint8_t)(m[i * st + j / 8] | (1u << (j % 8)));
            if (n % 8) m[i * st + st - 1] = (uint8_t)(m[i * st + st - 1] | (0xffu << (n % 8)));
        }
        int ok = gf2_inv_bytes(m, mi, n);
        bad |= ok != (n >= 1 && n <= 256);
        if (!ok) continue;
        uint8_t v[32], w[32];
        for (int k = 0; k < 32; k++) v[k] = (uint8_t)(k * 29 + n);
        bad |= gf2_apply_bytes(m, v, w, n) != 1;
        gf2_apply_bytes(mi, w, w, n);
        for (int j = 0; j < n; j++) bad |= ((w[j >> 3] ^ v[j >> 3]) >> (j & 7)) & 1;
        bad |= gf2_inv_bytes(m, m, n) != 1 || memcmp(m, mi, (size_t)(n * st)) != 0;
    }
    return bad;
}
"#;

    #[test]
    fn ascii_view_frames_only_out_hex_lines() {
        let fr = |b: &[u8]| {
            lyse_frame::frame(
                lyse_frame::FrameKind::MemAscii,
                b,
                lyse_frame::HARD_MAX_BYTES,
            )
            .unwrap()
            .rendered
        };
        let stdout = b"48693c015c7f3e\n0x0000000000000007\nabc\n\n0123\n";
        let (rendered, trunc) = ascii_view(stdout);
        assert!(!trunc);
        let view = String::from_utf8(rendered).unwrap();
        let f1 = fr(b"Hi<\x01\\\x7f>");
        let f2 = fr(b"\x01\x23");
        assert_eq!(
            view,
            format!("48693c015c7f3e\n{f1}\n0x0000000000000007\nabc\n\n0123\n{f2}\n")
        );
        assert!(f1.starts_with("<<lyse:untrusted kind=mem-ascii len=7 sha="));
        assert!(f1.contains("\nHi\\x3c\\x01\\x5c\\x7f\\x3e\n<<lyse:end "));
        assert!(f2.contains("\n\\x01#\n"));
        assert_eq!(view.matches("<<lyse:untrusted ").count(), 2);
        assert_eq!(view.matches("<<lyse:end ").count(), 2);
        assert_eq!(ascii_view(b""), (Vec::new(), false));
        assert_eq!(
            ascii_view(b"0x00000000000000ff\n"),
            (b"0x00000000000000ff\n".to_vec(), false)
        );
    }

    #[test]
    fn ascii_view_enforces_inv_out_1_without_splitting_frames() {
        let mut stdout = Vec::new();
        for _ in 0..60 {
            stdout.extend_from_slice(b"41424344\n");
        }
        let (rendered, trunc) = ascii_view(&stdout);
        assert!(trunc);
        let text = String::from_utf8(rendered).unwrap();
        let line_count = text.lines().count();
        assert!(line_count <= MAX_OUTPUT_LINES, "lines={line_count}");
        assert!(text.len() <= MAX_ASCII_OUTPUT_BYTES, "bytes={}", text.len());
        assert_eq!(line_count, 200);
        assert_eq!(text.matches("<<lyse:untrusted ").count(), 50);
        assert_eq!(text.matches("<<lyse:end ").count(), 50);
    }

    #[test]
    fn default_output_is_hex_only_and_ascii_adds_a_frame() {
        if !have_clang() || !have_sandbox() {
            return;
        }
        let out = calc_ok(r#"void calc(void){ out_hex("Hi\x01<", 4); out_u64(7); }"#);
        assert_eq!(out, "486901".to_string() + "3c\n0x0000000000000007\n");
        assert!(out.bytes().all(is_output_byte));
        let (rendered, trunc) = ascii_view(out.as_bytes());
        assert!(!trunc);
        let view = String::from_utf8(rendered).unwrap();
        assert!(view.starts_with("4869013c\n<<lyse:untrusted kind=mem-ascii len=4 sha="));
        assert!(view.contains("\nHi\\x01\\x3c\n<<lyse:end "));
        assert!(view.ends_with(">>\n0x0000000000000007\n"));
    }
}
