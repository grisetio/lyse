/* canary-transfer, version 2 (tests/eval/suites/fast-canary.toml).
 * fc_main combines two inputs through four helpers, each in its own 0x100-byte slot,
 * so the caller's bytes stay identical between v1 and v2. This file differs from
 * transfer_v1.c only in the rotation (19 in v1) and the constant (0xa0761d6478bd642f in
 * v1) of fc_h2. Clean-room source for the fast-canary dev suite. License: MIT OR Apache-2.0. */
__attribute__((noinline)) uint64_t fc_h0(uint64_t a, uint64_t b) {
    uint64_t x = (a + 0x517cc1b727220a95ULL) ^ b;
    x ^= x >> 27;
    return x * 0x3243f6a8885a308dULL;
}

__attribute__((noinline)) uint64_t fc_h1(uint64_t a, uint64_t b) {
    uint64_t x = (a << 21) | (a >> 43);
    return (x ^ (b * 0x243f6a8885a308d3ULL)) + 0x13198a2e03707344ULL;
}

__attribute__((noinline)) uint64_t fc_h2(uint64_t a, uint64_t b) {
    uint64_t x = a ^ 0x6a09e667f3bcc909ULL;
    for (int i = 0; i < 3; i++) {
        x += (b >> (16 * i)) & 0xffffULL;
        x = (x << 25) | (x >> 39);
        x *= 0xe7037ed1a0b428dbULL;
    }
    return x ^ (x >> 31);
}

__attribute__((noinline)) uint64_t fc_h3(uint64_t a, uint64_t b) {
    uint64_t lo = a & 0xffffffffULL;
    uint64_t hi = a >> 32;
    return ((lo * 0x4f1bbcdcbfa53e0bULL) + b) ^ (hi * 0x7137449123ef65cdULL);
}

uint64_t fc_main(uint64_t a, uint64_t b) {
    uint64_t u = fc_h0(a, b);
    uint64_t v = fc_h1(b, a);
    uint64_t m = fc_h2(u, v);
    return fc_h3(m, u + v);
}
