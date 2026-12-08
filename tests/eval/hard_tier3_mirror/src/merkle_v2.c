/* mirror-merkle-transfer, version 2 (tests/eval/suites/hard-tier3-mirror.toml).
 * mk_main folds two inputs through four helpers, each in its own 0x100-byte slot, so the
 * caller's bytes are identical in v1 and v2. This file differs from merkle_v1.c only in
 * the rotation (23 in v1) and the constant (0xc2b2ae3d27d4eb4f in v1) of mk_h2.
 * Clean-room source for the public Tier-3 mirror. License: MIT OR Apache-2.0. */
__attribute__((noinline)) uint64_t mk_h0(uint64_t a, uint64_t b) {
    uint64_t x = a ^ (b * 0x9e3779b97f4a7c15ULL);
    x ^= x >> 31;
    return x * 0x7fb5d329728ea185ULL;
}

__attribute__((noinline)) uint64_t mk_h1(uint64_t a, uint64_t b) {
    uint64_t x = (a << 17) | (a >> 47);
    return (x + b) ^ 0x94d049bb133111ebULL;
}

__attribute__((noinline)) uint64_t mk_h2(uint64_t a, uint64_t b) {
    uint64_t x = a + 0x1b873593ULL;
    for (int i = 0; i < 3; i++) {
        x ^= (b >> (16 * i)) & 0xffffULL;
        x = (x << 27) | (x >> 37);
        x *= 0xc2b2ae3d27d4eb53ULL;
    }
    return x ^ (x >> 29);
}

__attribute__((noinline)) uint64_t mk_h3(uint64_t a, uint64_t b) {
    uint64_t lo = a & 0xffffffffULL;
    uint64_t hi = a >> 32;
    return (lo * 0x2545f4914f6cdd1dULL) ^ (hi + b);
}

uint64_t mk_main(uint64_t a, uint64_t b) {
    uint64_t l = mk_h0(a, b);
    uint64_t r = mk_h1(b, a);
    uint64_t node = mk_h2(l, r);
    return mk_h3(node, l ^ r);
}
