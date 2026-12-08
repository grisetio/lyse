/* hard-cross-version-diff, version 2 (tests/eval/suites/hard-dev.toml).
 * xv_main calls four helpers; this file differs from xver_v1.c only in the mask
 * constant of xv_h2 (0x00ff00ff in v1). Clean-room source for the public hard-dev mirror.
 * License: MIT OR Apache-2.0. */
__attribute__((noinline)) uint64_t xv_h0(uint64_t a, uint64_t b) {
    uint64_t x = a ^ (b << 7);
    for (int i = 0; i < 3; i++) {
        x = (x ^ (x >> 13)) * 0xff51afd7ed558ccdULL;
        x += b & 0xffffULL;
    }
    return x;
}

__attribute__((noinline)) uint64_t xv_h1(uint64_t a, uint64_t b) {
    uint64_t x = (a + 0x632be59bd9b4e019ULL) ^ b;
    x = (x << 21) | (x >> 43);
    return x * 0xc4ceb9fe1a85ec53ULL + (a & 0xff00ff00ULL);
}

__attribute__((noinline)) uint64_t xv_h2(uint64_t a, uint64_t b) {
    uint64_t x = a;
    for (int i = 0; i < 4; i++) {
        x ^= (b >> (8 * i)) & 0x0f0f0f0fULL;
        x = (x << 9) | (x >> 55);
        x += 0x9e3779b97f4a7c15ULL;
    }
    return x ^ (x >> 31);
}

__attribute__((noinline)) uint64_t xv_h3(uint64_t a, uint64_t b) {
    uint64_t lo = a & 0xffffffffULL;
    uint64_t hi = b >> 16;
    return (lo * 0x2545f4914f6cdd1dULL) ^ (hi + (lo >> 3)) ^ 0x1b873593ULL;
}

uint64_t xv_main(uint64_t a, uint64_t b) {
    uint64_t s = xv_h0(a, b);
    s ^= xv_h1(s, a);
    s += xv_h2(b, s);
    return s ^ xv_h3(s, b);
}
