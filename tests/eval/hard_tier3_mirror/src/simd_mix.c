/* mirror-simd-mix (tests/eval/suites/hard-tier3-mirror.toml).
 * A buffer transform over 64 32-bit lanes: an LCG fill, two lane-wise mixing passes, and
 * a sum/xor reduction. At -O2 the lane-wise passes and the reduction vectorize (SSE on
 * x86-64, NEON on AArch64). Clean-room source for the public Tier-3 mirror.
 * License: MIT OR Apache-2.0. */
uint64_t simd_mix(uint64_t seed, uint64_t key) {
    uint32_t buf[64];
    uint32_t s = (uint32_t)seed ^ 0x9e3779b9u;
    uint32_t t = (uint32_t)(seed >> 32);
    for (int i = 0; i < 64; i++) {
        s = s * 1664525u + 1013904223u;
        buf[i] = s ^ t;
    }
    uint32_t k0 = (uint32_t)key;
    uint32_t k1 = (uint32_t)(key >> 32) | 1u;
    for (int i = 0; i < 64; i++) {
        uint32_t v = buf[i];
        buf[i] = (v * 0x2545f491u + k0) ^ (v >> 7);
    }
    for (int i = 0; i < 64; i++) {
        uint32_t v = buf[i];
        buf[i] = v ^ (((v << 11) | (v >> 21)) + k1);
    }
    uint32_t acc = 0;
    uint32_t x = 0;
    for (int i = 0; i < 64; i++) {
        acc += buf[i];
        x ^= buf[i] * (uint32_t)(2 * i + 1);
    }
    return ((uint64_t)acc << 32) | (uint64_t)(x ^ (acc >> 3));
}
