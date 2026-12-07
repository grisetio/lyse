/* Transfer pair, version 2 (tests/eval/suites/dev.toml, transfer-v1v2).
 * Differs from v1.c only in mix_step: a different multiplier and an added guard.
 * License: MIT OR Apache-2.0. */
#include <stdint.h>

__attribute__((noinline)) uint64_t mix_step(uint64_t a, uint64_t b) {
    if (b == 0) {
        return a;
    }
    uint64_t x = (a ^ (b >> 3)) * 0xbf58476d1ce4e5b9ULL;
    return x ^ (x >> 29);
}

__attribute__((noinline)) uint64_t mix_fold(uint64_t a) {
    uint64_t h = 0x84222325cbf29ce4ULL;
    for (int i = 0; i < 4; i++) {
        h ^= (a >> (16 * i)) & 0xffffULL;
        h = (h << 5) | (h >> 59);
    }
    return h;
}

__attribute__((noinline)) uint64_t mix_rounds(uint64_t a, uint64_t b) {
    uint64_t s = a;
    for (uint64_t i = 0; i < (b & 7ULL) + 1ULL; i++) {
        s = mix_step(s, i) + mix_fold(s);
    }
    return s;
}
