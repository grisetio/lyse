/* canary-locate-large target (tests/eval/suites/fast-canary.toml).
 * Clean-room XXH64 hash function placed at a deterministic middle VA inside a stripped
 * static x86-64 ELF with >2,100 distinct non-inlined dummy functions.
 * License: MIT OR Apache-2.0. */
static uint64_t fc_rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static uint64_t fc_rd64(const uint8_t *p) {
    return ((uint64_t)p[0])
        | ((uint64_t)p[1] << 8)
        | ((uint64_t)p[2] << 16)
        | ((uint64_t)p[3] << 24)
        | ((uint64_t)p[4] << 32)
        | ((uint64_t)p[5] << 40)
        | ((uint64_t)p[6] << 48)
        | ((uint64_t)p[7] << 56);
}

static uint32_t fc_rd32(const uint8_t *p) {
    return ((uint32_t)p[0])
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static uint64_t fc_xxh64_round(uint64_t acc, uint64_t input) {
    acc += input * 0xC2B2AE3D27D4EB4FULL;
    acc = fc_rotl64(acc, 31);
    acc *= 0x9E3779B185EBCA87ULL;
    return acc;
}

static uint64_t fc_xxh64_merge_round(uint64_t acc, uint64_t val) {
    val = fc_xxh64_round(0, val);
    acc ^= val;
    acc = acc * 0x9E3779B185EBCA87ULL + 0x85EBCA77C2B2AE63ULL;
    return acc;
}

__attribute__((noinline))
uint64_t fc_xxh64(const uint8_t *data, uint64_t len, uint64_t seed) {
    const uint64_t P1 = 0x9E3779B185EBCA87ULL;
    const uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    const uint64_t P3 = 0x165667B19E3779F9ULL;
    const uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
    const uint64_t P5 = 0x27D4EB2F165667C5ULL;

    const uint8_t *p = data;
    const uint8_t *end = data + len;
    uint64_t h64;

    if (len >= 32u) {
        const uint8_t *limit = end - 32u;
        uint64_t v1 = seed + P1 + P2;
        uint64_t v2 = seed + P2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - P1;

        do {
            v1 = fc_xxh64_round(v1, fc_rd64(p));
            p += 8;
            v2 = fc_xxh64_round(v2, fc_rd64(p));
            p += 8;
            v3 = fc_xxh64_round(v3, fc_rd64(p));
            p += 8;
            v4 = fc_xxh64_round(v4, fc_rd64(p));
            p += 8;
        } while (p <= limit);

        h64 = fc_rotl64(v1, 1) + fc_rotl64(v2, 7) + fc_rotl64(v3, 12) + fc_rotl64(v4, 18);
        h64 = fc_xxh64_merge_round(h64, v1);
        h64 = fc_xxh64_merge_round(h64, v2);
        h64 = fc_xxh64_merge_round(h64, v3);
        h64 = fc_xxh64_merge_round(h64, v4);
    } else {
        h64 = seed + P5;
    }

    h64 += len;

    while (p + 8 <= end) {
        uint64_t k1 = fc_xxh64_round(0, fc_rd64(p));
        h64 ^= k1;
        h64 = fc_rotl64(h64, 27) * P1 + P4;
        p += 8;
    }

    if (p + 4 <= end) {
        h64 ^= (uint64_t)fc_rd32(p) * P1;
        h64 = fc_rotl64(h64, 23) * P2 + P3;
        p += 4;
    }

    while (p < end) {
        h64 ^= ((uint64_t)(*p)) * P5;
        h64 = fc_rotl64(h64, 11) * P1;
        p += 1;
    }

    h64 ^= h64 >> 33;
    h64 *= P2;
    h64 ^= h64 >> 29;
    h64 *= P3;
    h64 ^= h64 >> 32;
    return h64;
}
