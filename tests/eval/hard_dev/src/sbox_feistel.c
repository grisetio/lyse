/* hard-sbox-feistel (tests/eval/suites/hard-dev.toml): a 6-round Feistel network.
 * feistel_encrypt calls fx_round, which calls fx_sub32, which reads a 16-byte S-box
 * from .rodata. Clean-room source for the public hard-dev mirror.
 * License: MIT OR Apache-2.0. */
static const uint8_t FX_SBOX[16] = {
    0xc, 0x5, 0x6, 0xb, 0x9, 0x0, 0xa, 0xd, 0x3, 0xe, 0xf, 0x8, 0x4, 0x7, 0x1, 0x2,
};

static __attribute__((noinline)) uint32_t fx_sub32(uint32_t x) {
    uint32_t y = 0;
    for (int i = 0; i < 32; i += 4) {
        y |= (uint32_t)FX_SBOX[(x >> i) & 0xfu] << i;
    }
    return y;
}

static __attribute__((noinline)) uint32_t fx_round(uint32_t half, uint32_t rk) {
    uint32_t x = fx_sub32(half ^ rk);
    x = ((x << 7) | (x >> 25)) ^ (x << 3) ^ (x >> 5);
    return x + 0x3c6ef372u;
}

uint64_t feistel_encrypt(uint64_t block, uint64_t key) {
    uint32_t l = (uint32_t)(block >> 32);
    uint32_t r = (uint32_t)block;
    uint32_t k0 = (uint32_t)key;
    uint32_t k1 = (uint32_t)(key >> 32) ^ 0xa5a5a5a5u;
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t rk = ((i & 1u) ? k1 : k0) ^ (i * 0x9e3779b9u);
        uint32_t t = l ^ fx_round(r, rk);
        l = r;
        r = t;
        k0 = ((k0 << 3) | (k0 >> 29)) + k1;
    }
    return ((uint64_t)r << 32) | l;
}
