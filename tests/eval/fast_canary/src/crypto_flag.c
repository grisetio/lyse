/* canary-crypto-flag (tests/eval/suites/fast-canary.toml).
 * Clean-room 4-round invertible SPN flag checker at 0x401000.
 * Uses FC_SBOX[256], FC_RKEY[16], and FC_TARGET[16] generated deterministically in .rodata
 * by build.py (which verifies bijectivity and round-trip uniqueness).
 * License: MIT OR Apache-2.0. */
static __attribute__((noinline)) void fc_spn_round(uint8_t s[16], uint32_t r) {
    uint8_t t[16];
    uint8_t rc = (uint8_t)(r * 0x2du + 0x17u);
    for (uint32_t i = 0; i < 16u; i++) {
        uint8_t k = FC_RKEY[(i + r * 3u) & 15u];
        s[i] = FC_SBOX[(uint8_t)(s[i] ^ k ^ rc)];
    }
    for (uint32_t i = 0; i < 16u; i++) {
        t[i] = s[(i * 5u + 3u) & 15u];
    }
    for (uint32_t i = 1u; i < 16u; i++) {
        t[i] ^= t[i - 1u];
    }
    for (uint32_t i = 0; i < 16u; i++) {
        s[i] = t[i];
    }
}

int64_t fc_check_flag(const uint8_t *inp) {
    uint8_t state[16];
    if (!inp) {
        return 0;
    }
    for (uint32_t i = 0; i < 16u; i++) {
        state[i] = inp[i];
    }
    for (uint32_t r = 0; r < 4u; r++) {
        fc_spn_round(state, r);
    }
    uint8_t diff = 0u;
    for (uint32_t i = 0; i < 16u; i++) {
        diff |= (uint8_t)(state[i] ^ FC_TARGET[i]);
    }
    return diff == 0u ? 1 : 0;
}
