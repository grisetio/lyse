/* hard-switch-crc (tests/eval/suites/hard-dev.toml): a stateful checksum. Each of
 * the 8 data bytes picks one of 4 modes through a switch on running state: a
 * reflected CRC-64 step (sc_crc_byte), a rotate-multiply, a 64-bit bit mixer
 * (sc_bitmix), and a shift-xor that also perturbs the state.
 * Clean-room source for the public hard-dev mirror. License: MIT OR Apache-2.0. */
static __attribute__((noinline)) uint64_t sc_bitmix(uint64_t x) {
    x ^= x >> 31;
    x *= 0x7fb5d329728ea185ULL;
    x ^= x >> 27;
    x *= 0x81dadef4bc2dd44dULL;
    return x ^ (x >> 33);
}

static __attribute__((noinline)) uint64_t sc_crc_byte(uint64_t crc, uint32_t byte) {
    crc ^= byte;
    for (int j = 0; j < 8; j++) {
        crc = (crc >> 1) ^ (0xc96c5795d7870f42ULL & (0 - (crc & 1)));
    }
    return crc;
}

uint64_t switch_crc(uint64_t data, uint64_t seed) {
    uint64_t crc = ~seed;
    uint32_t state = (uint32_t)(seed & 0xff);
    for (int i = 0; i < 8; i++) {
        uint32_t byte = (uint32_t)(data >> (8 * i)) & 0xffu;
        switch ((state ^ byte) & 3u) {
        case 0:
            crc = sc_crc_byte(crc, byte);
            break;
        case 1:
            crc = ((crc << 5) | (crc >> 59)) + (uint64_t)byte * 0x100000001b3ULL;
            break;
        case 2:
            crc = sc_bitmix(crc ^ ((uint64_t)byte << 56));
            break;
        default:
            crc ^= (crc >> 17) ^ ((uint64_t)byte * 0x2545f4914f6cdd1dULL);
            state ^= byte >> 2;
            break;
        }
        state = state * 5u + 1u + (uint32_t)(crc & 0xf0u);
    }
    return ~crc ^ state;
}
