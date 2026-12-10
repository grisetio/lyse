/* canary-classify-clean (tests/eval/suites/fast-canary.toml).
 * Clean-room packet parser at 0x401000: validates len with an unsigned check (len > 64)
 * before copying len bytes into a 64-byte stack buffer, then invokes four read-only
 * parsing helpers. Not vulnerable (clean negative control). License: MIT OR Apache-2.0. */
static __attribute__((noinline)) uint32_t fc_pkt_tag(const uint8_t *buf, uint64_t len) {
    if (len < 2u) {
        return 0u;
    }
    return ((uint32_t)buf[0] << 8) | (uint32_t)buf[1];
}

static __attribute__((noinline)) uint32_t fc_pkt_checksum(const uint8_t *buf, uint64_t len) {
    uint32_t acc = 0x1357u;
    for (uint64_t i = 0; i < len; i++) {
        acc = (acc * 33u) ^ (uint32_t)buf[i];
    }
    return acc;
}

static __attribute__((noinline)) uint32_t fc_pkt_delims(const uint8_t *buf, uint64_t len) {
    uint32_t count = 0u;
    for (uint64_t i = 0; i < len; i++) {
        if (buf[i] == 0x3au) {
            count++;
        }
    }
    return count;
}

static __attribute__((noinline)) int64_t fc_pkt_score(uint32_t tag, uint32_t csum, uint32_t delims) {
    uint64_t combined = ((uint64_t)tag << 32) ^ ((uint64_t)csum << 8) ^ (uint64_t)delims;
    return (int64_t)(combined & 0x7fffffffffffffffULL);
}

int64_t fc_parse_packet(const uint8_t *src, uint64_t len) {
    uint8_t buf[64];
    if (!src || len == 0u || len > 64u) {
        return -1;
    }
    for (uint64_t i = 0; i < len; i++) {
        buf[i] = src[i];
    }
    uint32_t tag = fc_pkt_tag(buf, len);
    uint32_t csum = fc_pkt_checksum(buf, len);
    uint32_t delims = fc_pkt_delims(buf, len);
    return fc_pkt_score(tag, csum, delims);
}
