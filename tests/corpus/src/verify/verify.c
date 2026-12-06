// SPDX-License-Identifier: MIT OR Apache-2.0
// Verifier conformance fixture (ARCHITECTURE.md 7, 9.5 Step 6).
// Pure uint64_t integer functions (1-2 args, uint64_t return, no libc calls,
// no floating-point or SIMD instructions) for mech-check, check-bytes, and
// check-equiv conformance on elf-aarch64-verify and elf-x86_64-verify.

typedef __UINT64_TYPE__ uint64_t;
typedef __UINT32_TYPE__ uint32_t;

__attribute__((used))
const uint64_t verify_const_table[16] = {
    0x243f6a8885a308d3ULL,
    0x13198a2e03707344ULL,
    0xa4093822299f31d0ULL,
    0x082efa98ec4e6c89ULL,
    0x452821e638d01377ULL,
    0xbe5466cf34e90c6cULL,
    0xc0ac29b7c97c50ddULL,
    0x3f84d5b5b5470917ULL,
    0x9216d5d98979fb1bULL,
    0xd1310ba698dfb5acULL,
    0x2ffd72dbd01adfb7ULL,
    0xb8e1afed6a267e96ULL,
    0xba7c9045f12c7f99ULL,
    0x24a19947b3916cf7ULL,
    0x0801f2e2858efc16ULL,
    0x636920d871574e69ULL,
};

__attribute__((noinline, used))
uint64_t add_xor(uint64_t a, uint64_t b) {
    return (a + b) ^ 0x33ULL;
}

__attribute__((noinline, used))
uint64_t rotl13(uint64_t a) {
    return (a << 13) | (a >> 51);
}

__attribute__((noinline, used))
uint64_t sat_mul(uint64_t a, uint64_t b) {
    uint64_t x = (a & 0xffffULL) * (b & 0xffffULL);
    return x > 100000ULL ? 100000ULL : x;
}

__attribute__((noinline, used))
uint64_t parity(uint64_t a) {
    uint64_t p = 0;
    while (a) {
        p ^= a & 1ULL;
        a >>= 1;
    }
    return p;
}

__attribute__((noinline, used))
uint64_t gcd(uint64_t a, uint64_t b) {
    while (b) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

__attribute__((noinline, used))
uint64_t fnv1a(uint64_t a) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 8; i++) {
        h ^= (a >> (8 * i)) & 0xffULL;
        h *= 0x100000001b3ULL;
    }
    return h;
}

__attribute__((noinline, used))
uint64_t branchy(uint64_t a, uint64_t b) {
    if (a < b) {
        return b - a;
    }
    if (a == b) {
        return 7ULL;
    }
    return (a ^ b) & 0xffULL;
}

__attribute__((noinline, used))
uint64_t collatz(uint64_t a) {
    uint64_t n = (a & 0xffffULL) + 1ULL;
    uint64_t s = 0;
    while (n != 1ULL && s < 64ULL) {
        n = (n & 1ULL) ? (3ULL * n + 1ULL) : (n / 2ULL);
        s++;
    }
    return s;
}

__attribute__((noinline, used))
uint64_t const_table(uint64_t a) {
    uint64_t lo = verify_const_table[a & 15ULL];
    uint64_t hi = verify_const_table[(a >> 4) & 15ULL];
    return (lo ^ hi) + a;
}

volatile uint64_t verify_sink;

void _start(void) {
    uint64_t acc = 0;
    acc ^= add_xor(10ULL, 20ULL);
    acc ^= rotl13(acc);
    acc ^= sat_mul(300ULL, 400ULL);
    acc ^= parity(acc);
    acc ^= gcd(48ULL, 18ULL);
    acc ^= fnv1a(acc);
    acc ^= branchy(acc, 42ULL);
    acc ^= collatz(acc);
    acc ^= const_table(acc);
    verify_sink = acc;
    for (;;) {
        __asm__ volatile("");
    }
}
