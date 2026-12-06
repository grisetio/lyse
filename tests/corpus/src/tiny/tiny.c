// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal end-to-end test corpus fixture for lyse.
// Exercises direct calls, indirect function-pointer calls, a dense switch jump
// table, string literals, and initialized/uninitialized globals across ELF,
// Mach-O (x86_64, arm64, arm64e), and freestanding PE x86_64.

typedef __UINT64_TYPE__ u64;
typedef __UINT32_TYPE__ u32;
typedef __UINT8_TYPE__ u8;
typedef __SIZE_TYPE__ usize;

volatile u64 tiny_state = 0x123456789abcdef0ULL;
u64 tiny_ring[16];

static const char tiny_banner[] = "lyse-tiny-fixture-v1";
static const char *const tiny_labels[4] = {
    "alpha-route",
    "beta-route",
    "gamma-route",
    "delta-route",
};

typedef u64 (*tiny_op_fn)(u64, u64);

__attribute__((noinline))
usize tiny_strlen(const char *s) {
    usize n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

__attribute__((noinline))
u64 tiny_fnv1a(const char *s, u64 seed) {
    u64 h = 0xcbf29ce484222325ULL ^ seed;
    while (*s != '\0') {
        h ^= (u64)(u8)(*s++);
        h *= 0x100000001b3ULL;
    }
    return h;
}

__attribute__((noinline))
u64 tiny_op_add(u64 a, u64 b) {
    return (a + b) ^ 0x55aa55aaULL;
}

__attribute__((noinline))
u64 tiny_op_xor(u64 a, u64 b) {
    return ((a << 7) | (a >> 57)) ^ (b + 0x9e3779b97f4a7c15ULL);
}

__attribute__((noinline))
u64 tiny_op_mul(u64 a, u64 b) {
    return (a * 0xbf58476d1ce4e5b9ULL) + (b ^ 0x94d049bb133111ebULL);
}

__attribute__((noinline))
u64 tiny_op_mix(u64 a, u64 b) {
    u64 v = a ^ b;
    v ^= v >> 30;
    v *= 0xbf58476d1ce4e5b9ULL;
    v ^= v >> 27;
    return v;
}

static tiny_op_fn const tiny_ops[4] = {
    tiny_op_add,
    tiny_op_xor,
    tiny_op_mul,
    tiny_op_mix,
};

__attribute__((noinline))
u64 tiny_dispatch(u32 sel, u64 a, u64 b) {
    tiny_op_fn fn = tiny_ops[sel & 3U];
    return fn(a, b);
}

__attribute__((noinline))
u64 tiny_switch(u32 cmd, u64 x) {
    u64 acc = x;
    switch (cmd) {
    case 0:
        acc = tiny_fnv1a(tiny_banner, x);
        tiny_ring[0] = acc;
        break;
    case 1:
        acc = tiny_dispatch(0, x, tiny_state);
        tiny_ring[1] = acc ^ 0x11ULL;
        break;
    case 2:
        acc = tiny_dispatch(1, x + 3ULL, tiny_ring[0]);
        tiny_ring[2] = acc;
        break;
    case 3:
        acc = tiny_fnv1a(tiny_labels[0], x);
        tiny_state ^= acc;
        break;
    case 4:
        acc = tiny_fnv1a(tiny_labels[1], x + 7ULL);
        tiny_ring[4] = acc + tiny_strlen(tiny_banner);
        break;
    case 5:
        acc = tiny_dispatch(2, x, tiny_ring[1] + 19ULL);
        tiny_ring[5] = acc;
        break;
    case 6:
        acc = tiny_fnv1a(tiny_labels[2], x ^ 0xffULL);
        tiny_state += acc;
        break;
    case 7:
        acc = tiny_dispatch(3, x, tiny_ring[2] ^ 0x77ULL);
        tiny_ring[7] = acc;
        break;
    case 8:
        acc = tiny_fnv1a(tiny_labels[3], x * 3ULL);
        tiny_ring[8] = acc ^ tiny_state;
        break;
    case 9:
        acc = tiny_dispatch(0, tiny_ring[4], x) + tiny_strlen(tiny_labels[1]);
        tiny_ring[9] = acc;
        break;
    case 10:
        acc = tiny_dispatch(1, tiny_ring[5], x ^ tiny_state);
        tiny_ring[10] = acc;
        break;
    case 11:
        acc = tiny_dispatch(2, tiny_ring[7], tiny_ring[8]) + x;
        tiny_ring[11] = acc;
        break;
    default:
        acc = tiny_dispatch(3, x, tiny_strlen(tiny_labels[cmd & 3U]));
        tiny_ring[15] = acc;
        break;
    }
    return acc;
}

__attribute__((noinline))
u64 tiny_run(u64 seed) {
    u64 acc = tiny_fnv1a(tiny_banner, seed);
    for (u32 i = 0; i < 12U; i++) {
        acc ^= tiny_switch(i, acc + i);
    }
    acc += tiny_dispatch((u32)(acc & 3U), acc, tiny_state);
    tiny_state = acc;
    return acc;
}

#if defined(__APPLE__)
int main(int argc, char **argv) {
    u64 seed = (u64)(argc > 0 ? argc : 1);
    if (argc > 1 && argv[1] != (char *)0) {
        seed ^= tiny_fnv1a(argv[1], seed);
    }
    u64 out = tiny_run(seed);
    return (int)(out & 0x7fULL);
}
#else
int start(void) {
    u64 out = tiny_run(tiny_state);
    return (int)(out & 0x7fULL);
}

#if defined(__ELF__)
void _start(void) {
    volatile int rc = start();
    (void)rc;
    for (;;) {
        __asm__ volatile("");
    }
}
#endif
#endif
