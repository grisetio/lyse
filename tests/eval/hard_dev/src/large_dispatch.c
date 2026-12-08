/* hard-large-dispatch (tests/eval/suites/hard-dev.toml): one large function, a
 * 16-opcode register machine. Each 4-bit nibble of `prog` is an opcode, the next
 * nibble its operand; opcode 0xf may jump back. Every branch depends on the low
 * 40 bits of the inputs, so bounded-input equivalence checking covers it.
 * Its decompiled output runs past one page, which tests paging and long
 * reconstructions. Clean-room source for the public hard-dev mirror.
 * License: MIT OR Apache-2.0. */
uint64_t vm_dispatch(uint64_t prog, uint64_t input) {
    uint64_t r0 = input;
    uint64_t r1 = input ^ 0x5bd1e995ULL;
    uint64_t r2 = prog * 0x9e3779b97f4a7c15ULL;
    uint64_t r3 = 0x6a09e667f3bcc909ULL;
    uint64_t acc = 0;
    uint32_t flags = 0;
    uint32_t pc = 0;
    uint32_t steps = 0;

    while (pc < 16 && steps < 40) {
        uint32_t op = (uint32_t)(prog >> (4 * pc)) & 0xfu;
        uint32_t arg = (uint32_t)(prog >> ((4 * pc + 4) & 63)) & 0xfu;
        uint32_t next = pc + 1;
        steps++;

        switch (op) {
        case 0x0:
            /* add with carry into flags */
            acc += r0;
            if (acc < r0) {
                flags |= 1u;
            } else {
                flags &= ~1u;
            }
            r0 = r0 + arg + (flags & 1u);
            break;

        case 0x1:
            /* xor-rotate r1 by the operand */
            r1 ^= r0;
            if (arg != 0) {
                r1 = (r1 << arg) | (r1 >> (64 - arg));
            } else {
                r1 = ~r1;
            }
            acc ^= r1;
            break;

        case 0x2:
            /* multiply-fold */
            r2 = r2 * 0xbf58476d1ce4e5b9ULL + r1;
            r2 ^= r2 >> 29;
            if (r2 & 0x10u) {
                acc += r2 >> 7;
            } else {
                acc -= r2 << 3;
            }
            break;

        case 0x3:
            /* conditional swap of r0 and r3 */
            if ((r0 ^ r3) & 0x100u) {
                uint64_t t = r0;
                r0 = r3;
                r3 = t;
                flags ^= 2u;
            } else {
                r3 += r0 | 1u;
            }
            acc = acc * 3u + r3;
            break;

        case 0x4:
            /* bounded division */
            {
                uint64_t d = (r1 & 0xffffu) | 1u;
                uint64_t q = r0 / d;
                uint64_t m = r0 % d;
                r0 = q ^ (m << 17);
                acc += m;
            }
            break;

        case 0x5:
            /* bit count loop */
            {
                uint64_t x = r2 & 0xffffffffu;
                uint32_t n = 0;
                while (x != 0) {
                    x &= x - 1;
                    n++;
                }
                r1 += n * 0x10001u;
                if (n > 16) {
                    flags |= 4u;
                } else {
                    flags &= ~4u;
                }
            }
            break;

        case 0x6:
            /* nibble shuffle of acc */
            {
                uint64_t out = 0;
                for (uint32_t k = 0; k < 16; k++) {
                    uint64_t nib = (acc >> (4 * k)) & 0xfu;
                    out |= nib << (4 * ((k * 7u + arg) & 15u));
                }
                acc = out;
            }
            break;

        case 0x7:
            /* compare and set */
            if (r0 > r1) {
                r3 ^= r0 - r1;
                flags |= 8u;
            } else if (r0 == r1) {
                r3 += 0x9e37u;
            } else {
                r3 ^= r1 - r0;
                flags &= ~8u;
            }
            break;

        case 0x8:
            /* load an immediate from the operand */
            r0 = (r0 & ~0xffULL) | (arg * 0x11u);
            r1 += (uint64_t)arg << 32;
            acc ^= r0 * 0x2545f4914f6cdd1dULL;
            break;

        case 0x9:
            /* saturating add */
            {
                uint64_t s = r2 + r3;
                if (s < r2) {
                    s = ~0ULL;
                    flags |= 16u;
                }
                r2 = s >> 1;
            }
            acc += r2 & 0xffffu;
            break;

        case 0xa:
            /* gray code and parity */
            {
                uint64_t g = r1 ^ (r1 >> 1);
                uint64_t p = g;
                p ^= p >> 32;
                p ^= p >> 16;
                p ^= p >> 8;
                p ^= p >> 4;
                p ^= p >> 2;
                p ^= p >> 1;
                if (p & 1u) {
                    r1 = g;
                } else {
                    r1 = g + arg;
                }
                acc += p & 1u;
            }
            break;

        case 0xb:
            /* mask by flags */
            switch (flags & 3u) {
            case 0:
                r0 &= 0xffffffffffULL;
                break;
            case 1:
                r0 |= 0x8000000000ULL;
                break;
            case 2:
                r0 ^= 0x5555555555ULL;
                break;
            default:
                r0 = ~r0 & 0xffffffffffULL;
                break;
            }
            acc ^= r0 >> 3;
            break;

        case 0xc:
            /* byte reverse of r3 */
            {
                uint64_t v = r3;
                uint64_t rev = 0;
                for (uint32_t k = 0; k < 8; k++) {
                    rev = (rev << 8) | (v & 0xffu);
                    v >>= 8;
                }
                r3 = rev ^ acc;
            }
            break;

        case 0xd:
            /* step a 32-bit LCG a few times */
            {
                uint32_t x = (uint32_t)(r2 ^ acc);
                for (uint32_t k = 0; k <= (arg & 3u); k++) {
                    x = x * 1664525u + 1013904223u;
                }
                r2 = (r2 & 0xffffffff00000000ULL) | x;
                if (x & 0x80000000u) {
                    acc += x;
                } else {
                    acc ^= (uint64_t)x << 16;
                }
            }
            break;

        case 0xe:
            /* skip the operand nibble when a flag is set */
            if (flags & 1u) {
                next = pc + 2;
            }
            r1 = r1 * 5u + r0;
            acc = (acc << 1) | (acc >> 63);
            break;

        default:
            /* 0xf: jump back while the step budget lasts */
            if ((acc & 0x3u) != 0 && pc >= 2) {
                next = (pc - 1u - (arg & 1u)) & 15u;
                flags ^= 32u;
            } else {
                r0 ^= acc;
            }
            break;
        }

        if (steps & 1u) {
            r0 ^= r2 >> 11;
        } else {
            r1 += r3 >> 13;
        }
        pc = next;
    }

    {
        uint64_t h = acc ^ r0 ^ (r1 << 1) ^ (r2 << 2) ^ (r3 << 3);
        h ^= (uint64_t)flags << 40;
        h ^= (uint64_t)steps << 48;
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdULL;
        h ^= h >> 33;
        h *= 0xc4ceb9fe1a85ec53ULL;
        h ^= h >> 33;
        return h;
    }
}
