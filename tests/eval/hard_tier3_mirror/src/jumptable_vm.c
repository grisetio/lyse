/* mirror-jumptable-vm (tests/eval/suites/hard-tier3-mirror.toml).
 * A bytecode dispatcher: 16 4-bit opcodes from `prog`, each dispatched through a dense
 * 16-case switch over three registers. Built without -fno-jump-tables, so the switch
 * compiles to an indirect jump through a .rodata jump table. Clean-room source for the
 * public Tier-3 mirror. License: MIT OR Apache-2.0. */
uint64_t jt_vm(uint64_t prog, uint64_t input) {
    uint64_t a = input;
    uint64_t b = input ^ 0xa5a5a5a5a5a5a5a5ULL;
    uint64_t c = 0x0123456789abcdefULL;
    for (uint32_t pc = 0; pc < 16; pc++) {
        uint32_t op = (uint32_t)(prog >> (4 * pc)) & 0xfu;
        switch (op) {
        case 0x0:
            a += b;
            break;
        case 0x1:
            a ^= b >> 3;
            break;
        case 0x2:
            b = (b << 13) | (b >> 51);
            break;
        case 0x3:
            a *= 0x9e3779b97f4a7c15ULL;
            break;
        case 0x4:
            c += a ^ pc;
            break;
        case 0x5:
            b -= c;
            break;
        case 0x6:
            a = (a >> 1) ^ ((0 - (a & 1u)) & 0xd800000000000000ULL);
            break;
        case 0x7:
            c ^= c << 7;
            break;
        case 0x8:
            a = (a & 0xffffffffULL) * (b & 0xffffULL);
            break;
        case 0x9:
            b ^= a + 0x632be59bd9b4e019ULL;
            break;
        case 0xa:
            c = (c >> 9) | (c << 55);
            break;
        case 0xb:
            if (a > b) {
                a -= b;
            } else {
                b -= a;
            }
            break;
        case 0xc:
            a += c * 3u;
            break;
        case 0xd:
            b = b * 5u + pc;
            break;
        case 0xe:
            c ^= (a >> 17) ^ (b << 9);
            break;
        default:
            a ^= c;
            b ^= c >> 1;
            break;
        }
    }
    return a ^ (b * 0xff51afd7ed558ccdULL) ^ (c >> 29);
}
