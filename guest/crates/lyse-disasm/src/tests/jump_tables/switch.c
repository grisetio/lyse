/* Switch shapes that compilers lower to jump tables. Cases call distinct functions so that no
   case folds into a lookup table. */
__attribute__((noinline)) int f0(int v) { return v * 3 + 1; }
__attribute__((noinline)) int f1(int v) { return v ^ 0x55; }
__attribute__((noinline)) int f2(int v) { return v - 7; }
__attribute__((noinline)) int f3(int v) { return v << 2; }
__attribute__((noinline)) int f4(int v) { return v / 3; }
__attribute__((noinline)) int f5(int v) { return v % 11; }
__attribute__((noinline)) int f6(int v) { return ~v; }
__attribute__((noinline)) int f7(int v) { return v * v; }

int sw_dense(int x, int y) {
    int r = 0;
    switch (x) {
    case 0: r = f0(y) + 1; break;
    case 1: r = f1(y) + 2; break;
    case 2: r = f2(y) + 3; break;
    case 3: r = f3(y) + 4; break;
    case 4: r = f4(y) + 5; break;
    case 5: r = f5(y) + 6; break;
    case 6: r = f6(y) + 7; break;
    case 7: r = f7(y) + 8; break;
    default: r = -1; break;
    }
    return r * 2;
}

int sw_biased(int x, int y) {
    int r = 0;
    switch (x) {
    case 100: r = f7(y) - 1; break;
    case 101: r = f6(y) - 2; break;
    case 102: r = f5(y) - 3; break;
    case 103: r = f4(y) - 4; break;
    case 104: r = f3(y) - 5; break;
    case 105: r = f2(y) - 6; break;
    case 107: r = f1(y) - 7; break;
    case 109: r = f0(y) - 8; break;
    default: r = 9; break;
    }
    return r + y;
}

int sw_wide(unsigned x, int y) {
    int r;
    switch (x) {
    case 0: r = f0(y); break;
    case 3: r = f1(y); break;
    case 7: r = f2(y); break;
    case 12: r = f3(y); break;
    case 18: r = f4(y); break;
    case 25: r = f5(y); break;
    case 33: r = f6(y); break;
    case 42: r = f7(y); break;
    case 43: r = f0(y) + f1(y); break;
    case 44: r = f2(y) + f3(y); break;
    case 45: r = f4(y) + f5(y); break;
    case 46: r = f6(y) + f7(y); break;
    default: r = 0; break;
    }
    return r - 1;
}

int sw_big(int x, int y) {
    int r = y;
    switch (x) {
#define C(n) case n: r = f##n##_wrap(y); break;
    case 0: r = f0(y) * 2; break;   case 1: r = f1(y) * 3; break;
    case 2: r = f2(y) * 4; break;   case 3: r = f3(y) * 5; break;
    case 4: r = f4(y) * 6; break;   case 5: r = f5(y) * 7; break;
    case 6: r = f6(y) * 8; break;   case 7: r = f7(y) * 9; break;
    case 8: r = f0(y) + 2; break;   case 9: r = f1(y) + 3; break;
    case 10: r = f2(y) + 4; break;  case 11: r = f3(y) + 5; break;
    case 12: r = f4(y) + 6; break;  case 13: r = f5(y) + 7; break;
    case 14: r = f6(y) + 8; break;  case 15: r = f7(y) + 9; break;
    case 16: r = f0(y) - 2; break;  case 17: r = f1(y) - 3; break;
    case 18: r = f2(y) - 4; break;  case 19: r = f3(y) - 5; break;
    case 20: r = f4(y) - 6; break;  case 21: r = f5(y) - 7; break;
    case 22: r = f6(y) - 8; break;  case 23: r = f7(y) - 9; break;
    case 24: r = f0(f1(y)); break;  case 25: r = f2(f3(y)); break;
    case 26: r = f4(f5(y)); break;  case 27: r = f6(f7(y)); break;
    case 28: r = f1(f0(y)); break;  case 29: r = f3(f2(y)); break;
    case 30: r = f5(f4(y)); break;  case 31: r = f7(f6(y)); break;
    case 32: r = f0(y) ^ 1; break;  case 33: r = f1(y) ^ 2; break;
    case 34: r = f2(y) ^ 3; break;  case 35: r = f3(y) ^ 4; break;
    case 36: r = f4(y) ^ 5; break;  case 37: r = f5(y) ^ 6; break;
    case 38: r = f6(y) ^ 7; break;  case 39: r = f7(y) ^ 8; break;
    default: break;
    }
    return r;
}

int sw_char(const char *s) {
    int n = 0;
    for (; *s; s++) {
        switch (*s) {
        case 'a': n += f0(n); break;
        case 'b': n += f1(n); break;
        case 'c': n += f2(n); break;
        case 'd': n += f3(n); break;
        case 'e': n += f4(n); break;
        case 'f': n += f5(n); break;
        case 'g': n += f6(n); break;
        case 'h': n += f7(n); break;
        default: n++; break;
        }
    }
    return n;
}

void _start(void) {}
