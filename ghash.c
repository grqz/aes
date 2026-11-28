#include <stdint.h>
#include <stdlib.h>
#include <assert.h>
#include <stdalign.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
typedef void *p;

extern u64 aes_ghash(p subkey, p data, u64 dataLen);
extern u64 aes_ghash_s2(p subkey, p data, u64 dataLen);
extern void aes_ghash_rf_vy_s2(p subkey, p data, u64 dataLen);
#ifdef BRUTE
extern void asdf_aes_ghashbrutes2(p subkey, p outd);

void report_bruteprogress(p subkey, unsigned char *outd) {
    printf("inc128: ");
    for (int i = 0; i < 16; ++i)
        printf("%02hhx%c", outd[i], " \n"[i==15]);
}

unsigned char *brutes2(unsigned char c) {
    alignas(32) static unsigned char outd[32] = {
        // nonce
        0, 0, 0, 0, 0, 0, 0, 0,
        //0, 0, 0, 0, 0x5b, 0xc7, 0xf3, 0x8a,
        0, 0, 0, 0, 0, 0, 0, 0,
        // 8 zeros
        0, 0, 0, 0, 0, 0, 0, 0,
        // 16 B
        0, 0, 0, 0, 0, 0, 0, 0x80,
    };
    alignas(16) unsigned char s[16] = {
        0x24, 0xf2, 0x1d, 0xde, 0xcf, 0xa0, 0xa6, 0x36,
        0xb6, 0x11, 0x67, 0xa7, 0x07, 0x4f, 0x5a, 0xfb,
    };
    outd[7] = c;
#if 0
    alignas(32) unsigned char d[sizeof outd];
    memcpy(d, outd, sizeof outd);
    u64 ctr = 0;
    while (++ctr) {
        u64 ret;
        u64 p = 15;
        ret = aes_ghash_s2(s, d, 2);
        if (ret != 2) return puts("ret not 2"), NULL;
        if (d[15] == 0xff
            && d[14] == 0xff
            && d[13] == 0xff
            && d[12] == 0xff)
            return outd;
        while (!++outd[p])
            if (!p--)
                return puts("exhausted search space"), NULL;
        if ((ctr & 0xffffff) == 0) {
            printf("inc128: ");
            for (int i = 0; i < 16; ++i)
                printf("%02hhx%c", outd[i], " \n"[i==15]);
        }
        memcpy(d, outd, 16);
    }
    return outd;
#else
    asdf_aes_ghashbrutes2(s, outd);
#endif
    return outd;
    // -1:
    // 00 00 00 00 00 00 00 00 00 00 00 00 5b c7 f3 8a
    // -2:
    // 5e 39 6d 17 00 00 00 03 00 00 00 00 00 00 00 00
}
#endif

int main(int argc, char **argv) {
    alignas(16) unsigned char s[16] = {
        0xac, 0xbe, 0xf2, 0x05,
        0x79, 0xb4, 0xb8, 0xeb,
        0xce, 0x88, 0x9b, 0xac,
        0x87, 0x32, 0xda, 0xd7
    };
    static const unsigned char constd[] = {
        0xfe, 0xed, 0xfa, 0xce,
        0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce,
        0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x5a, 0x8d, 0xef, 0x2f,
        0x0c, 0x9e, 0x53, 0xf1,
        0xf7, 0x5d, 0x78, 0x53,
        0x65, 0x9e, 0x2a, 0x20,
        0xee, 0xb2, 0xb2, 0x2a,
        0xaf, 0xde, 0x64, 0x19,
        0xa0, 0x58, 0xab, 0x4f,
        0x6f, 0x74, 0x6b, 0xf4,
        0x0f, 0xc0, 0xc3, 0xb7,
        0x80, 0xf2, 0x44, 0x45,
        0x2d, 0xa3, 0xeb, 0xf1,
        0xc5, 0xd8, 0x2c, 0xde,
        0xa2, 0x41, 0x89, 0x97,
        0x20, 0x0e, 0xf8, 0x2e,
        0x44, 0xae, 0x7e, 0x3f,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xa0,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0xe0
    };
    alignas(32) unsigned char d[sizeof constd];
    memcpy(d, constd, sizeof constd);
    unsigned char expected[16] = {
        0xd5, 0xff, 0xcf, 0x6f, 0xc5, 0xac, 0x4d, 0x69, 0x72, 0x21, 0x87, 0x42, 0x1a, 0x7f, 0x17, 0x0b
    };
    unsigned char expected_trun[16] = {
        0xcc, 0x9a, 0xe9, 0x17, 0x57, 0x29, 0xa6, 0x49, 0x93, 0x6e, 0x89, 0x0b, 0xd9, 0x71, 0xa8, 0xbf
    };
    u64 ret = aes_ghash(s, d, 7);
    for (int i = 0; i < 16; ++i)
        printf("%02hhx%c", d[i], " \n"[i==15]);
    for (int i = 0; i < 16; ++i) {
        if (d[i] != expected[i])
            printf("\n%x got %x, exp %x\n", i, d[i], expected[i]);
        assert(d[i] == expected[i]);
    }
    assert(ret == (sizeof(d)>>4));
    memcpy(d, constd, sizeof constd);
    ret = aes_ghash_s2(s, d, 6);
    for (int i = 0; i < 16; ++i)
        printf("%02hhx%c", d[i], " \n"[i==15]);
    for (int i = 0; i < 16; ++i) {
        if (d[i] != expected_trun[i])
            printf("\n/%x got %x, exp %x\n", i, d[i], expected_trun[i]);
        assert(d[i] == expected_trun[i]);
    }
    assert(ret == 6);

    memcpy(d, constd, sizeof constd);
    aes_ghash_rf_vy_s2(s, d, 7);
    for (int i = 0; i < 16; ++i)
        printf("%02hhx%c", d[i], " \n"[i==15]);
    for (int i = 0; i < 16; ++i) {
        if (d[i] != expected[i])
            printf("\n/%x got %x, exp %x\n", i, d[i], expected[i]);
        assert(d[i] == expected[i]);
    }

#ifdef BRUTE
    unsigned char *result = brutes2(argc - 1);
    if (!result)
        return EXIT_FAILURE;
    for (int i = 0; i < 16; ++i)
        printf("%02hhx%c", result[i], " \n"[i==15]);
#endif
}
