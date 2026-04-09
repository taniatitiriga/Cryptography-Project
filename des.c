/*
 * DES — FIPS 46-3
 * Usage: ./des -e|-d -k <16-hex-key> [-o <outfile>] <infile>
 * Key: 16 hex chars (64-bit, 56 effective). Default output: "out"
 * Operates in CBC mode with PKCS#7 padding.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ── Permutation tables (FIPS 46-3 appendix) ── */

/* Initial Permutation */
static const int IP[64] = {
    58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
    57,49,41,33,25,17, 9,1, 59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7
};

/* Final Permutation (IP inverse) */
static const int FP[64] = {
    40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26, 33,1,41, 9,49,17,57,25
};

/* Expansion (E): R 32-bit → 48-bit */
static const int E[48] = {
    32,1,2,3,4,5,   4,5,6,7,8,9,   8,9,10,11,12,13,
    12,13,14,15,16,17, 16,17,18,19,20,21, 20,21,22,23,24,25,
    24,25,26,27,28,29, 28,29,30,31,32,1
};

/* P-box permutation (post S-box, 32-bit) */
static const int P[32] = {
    16,7,20,21,29,12,28,17, 1,15,23,26, 5,18,31,10,
     2,8,24,14,32,27, 3, 9,19,13,30, 6,22,11, 4,25
};

/* PC-1: 64-bit key → 56 bits */
static const int PC1[56] = {
    57,49,41,33,25,17, 9,  1,58,50,42,34,26,18,
    10, 2,59,51,43,35,27, 19,11, 3,60,52,44,36,
    63,55,47,39,31,23,15,  7,62,54,46,38,30,22,
    14, 6,61,53,45,37,29, 21,13, 5,28,20,12, 4
};

/* PC-2: 56 bits → 48-bit subkey */
static const int PC2[48] = {
    14,17,11,24, 1, 5,  3,28,15, 6,21,10,
    23,19,12, 4,26, 8, 16, 7,27,20,13, 2,
    41,52,31,37,47,55, 30,40,51,45,33,48,
    44,49,39,56,34,53, 46,42,50,36,29,32
};

/* Left-shift schedule per round */
static const int shifts[16] = {
    1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1
};

/* S-boxes (S1–S8): each 4×16, indexed by 6-bit input */
static const uint8_t S[8][64] = {
  { /* S1 */
    14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,
     0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
     4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,
    15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13
  },
  { /* S2 */
    15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,
     3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
     0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,
    13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9
  },
  { /* S3 */
    10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,
    13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
    13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,
     1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12
  },
  { /* S4 */
     7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,
    13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
    10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,
     3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14
  },
  { /* S5 */
     2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,
    14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
     4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,
    11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3
  },
  { /* S6 */
    12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,
    10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
     9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,
     4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13
  },
  { /* S7 */
     4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,
    13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
     1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,
     6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12
  },
  { /* S8 */
    13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,
     1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
     7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,
     2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11
  }
};

/* ── Bit helpers ── */

/* Get bit i (1-indexed) from 64-bit block */
static int getbit64(uint64_t blk, int i) {
    return (blk >> (64 - i)) & 1;
}

/* Apply a permutation table to a 64-bit input */
static uint64_t perm64(uint64_t in, const int *tbl, int n) {
    uint64_t out = 0;
    for (int i = 0; i < n; i++) {
        if (getbit64(in, tbl[i]))
            out |= (uint64_t)1 << (n - 1 - i);
    }
    return out;
}

/* Get bit i (1-indexed) from a 32-bit half */
static int getbit32(uint32_t blk, int i) {
    return (blk >> (32 - i)) & 1;
}

/* Apply a permutation to a 32-bit input */
static uint32_t perm32(uint32_t in, const int *tbl, int n) {
    uint32_t out = 0;
    for (int i = 0; i < n; i++) {
        if (getbit32(in, tbl[i]))
            out |= (uint32_t)1 << (n - 1 - i);
    }
    return out;
}

/* Circular left-shift of a 28-bit value */
static uint32_t rot28(uint32_t x, int n) {
    x &= 0x0fffffff;
    return ((x << n) | (x >> (28 - n))) & 0x0fffffff;
}

/* ── Key schedule: compute 16 subkeys (48-bit each) ── */
static void gen_subkeys(uint64_t key64, uint64_t sk[16]) {
    /* Apply PC-1 to get 56 key bits */
    uint64_t key56 = perm64(key64, PC1, 56);
    uint32_t C = (uint32_t)(key56 >> 28) & 0x0fffffff;
    uint32_t D = (uint32_t)(key56)       & 0x0fffffff;

    for (int i = 0; i < 16; i++) {
        C = rot28(C, shifts[i]);
        D = rot28(D, shifts[i]);
        uint64_t cd = ((uint64_t)C << 28) | D;
        sk[i] = perm64(cd, PC2, 48);
    }
}

/* ── Feistel f-function ── */
static uint32_t f_func(uint32_t R, uint64_t sk) {
    /* Expand R to 48 bits */
    uint64_t er = 0;
    for (int i = 0; i < 48; i++) {
        if (getbit32(R, E[i]))
            er |= (uint64_t)1 << (47 - i);
    }

    /* XOR with subkey */
    er ^= sk;

    /* S-box substitution: 8 × 6-bit → 8 × 4-bit */
    uint32_t sout = 0;
    for (int s = 0; s < 8; s++) {
        int bits6 = (int)((er >> (42 - 6*s)) & 0x3f);
        int row = ((bits6 >> 5) & 1)*2 + (bits6 & 1);
        int col = (bits6 >> 1) & 0xf;
        int val = S[s][row*16 + col];
        sout = (sout << 4) | val;
    }

    /* Apply P-box */
    return perm32(sout, P, 32);
}

/* ── Single 64-bit block cipher ── */
static uint64_t des_block(uint64_t blk, uint64_t sk[16], int enc) {
    /* Initial permutation */
    blk = perm64(blk, IP, 64);
    uint32_t L = (uint32_t)(blk >> 32);
    uint32_t R = (uint32_t)(blk);

    /* 16 Feistel rounds */
    for (int i = 0; i < 16; i++) {
        int ki = enc ? i : 15 - i;   /* reverse subkeys for decryption */
        uint32_t tmp = R;
        R = L ^ f_func(R, sk[ki]);
        L = tmp;
    }

    /* Swap halves & apply final permutation */
    uint64_t pre = ((uint64_t)R << 32) | L;
    return perm64(pre, FP, 64);
}

/* ── Byte ↔ 64-bit conversions ── */
static uint64_t bytes_to_u64(const uint8_t *b) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | b[i];
    return v;
}

static void u64_to_bytes(uint64_t v, uint8_t *b) {
    for (int i = 7; i >= 0; i--) { b[i] = v & 0xff; v >>= 8; }
}

/* ── CBC mode ── */
static void cbc_enc(FILE *in, FILE *out, uint64_t sk[16]) {
    uint8_t buf[8], iv[8] = {0};
    size_t n;

    while ((n = fread(buf, 1, 8, in)) > 0) {
        if (n < 8) {
            uint8_t pad = (uint8_t)(8 - n);
            memset(buf + n, pad, pad);
        }
        for (int i = 0; i < 8; i++) buf[i] ^= iv[i];
        uint64_t enc = des_block(bytes_to_u64(buf), sk, 1);
        u64_to_bytes(enc, buf);
        fwrite(buf, 1, 8, out);
        memcpy(iv, buf, 8);
    }
}

static void cbc_dec(FILE *in, FILE *out, uint64_t sk[16]) {
    uint8_t buf[8], iv[8] = {0}, prev[8];
    size_t n;
    int has_prev = 0;

    while ((n = fread(buf, 1, 8, in)) == 8) {
        uint8_t next_iv[8];
        memcpy(next_iv, buf, 8);
        uint64_t dec = des_block(bytes_to_u64(buf), sk, 0);
        u64_to_bytes(dec, buf);
        for (int i = 0; i < 8; i++) buf[i] ^= iv[i];
        memcpy(iv, next_iv, 8);
        if (has_prev) fwrite(prev, 1, 8, out);
        memcpy(prev, buf, 8);
        has_prev = 1;
    }

    /* Strip PKCS#7 padding */
    if (has_prev) {
        uint8_t pad = prev[7];
        if (pad < 1 || pad > 8) pad = 0;
        fwrite(prev, 1, 8 - pad, out);
    }
}

/* ── Helpers ── */
static uint64_t parse_key(const char *hex) {
    uint64_t k = 0;
    for (int i = 0; i < 16; i++) {
        unsigned int v;
        sscanf(hex + i, "%01x", &v);
        k = (k << 4) | v;
    }
    return k;
}

static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s -e|-d -k <16-hex-key> [-o outfile] <infile>\n", prog);
    exit(1);
}

int main(int argc, char *argv[]) {
    int mode = 0;
    const char *keystr = NULL, *outpath = "out", *inpath = NULL;

    /* Parse CLI arguments */
    for (int i = 1; i < argc; i++) {
        if      (!strcmp(argv[i],"-e"))        mode = 1;
        else if (!strcmp(argv[i],"-d"))        mode = 2;
        else if (!strcmp(argv[i],"-k") && i+1<argc) keystr = argv[++i];
        else if (!strcmp(argv[i],"-o") && i+1<argc) outpath = argv[++i];
        else                                   inpath = argv[i];
    }

    if (!mode || !keystr || !inpath || strlen(keystr) != 16) usage(argv[0]);

    uint64_t key64 = parse_key(keystr);
    uint64_t sk[16];
    gen_subkeys(key64, sk);

    FILE *fin  = fopen(inpath, "rb");
    FILE *fout = fopen(outpath, "wb");
    if (!fin)  { perror(inpath);  return 1; }
    if (!fout) { perror(outpath); return 1; }

    if (mode == 1) cbc_enc(fin, fout, sk);
    else           cbc_dec(fin, fout, sk);

    fclose(fin); fclose(fout);
    printf("Done. Output: %s\n", outpath);
    return 0;
}
