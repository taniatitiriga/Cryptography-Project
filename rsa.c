/*
 * RSA — textbook implementation (educational)
 * Usage: ./rsa -e|-d -k <e,n> or <d,n> [-o <outfile>] <infile>
 * Key format for encryption: "e,n"  (e.g. "65537,3233")
 * Key format for decryption: "d,n"  (e.g. "2753,3233")
 * Operates byte-by-byte. Suitable for small keys (demo/educational).
 *
 * Key generation helper: run with --keygen <p> <q>
 *   e.g. ./rsa --keygen 61 53   →  prints e, d, n
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef unsigned long long ull;

/* ── Math helpers ── */

/* Fast modular exponentiation: base^exp mod m */
static ull mod_exp(ull base, ull exp, ull m) {
    ull res = 1;
    base %= m;
    while (exp > 0) {
        if (exp & 1) res = res * base % m;
        base = base * base % m;
        exp >>= 1;
    }
    return res;
}

/* Extended Euclidean: returns gcd; sets *x, *y s.t. a*x + b*y = gcd */
static long long ext_gcd(long long a, long long b, long long *x, long long *y) {
    if (b == 0) { *x = 1; *y = 0; return a; }
    long long x1, y1;
    long long g = ext_gcd(b, a % b, &x1, &y1);
    *x = y1;
    *y = x1 - (a / b) * y1;
    return g;
}

/* Modular inverse of a mod m (a and m must be coprime) */
static ull mod_inv(ull a, ull m) {
    long long x, y;
    ext_gcd((long long)a, (long long)m, &x, &y);
    return (ull)((x % (long long)m + (long long)m) % (long long)m);
}

/* ── Key generation ── */
static void keygen(ull p, ull q) {
    ull n   = p * q;
    ull phi = (p - 1) * (q - 1);
    ull e   = 65537;

    /* Fall back to smaller e if gcd(e,phi) != 1 */
    if (phi % e == 0) {
        e = 3;
        while (phi % e == 0) e += 2;
    }

    ull d = mod_inv(e, phi);
    printf("n   = %llu\n", n);
    printf("e   = %llu  (public exponent)\n", e);
    printf("d   = %llu  (private exponent)\n", d);
    printf("\nEncryption key: %llu,%llu\n", e, n);
    printf("Decryption key: %llu,%llu\n", d, n);
}

/* ── Parse key string "exp,mod" ── */
static void parse_key(const char *str, ull *exp, ull *mod) {
    sscanf(str, "%llu,%llu", exp, mod);
}

/* ── File encryption / decryption ── */

/*
 * Each plaintext byte is encrypted as a separate "message" M:
 *   C = M^e mod n  (encryption)
 *   M = C^d mod n  (decryption)
 * Ciphertext blocks are written as 8-byte big-endian uint64.
 * Note: for this to be safe n must be > 255.
 */
static void rsa_enc(FILE *in, FILE *out, ull e, ull n) {
    if (n < 256) {
        fprintf(stderr, "Warning: n=%llu is too small to encrypt all byte values.\n", n);
    }
    int byte;
    while ((byte = fgetc(in)) != EOF) {
        ull c = mod_exp((ull)byte, e, n);
        /* Write ciphertext block as 8-byte big-endian */
        uint8_t buf[8];
        for (int i = 7; i >= 0; i--) { buf[i] = (uint8_t)(c & 0xff); c >>= 8; }
        fwrite(buf, 1, 8, out);
    }
}

static void rsa_dec(FILE *in, FILE *out, ull d, ull n) {
    uint8_t buf[8];
    while (fread(buf, 1, 8, in) == 8) {
        ull c = 0;
        for (int i = 0; i < 8; i++) c = (c << 8) | buf[i];
        ull m = mod_exp(c, d, n);
        fputc((int)(m & 0xff), out);
    }
}

/* ── Helpers ── */
static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s -e -k <e,n> [-o outfile] <infile>   -- encrypt\n"
        "  %s -d -k <d,n> [-o outfile] <infile>   -- decrypt\n"
        "  %s --keygen <p> <q>                     -- generate keys\n",
        prog, prog, prog);
    exit(1);
}

int main(int argc, char *argv[]) {
    /* Key generation mode */
    if (argc >= 4 && !strcmp(argv[1], "--keygen")) {
        ull p = (ull)atoll(argv[2]);
        ull q = (ull)atoll(argv[3]);
        keygen(p, q);
        return 0;
    }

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

    if (!mode || !keystr || !inpath) usage(argv[0]);

    ull exp_val, mod_val;
    parse_key(keystr, &exp_val, &mod_val);

    FILE *fin  = fopen(inpath, "rb");
    FILE *fout = fopen(outpath, "wb");
    if (!fin)  { perror(inpath);  return 1; }
    if (!fout) { perror(outpath); return 1; }

    if (mode == 1) rsa_enc(fin, fout, exp_val, mod_val);
    else           rsa_dec(fin, fout, exp_val, mod_val);

    fclose(fin); fclose(fout);
    printf("Done. Output: %s\n", outpath);
    return 0;
}
