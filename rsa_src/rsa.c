#include "rsa.h"
#include <stdlib.h>

struct public_key_class {
    long long modulus;
    long long exponent;
};

struct private_key_class {
    long long modulus;
    long long exponent;
};


// euclidean gcd
long long gcd(long long a, long long b)
{
    long long c;
    while (a != 0) {
        c = a; a = b % a; b = c;
    }
    return b;
}


// extended euclidean algorithm
long long ExtEuclid(long long a, long long b)
{
    long long x = 0, y = 1, u = 1, v = 0, gcd = b, m, n, q, r;
    while (a != 0) {
        q = gcd / a; r = gcd % a;
        m = x - u*q; n = y - v*q;
        gcd = a; a = r; x = u; y = v; u = m; v = n;
    }
    return y;
}


// modular multiplication
static inline long long modmult(long long a, long long b, long long mod)
{
    if (a == 0)
        return 0;

    long long product = a * b;
    // no overflow occurred
    if (product / a == b)
        return product % mod;

    // split a, recurse, then add b back
    if (a & 1) {
        product = modmult(a >> 1, b, mod);
        if ((product << 1) > product)
            return (((product << 1) % mod) + b) % mod;
    }

    // split a and recurse
    product = modmult(a >> 1, b, mod);
    if ((product << 1) > product)
        return (product << 1) % mod;

    // for overflow
    long long sum = 0;
    while (b > 0) {
        if (b & 1)
            sum = (sum + a) % mod;
        a = (2 * a) % mod;
        b >>= 1;
    }
    return sum;
}


// b^e mod m
long long rsa_modExp(long long b, long long e, long long m)
{
    if (b < 0 || e < 0 || m <= 0)
        return -1;

    long long product = 1;
    b = b % m;
    while (e > 0) {
        // if e is set, multiply accumulator by base
        if (e & 1)
            product = modmult(product, b, m);
        b = modmult(b, b, m);
        e >>= 1;
    }
    return product;
}


// key generation
void rsa_gen_keys(struct public_key_class *pub, struct private_key_class *priv)
{
    // select p, q
    long long p, q;
    long long e = (2 << 16) + 1;// e = 65537 standard

    // n, phi(n)
    long long max     = p * q;
    long long phi_max = (p - 1) * (q - 1);

    // d = e^-1 mod phi(n) using EGCD
    long long d = ExtEuclid(phi_max, e);
    while (d < 0)
        d += phi_max;

    pub->modulus   = max;   pub->exponent  = e;
    priv->modulus  = max;   priv->exponent = d;
}


// encrypt - c = m^e mod n
long long *rsa_encrypt(const char *message, const unsigned long message_size,
                       const struct public_key_class *pub)
{
    long long *encrypted = malloc(sizeof(long long) * message_size);
    if (encrypted == NULL)
        return NULL;

    for (long long i = 0; i < message_size; i++) {
        encrypted[i] = rsa_modExp(message[i], pub->exponent, pub->modulus);
        if (encrypted[i] == -1)
            return NULL;
    }
    return encrypted;
}


// decrypt - m = c^d mod n
char *rsa_decrypt(const long long *message, const unsigned long message_size,
                  const struct private_key_class *priv)
{
    if (message_size % sizeof(long long) != 0)
        return NULL;

    char *decrypted = malloc(message_size / sizeof(long long));
    if (decrypted == NULL)
        return NULL;

    for (long long i = 0; i < message_size / 8; i++) {
        long long val = rsa_modExp(message[i], priv->exponent, priv->modulus);
        if (val == -1) {
            free(decrypted);
            return NULL;
        }
        decrypted[i] = (char)val;
    }
    return decrypted;
}
