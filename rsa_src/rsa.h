#ifndef __RSA_H__
#define __RSA_H__

#include <stdint.h>

struct public_key_class {
    long long modulus;
    long long exponent;
};

struct private_key_class {
    long long modulus;
    long long exponent;
};

void rsa_gen_keys(struct public_key_class *pub, struct private_key_class *priv);
long long *rsa_encrypt(const char *message, const unsigned long message_size, const struct public_key_class *pub);
char *rsa_decrypt(const long long *message, const unsigned long message_size, const struct private_key_class *priv);

#endif