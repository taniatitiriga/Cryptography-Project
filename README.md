# Description

This project contains the C implementation for 2 symmetric-key algorithms (DES and AES) and an asymmetric-key algorithm (RSA).
Each of them supports encryption and decryption.

# Usage

AES
```bash
./aes -e plaintext/file -k key -o output
./aes -d enc_file -k key -o decrypted
```

DES
```bash
./des -e plaintext/file -k key -o output
./des -d enc_file -k key -o decrypted
```

RSA
```bash
./rsa -e plaintext/file -k key -o output
./rsa -d enc_file -k key -o decrypted
```