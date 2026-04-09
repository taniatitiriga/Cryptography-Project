# Description

This project contains the C implementation for 2 symmetric-key algorithms (DES and AES) and an asymmetric-key algorithm (RSA).
Each of them supports encryption and decryption through a CLI.

# Usage

Compile each file with gcc:
```bash
gcc -o aes aes.c
gcc -o des des.c
gcc -o rsa rsa.c
```

AES
```bash
./aes -e -k <32-hex-key> [-o output_file] <infile>
./aes -d -k <32-hex-key> [-o output_file] <infile>
```
Key is 32 hex characters (128 bits). Example: `000102030405060708090a0b0c0d0e0f`

DES
```bash
./des -e -k <16-hex-key> [-o output_file] <infile>
./des -d -k <16-hex-key> [-o output_file] <infile>
```
Key is 16 hex characters (64-bit, 56 effective bits). Example: `133457799bbcdff1`

RSA
```bash
# Generate a key pair from two primes p and q:
./rsa --keygen <p> <q>

./rsa -e -k <e,n> [-o output_file] <infile>
./rsa -d -k <d,n> [-o output_file] <infile>
```
Key format is `exponent,modulus`. Example: `./rsa -e -k "65537,3233"`, `./rsa -d -k "2753,3233"`.

If `-o` is omitted, output is written to a file named `out` in the current directory.

---

# Implementation

## AES (FIPS 197)

AES-128 with CBC mode and PKCS#7 padding.

**Step-by-step:**

1. **Key expansion** — The 16-byte key is expanded into 11 round keys (one per round + initial) using `RotWord`, `SubWord`, and XOR with round constants (`Rcon`). This follows the `KeyExpansion` routine in §5.2 of FIPS 197.

2. **State** — Each 16-byte block is loaded into a 4×4 byte matrix (column-major order) called the *state*.

3. **Initial `AddRoundKey`** — XOR the state with round key 0 before any rounds begin.

4. **9 full rounds**, each applying:
   - `SubBytes` — replace every byte using the S-box lookup table (§5.1.1).
   - `ShiftRows` — cyclically shift each row left by its row index (§5.1.2).
   - `MixColumns` — multiply each column as a polynomial in GF(2⁸) (§5.1.3). Uses the `xtime` helper for GF multiplication.
   - `AddRoundKey` — XOR with the current round key.

5. **Final round** — same as above but without `MixColumns`.

6. **Decryption** (`InvCipher`, §5.3) — applies the inverse transformations in reverse order: `InvShiftRows`, `InvSubBytes`, `AddRoundKey`, `InvMixColumns`.

7. **CBC mode** — each plaintext block is XOR'd with the previous ciphertext block before encryption. A zero IV is used. The final block is PKCS#7 padded; padding is stripped on decryption.

---

## DES (FIPS 46-3)

DES with CBC mode and PKCS#7 padding.

**Step-by-step:**

1. **Key schedule** — The 64-bit key is reduced to 56 bits via `PC-1`. The 56 bits are split into two 28-bit halves (C and D). Before each of the 16 rounds, both halves are rotated left by a round-specific amount (1 or 2 bits), then `PC-2` selects 48 bits to form the subkey for that round.

2. **Initial Permutation (IP)** — The 64-bit input block is reordered by the fixed IP table before the rounds.

3. **16 Feistel rounds** — The block is split into left (L) and right (R) 32-bit halves. Each round:
   - **Expansion (E)** — R is expanded from 32 to 48 bits by duplicating certain bits.
   - **XOR** with the 48-bit round subkey.
   - **S-box substitution** — the 48 bits are split into 8 groups of 6. Each group is fed into one of eight S-boxes (4×16 lookup tables), producing 4 output bits. The outer 2 bits select the row and the inner 4 bits select the column.
   - **P-box permutation** — the 32 S-box output bits are permuted by the fixed P table.
   - New R = L ⊕ f(R, subkey); new L = old R.

4. **Final swap + Final Permutation (FP = IP⁻¹)** — After 16 rounds, L and R are swapped then the inverse permutation is applied.

5. **Decryption** — identical to encryption but subkeys are applied in reverse order (round 15 to 0).

6. **CBC mode** — same as AES: XOR with previous ciphertext block, zero IV, PKCS#7 padding.

---

## RSA

Textbook RSA for educational use. Operates byte-by-byte.

**Step-by-step:**

1. **Key generation** (`--keygen p q`) — given two primes p and q:
   - Compute `n = p × q` (modulus).
   - Compute `φ(n) = (p−1)(q−1)` (Euler's totient).
   - Choose public exponent `e` (65537 if coprime with φ(n), otherwise a small odd number).
   - Compute private exponent `d = e⁻¹ mod φ(n)` using the Extended Euclidean algorithm.

2. **Encryption** — for each byte `M` of the input:
   - Compute ciphertext `C = Mᵉ mod n` using fast modular exponentiation (square-and-multiply).
   - Write C as an 8-byte big-endian integer to the output file.

3. **Decryption** — read each 8-byte block `C` from the input:
   - Recover the plaintext byte `M = Cᵈ mod n`.

> **Note:** Textbook RSA is not semantically secure (no padding, byte-at-a-time). It is suitable for learning only. For real use, choose AES or a properly padded RSA scheme (e.g. OAEP).