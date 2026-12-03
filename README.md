# PARI/GP Crypto Suite

Public-key cryptography implemented from the math up in [PARI/GP](https://pari.math.u-bordeaux.fr/): Diffie-Hellman, ElGamal (finite field and elliptic curve), ECDSA on secp256k1, and a 2-out-of-3 threshold signature with Feldman verifiable secret sharing. Every scheme runs on the same message: the SHA-256 hash of an input file. A separate Python script measures the avalanche effect of DES.

It also includes a **security finding**: the threshold-signature construction as assigned in the course brief leaks the group's secret key from a single signature. See [Security finding](#security-finding-the-simplified-threshold-signature-leaks-the-key).

## What is implemented

| Module | What it does | Verified by |
|---|---|---|
| Hash to integer | SHA-256 of the input file, hex digest converted to a 256-bit integer `m` | modular reduction demo |
| Diffie-Hellman | 256-bit safe prime `p = 2q + 1`, generator `g`, Alice/Bob key agreement | both sides derive the same secret |
| ElGamal (finite field) | Encryption/decryption of `m mod p`, plus ElGamal signatures | decryption equals plaintext; `g^m = y^r * r^s` |
| ElGamal on secp256k1 | Maps `m` to a curve point (try-and-increment on x), encrypts as `(kG, P_m + kQ)` | decrypted point equals `P_m` |
| ECDSA (secp256k1) | Sign and verify `m` with the Bitcoin curve parameters | `x(u1*G + u2*Q) mod n == r` |
| Threshold signature (2-of-3) | Dealer splits key `a` with `f(x) = a + a1*x`, Feldman commitments, partial signatures combined with Lagrange coefficients | Feldman share check and aggregate verification |
| DES avalanche (Python) | Flips each of the 64 plaintext bits and counts changed ciphertext bits | average close to 50% |

The script also times finite-field operations against elliptic-curve operations.

## Quick start

Requirements: [PARI/GP](https://pari.math.u-bordeaux.fr/download.html) and Bash, or just Docker.

```bash
bash scripts/generate_hash.sh path/to/any/file    # default: data/sample_input.txt
gp -q src/crypto_suite.gp
```

With Docker (no local install):

```bash
docker run --rm -v "$(pwd):/repo" -w /repo debian:stable-slim sh -c \
  "apt-get update -qq && apt-get install -y -qq --no-install-recommends pari-gp > /dev/null && bash scripts/generate_hash.sh && gp -q src/crypto_suite.gp < /dev/null"
```

DES avalanche test:

```bash
pip install -r requirements.txt
python src/des_avalanche.py --plaintext SAIFDES1 --key "K3y!2025"
```

## Sample output

Status lines from a real run (full output: [docs/sample_output.txt](docs/sample_output.txt)):

```
Time taken: 44 ms
✔ STATUS: DH Shared Secret Matches
Finite Field Ops Time: 0 ms
✔ STATUS: Decryption Verified
✔ STATUS: Signature Valid
Elliptic Curve Ops Time: 2 ms
✔ STATUS: EC Decryption Verified
✔ STATUS: ECDSA Verified
✔ STATUS: All 3 shares verified (Feldman VSS)
✔ STATUS: Threshold Signature Verified
⚠ WARNING: Secret key recovered from one signature (see README)
```

DES avalanche result (full output: [docs/des_avalanche_output.txt](docs/des_avalanche_output.txt)):

```
Original Ciphertext (hex): af26f5c56a2e5dc8
Bit 00 flipped -> 30/64 bits changed (46.88%)
Bit 01 flipped -> 33/64 bits changed (51.56%)
Bit 02 flipped -> 32/64 bits changed (50.00%)
...
Average Avalanche Value: 49.29%
Ideal Value: Around 50%
```

## Security finding: the simplified threshold signature leaks the key

The course brief defined the threshold signature as partial signatures `p_i = s_i * H(m)`, combined with Lagrange coefficients into

```
S = sum(lambda_i * p_i) = a * H(m)  (mod q)
```

with a "simplified verification for finite fields": `g^S == C0^H(m)`, where `C0 = g^a`.

The problem: `H(m)` is public and is just a number mod `q`. Anyone who sees one signature computes

```
a = S * H(m)^(-1)  (mod q)
```

and now holds the group's full secret key, which defeats the whole point of splitting it among three players. The script demonstrates this on every run and prints `WARNING: Secret key recovered from one signature`.

The construction is only safe in its original pairing-based (BLS-style) form, where `H(m)` is hashed to a curve point rather than used as a scalar, and verification is `e(S, g) == e(H(m), C0)`. Recovering `a` from `S` would then require solving a discrete logarithm. A finite-field alternative that is actually secure is a threshold Schnorr signature, in which each signer contributes a fresh random nonce.

## Bugs fixed while preparing this repository

- **Threshold verification failed about half the time.** The generator was a primitive root of `p = 2q + 1`, so it had order `2q`, while all exponents were reduced mod `q`. Squaring the primitive root gives a generator of the order-`q` subgroup. Verification now passes on every run (checked over 12 consecutive runs).
- **Unused commitment.** The commitment `C1` was computed but never used. It now drives Feldman share verification (`g^s_i == C0 * C1^i`).
- **Edge cases.** Private keys could be 0; they are now drawn from `[1, n-1]`. Uppercase hex digests are parsed. Point negation uses `ellneg`.
- **Usability.** The DES script now accepts `--plaintext` and `--key` arguments (it still prompts if they are omitted).

## Project structure

```
pari-crypto-suite/
├── src/
│   ├── crypto_suite.gp      all public-key schemes, one runnable script
│   └── des_avalanche.py     DES avalanche-effect test
├── scripts/
│   └── generate_hash.sh     SHA-256 of an input file -> data/hash_data.txt
├── data/
│   ├── sample_input.txt     placeholder input (the course used a personal photo)
│   └── hash_data.txt        hash read by crypto_suite.gp
├── docs/                    captured outputs
└── requirements.txt         Python dependency for the DES script
```

## Limitations

- Educational code: parameters are freshly generated each run, and nothing here is constant-time or hardened against side channels. Do not use it to protect real data.
- The message is the raw SHA-256 integer; there is no padding scheme for ElGamal and no hashing-to-curve standard for the point mapping.
- The DES test only flips plaintext bits, not key bits, and uses ECB on a single block by design.

## Author

Saif Ossama. Built for the Introduction to Cryptography course (CCY3002) at AASTMT.

## License

[MIT](LICENSE)
