# @dragbin/crypto — Concepts and Architecture

This document explains what the library does, why each cryptographic primitive was chosen, how the pieces fit together, and the exact format of the data it produces. It is written for developers integrating the library into applications and for anyone auditing the implementation.

---

## 1. What This Library Does

`@dragbin/crypto` is a **file encryption library**. Its purpose is to encrypt arbitrary files so that only the holder of a password-protected private key can decrypt them. It is not a general-purpose cryptography toolkit.

The library combines four primitives:

| Primitive | Role |
|---|---|
| ML-KEM-1024 (FIPS 203) | Post-quantum key encapsulation — establishes a per-file symmetric key |
| AES-GCM-256 | Authenticated symmetric encryption of file content |
| Argon2id | Memory-hard password hashing — protects the private key at rest |
| HKDF-SHA-256 | Purpose-specific key derivation from the Argon2id output |

The public API surface is small:

```typescript
import {
  generateKeyPair,       // produces { publicKey: Uint8Array, privateKey: Uint8Array }
  encryptFile,           // (file, publicKey) => { encryptedData, kyberEncryptedSessionKey }
  decryptFile,           // (encryptedData, password, encPrivKey, salt, iv) => Uint8Array
  encryptPrivateKey,     // (privateKey, password) => { encryptedPrivateKey, salt, iv }
  decryptPrivateKey,     // (encPrivKey, password, salt, iv) => Uint8Array
} from '@dragbin/crypto';
```

---

## 2. Key Concepts

### Post-Quantum Cryptography

Classical public-key cryptography (RSA, ECDH, ECDSA) relies on mathematical problems — integer factorization and discrete logarithms — that a sufficiently powerful quantum computer can solve in polynomial time using Shor's algorithm. A quantum computer capable of breaking 2048-bit RSA would break elliptic-curve schemes of equivalent classical security at similar cost.

This is not an immediate threat, but it creates a *harvest-now, decrypt-later* risk: an adversary can collect encrypted data today and decrypt it once a capable quantum computer becomes available. Files that need to remain confidential for years or decades warrant post-quantum protection now.

The National Institute of Standards and Technology (NIST) completed a multi-year post-quantum standardization process. In August 2024 it published FIPS 203, standardizing ML-KEM as a post-quantum key encapsulation mechanism. This library implements ML-KEM-1024, the highest security level in the standard.

---

### KEM vs. Public-Key Encryption

This distinction matters for understanding the library's design.

**Public-Key Encryption (PKE)** takes a message as input:

```
ciphertext = encrypt(publicKey, yourData)
yourData   = decrypt(privateKey, ciphertext)
```

**Key Encapsulation Mechanism (KEM)** generates the key for you:

```
{ ciphertext, sharedSecret } = encapsulate(publicKey)
sharedSecret                 = decapsulate(privateKey, ciphertext)
```

ML-KEM is a KEM. You do not pass your data to it. Instead, it generates a fresh 32-byte shared secret and a ciphertext that allows the private key holder to reproduce that same secret. The library then uses that shared secret directly as an AES-GCM-256 key to encrypt the actual file content.

The consequence: the KEM ciphertext is always 1568 bytes regardless of the file size. The file size only affects the number of AES-GCM chunks.

---

### ML-KEM-1024 (NIST FIPS 203)

ML-KEM is built on the **Module Learning With Errors (MLWE)** problem. The mathematical setting is a module of rank *k* over the ring *R_q*:

```
R_q = Z_q[X] / (X^256 + 1),   q = 3329
```

A polynomial in *R_q* has 256 coefficients, each an integer modulo 3329. The MLWE problem: given a matrix **A** of random polynomials and a vector **t = A·s + e**, it is hard to recover the secret vector **s** when **e** is a vector of small-coefficient "error" polynomials. No known quantum algorithm solves this significantly faster than the best classical algorithm.

ML-KEM-1024 uses *k* = 4 (four polynomials per vector) for NIST Level 5 security, targeting approximately 256-bit classical equivalent security.

**Parameter summary for ML-KEM-1024:**

| Parameter | Value | Source |
|---|---|---|
| Ring modulus *q* | 3329 | `poly.ts` `Q = 3329` |
| Polynomial degree *n* | 256 | `poly.ts` `N = 256` |
| Module rank *k* | 4 | `kem.ts` `K = 4` |
| Noise parameter *eta1* | 2 | `kem.ts` `ETA1 = 2` |
| Noise parameter *eta2* | 2 | `kem.ts` `ETA2 = 2` |
| Compression bits *du* | 11 | `encode.ts` `DU = 11` |
| Compression bits *dv* | 5 | `encode.ts` `DV = 5` |
| Public key (encapsulation key) | 1568 bytes | `kem.ts` `PK_BYTES = K*384+32` |
| Private key (decapsulation key) | 3168 bytes | `kem.ts` `SK_BYTES = 3168` |
| KEM ciphertext | 1568 bytes | `kyber.ts` validation |
| Shared secret | 32 bytes | `kem.ts` `G.slice(0, 32)` |

---

### Kyber vs. ML-KEM

The original CRYSTALS-Kyber submission to NIST's competition (Round 3) differed from the standardized FIPS 203 ML-KEM in five algorithmic details. These are not minor tweaks — they affect how randomness is mixed into key generation, encapsulation, and decapsulation. The implementation in `src/mlkem/kem.ts` applies all five changes; see section 3 for the complete list.

**CRYSTALS** stands for Cryptographic Suite for Algebraic Lattices. The suite includes Kyber (key encapsulation) and DILITHIUM (digital signatures). This library implements only the KEM component.

---

### Ring and Module Lattices

Lattice-based cryptography works over structured algebraic spaces. ML-KEM's ring is:

```
R_q = Z_q[X] / (X^256 + 1)
```

- **Z_q**: integers modulo *q* = 3329
- **X^256 + 1**: the quotient polynomial, which means that X^256 = -1; polynomial multiplication wraps around
- A **polynomial** in this ring has 256 coefficients, each in {0, ..., 3328}
- A **module** of rank *k* = 4 is a vector of four such polynomials

Key generation builds a 4×4 matrix **A** whose entries are uniformly random polynomials (generated deterministically from a 32-byte seed *rho* via SHAKE-128). The secret key is a vector **s** of four polynomials with small coefficients. The public key encodes **t = A·s + e** where **e** is another small-coefficient noise vector. Recovering **s** from (**A**, **t**) when **e** is small is the MLWE hard problem.

---

### Number Theoretic Transform (NTT)

Multiplying two degree-255 polynomials naively requires O(*n*²) = 65,536 coefficient multiplications. The Number Theoretic Transform is the analogue of the Fast Fourier Transform for modular arithmetic: it converts polynomial multiplication to O(*n* log *n*) operations.

Modulo *q* = 3329, a primitive 256th root of unity exists because 256 divides *q* - 1 = 3328. A primitive 512th root does not exist because 512 does not divide 3328. As a result, X^256 + 1 splits into 128 quadratic factors rather than 256 linear factors. ML-KEM uses an incomplete NTT: each component is a degree-1 polynomial modulo one quadratic factor.

**Forward NTT** (`ntt` in `poly.ts`): Cooley-Tukey butterfly, 7 layers, input in standard order, output in bit-reversed order. Uses precomputed `NTT_ZETAS` (powers of the primitive root).

**Inverse NTT** (`nttInverse` in `poly.ts`): Gentleman-Sande butterfly, 7 layers, input in bit-reversed order, output in standard order. Uses precomputed `NTT_ZETAS_INV`. A final scaling step multiplies every coefficient by `NTT_ZETAS_INV[127]` = 1441 to complete the normalization.

**Pointwise multiplication in the NTT domain** (`polyBaseMulMontgomery` in `poly.ts`): multiply the two degree-1 residues in each of the 128 components as `(a0 + a1·X)(b0 + b1·X) mod (X² - zeta)`, which is `baseMul` in the code.

---

### Montgomery Arithmetic

Modular multiplication requires computing `(a * b) mod q`. Naive division is expensive in a tight inner loop. Montgomery reduction eliminates the division by working in a transformed representation.

Parameters in this implementation (from `poly.ts`):

- R = 2^16
- Q_INV = 62209, satisfying `Q * Q_INV ≡ 1 (mod 2^16)`

`montReduce(a)` computes `a * R^{-1} mod Q` using only integer multiplication and bit shifts:

```typescript
function montReduce(a: number): number {
  const u = int16(Math.imul(a, Q_INV));         // u = a * Q_INV mod 2^16 (16-bit)
  return int16((a - Math.imul(u, Q)) >> 16);    // (a - u*Q) / 2^16
}
```

`fqMul(a, b)` multiplies two integers in Montgomery form: `montReduce(a * b)`.

`polyToMont(p)` converts a polynomial into the Montgomery domain by multiplying each coefficient by `2^32 mod Q = 1353`.

---

### Barrett Reduction

Barrett reduction provides fast modular reduction (mapping a value into `[0, Q)` or a small multiple thereof) without division. The code uses it to keep polynomial coefficients bounded after addition chains.

From `poly.ts`:

```typescript
const BARRETT_V = ((1 << 24) + Q / 2) / Q;  // ≈ 5040.216, held as float

function barrett(a: number): number {
  let t = BARRETT_V * a >> 24;   // approximates floor(a / Q)
  t = t * Q;
  return a - t;
}
```

`BARRETT_V` is approximately `(1 << 24) / Q`, held as a floating-point value. The `>> 24` truncation performs the floor. The result is not reduced to `[0, Q)` — it is reduced to a range bounded by roughly `[-Q, 2Q]`. `polyReduce` applies `barrett` to every coefficient and then calls `int16` to get a canonical signed 16-bit value.

---

### Centered Binomial Distribution (CBD)

ML-KEM's security proof requires the noise polynomials **s** and **e** to have small coefficients drawn from a distribution with known statistical properties. The centered binomial distribution (CBD) with parameter *eta* achieves this using only XOR and popcount operations — no Gaussian sampling or rejection loops.

For *eta* = 2 (the only value used in ML-KEM-1024):

```
coefficient = (a0 + a1) - (b0 + b1)
```

where *a0, a1, b0, b1* are independent uniformly random bits. Each coefficient takes values in {-2, -1, 0, 1, 2} with a known probability distribution. The input is a 128-byte PRF output (eta * N / 4 = 2 * 256 / 4 = 128 bytes).

The implementation in `sampleCBD2` (`poly.ts`) processes 4 bytes at a time using bitwise tricks to compute all four bit sums in parallel, avoiding explicit loops over individual bits.

---

### Rejection Uniform Sampling

The matrix **A** requires uniformly random polynomials — coefficients drawn uniformly from `{0, ..., Q-1}`. SHAKE-128 output is parsed in 3-byte groups to extract two 12-bit values per group. A value is accepted only if it is less than *q* = 3329; otherwise it is discarded. This is implemented in `rejUniformPartial` (`poly.ts`).

The matrix generation (`generateMatrix`) streams SHAKE-128 output keyed by `rho || col || row` (non-transposed) or `rho || row || col` (transposed), extending the output length by one block at a time until 256 accepted coefficients have been collected.

---

### Keccak-f1600 / SHA-3 / SHAKE

All hash functions in the ML-KEM implementation are built from a single 1600-bit permutation: Keccak-f[1600], defined in NIST FIPS 202. It operates on a 5×5 grid of 64-bit lanes (25 lanes × 64 bits = 1600 bits total), applying 24 rounds of four steps: Theta (θ), Rho (ρ), Pi (π), and Chi (χ), followed by Iota (ι).

Because JavaScript engines do not have native 64-bit integer support, `keccak.ts` represents each 64-bit lane as a pair of 32-bit integers `[lo32, hi32]`, stored in a 50-element `Uint32Array`. Rotations are implemented in `rotl(lo, hi, shift)`.

The sponge construction layered on top of Keccak-f[1600]:

| Function | Rate | Capacity | Padding | Output |
|---|---|---|---|---|
| SHA3-256 | 136 bytes | 64 bytes | 0x06 | 32 bytes fixed |
| SHA3-512 | 72 bytes | 128 bytes | 0x06 | 64 bytes fixed |
| SHAKE-128 | 168 bytes | 32 bytes | 0x1f | variable (XOF) |
| SHAKE-256 | 136 bytes | 64 bytes | 0x1f | variable (XOF) |

ML-KEM uses each function for a specific purpose:

| Name in FIPS 203 | Function | Where used |
|---|---|---|
| G | SHA3-512 | Key generation (`sha3_512_two(d, 0x04)`), Encapsulation, Decapsulation |
| H | SHA3-256 | Public key hash in encapsulation/decapsulation (`sha3_256(ek)`) |
| J | SHAKE-256 | Implicit rejection key (`shake256_two(z, ct, 32)`) |
| PRF | SHAKE-256 | Noise sampling (keyed by σ or r, with a 1-byte nonce) |
| XOF | SHAKE-128 | Matrix generation (keyed by `rho || col || row`) |

The `absorbMulti` helper absorbs multiple input buffers without allocating a concatenated intermediate array, enabling the `_two` and `_three` function variants used throughout.

---

### Argon2id

Argon2id is a memory-hard password hashing function (winner of the Password Hashing Competition, 2015). It protects the ML-KEM private key when stored at rest: an attacker who obtains the encrypted private key must still run Argon2id to derive the decryption key, which requires substantial memory and time per guess.

Argon2id combines two modes: Argon2i (data-independent memory access, resistant to side-channel timing attacks) and Argon2d (data-dependent access, resistant to time-memory tradeoff attacks).

Parameters used in this library (from `src/argon2.ts`):

```typescript
export const ARGON2_PARAMS = {
  parallelism: 4,       // 4 parallel lanes
  iterations:  3,       // 3 passes over memory
  memorySize:  65536,   // 64 MB
  hashLength:  32,      // 32-byte output
};
```

At 64 MB memory and 3 iterations, each password verification attempt requires allocating and filling 64 MB of memory. A GPU with many cores cannot amortize this cost across parallel attempts the way it can for bcrypt or PBKDF2: each attempt is independent and requires its own 64 MB allocation.

The salt passed to Argon2id is 16 bytes, generated via `crypto.getRandomValues`. It is stored alongside the encrypted private key and must be provided for decryption.

---

### HKDF (HMAC-based Key Derivation Function)

The 32-byte Argon2id output is strong key material, but it is good practice to derive purpose-specific keys rather than using raw hash output directly. HKDF (RFC 5869) provides this.

HKDF operates in two steps:
1. **Extract**: given input key material and a salt, produce a pseudorandom key (PRK) via HMAC.
2. **Expand**: given PRK, an `info` context string, and a desired length, produce the output key.

In this library:

```typescript
crypto.subtle.deriveKey(
  {
    name: 'HKDF',
    salt: new Uint8Array(0),          // empty — Argon2id already provides salt mixing
    info: encoder.encode('dragbin-argon2-aes'),
    hash: 'SHA-256',
  },
  keyMaterial,                        // Argon2id output imported as raw HKDF material
  { name: 'AES-GCM', length: 256 },
  true,
  ['encrypt', 'decrypt'],
);
```

The HKDF salt is intentionally empty because Argon2id already mixed the per-user salt. The `info` string `"dragbin-argon2-aes"` provides domain separation — if additional key types are added in the future, a different `info` string produces a different key from the same Argon2id output.

This `info` string is load-bearing for interoperability: any other implementation deriving the same key must use exactly `"dragbin-argon2-aes"`.

---

### AES-GCM-256

AES-GCM (Galois/Counter Mode) is an authenticated encryption with associated data (AEAD) scheme. "Authenticated" means it simultaneously encrypts and produces a message authentication code (MAC) — the **authentication tag** — that detects any tampering with the ciphertext.

Properties relevant to this library:

- **256-bit key**: 32 bytes, derived from ML-KEM's shared secret (for file encryption) or from Argon2id+HKDF (for private key encryption)
- **96-bit IV**: 12 bytes, generated fresh by `crypto.getRandomValues` for each chunk and for each private key encryption
- **128-bit authentication tag**: appended to every AES-GCM ciphertext; decryption fails if the tag does not match
- **Chunk isolation**: each 1 KB file chunk has its own IV, so a bitflip in one chunk does not affect adjacent chunks — it causes that chunk's decryption to fail with an authentication error

All AES-GCM operations use the Web Crypto API (`crypto.subtle.encrypt` / `crypto.subtle.decrypt`) via the browser or Node.js 18+ built-in implementation. No JavaScript implementation of AES is used.

---

## 3. The Five FIPS 203 Changes from Kyber Round 3

NIST modified the Kyber Round 3 specification in five ways when standardizing it as FIPS 203 ML-KEM. All five changes are implemented in `src/mlkem/kem.ts`. Understanding them matters if you are cross-validating this implementation against test vectors or comparing it to a Kyber library.

**Change 1 — Key generation domain separation (`cpaPKEKeyGen`):**

Kyber Round 3 hashed the 32-byte seed *d* alone: `G(d)`.

FIPS 203 appends the parameter *k* as a single byte: `G(d || k)`. For ML-KEM-1024, *k* = 4, so the byte is `0x04`.

```typescript
// FIPS 203 change #1: G(d || K_BYTE) where K_BYTE = 0x04
const G = sha3_512_two(d, new Uint8Array([4]));
```

This prevents a key generated for ML-KEM-512 (k=2) or ML-KEM-768 (k=3) from being confused with one generated for ML-KEM-1024 even if the same seed *d* is used.

**Change 2 — Encapsulation uses *m* directly (`mlKemEncapsInternal`):**

Kyber Round 3 hashed the 32-byte random message before passing it to G: `G(H(m) || H(ek))`.

FIPS 203 uses *m* directly: `G(m || H(ek))`.

```typescript
// G(m || H(ek)) — m is NOT pre-hashed (FIPS 203 change)
const G = sha3_512_two(m, hEk);
```

**Change 3 — Shared secret is the first 32 bytes of G directly:**

Kyber Round 3 derived the shared secret by hashing through SHAKE-256: `ss = SHAKE256(G[:32] || H(ct))`.

FIPS 203 uses the first 32 bytes of the G output directly as the shared secret:

```typescript
const ss = G.slice(0, 32);
const r  = G.slice(32, 64);
```

**Change 4 — Implicit rejection uses the full ciphertext (`mlKemDecaps`):**

Kyber Round 3 constructed the rejection key as `J(z || H(ct))` — passing the hash of the ciphertext.

FIPS 203 passes the full ciphertext: `J(z || ct)`.

```typescript
// J(z || ct) — full ciphertext, NOT sha3_256(ct) (FIPS 203 change)
const kRej = shake256_two(z, ct, 32);
```

This eliminates a potential attack surface introduced by the hash intermediary.

**Change 5 — Constant-time ciphertext comparison (`mlKemDecaps`):**

Kyber Round 3 did not mandate how re-encryption comparison was performed.

FIPS 203 requires constant-time behavior to prevent timing side-channels. The implementation uses `ctEqual` and `ctSelect`:

```typescript
function ctEqual(a: Uint8Array, b: Uint8Array): number {
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return ((diff - 1) >>> 31) & 1;  // 1 if equal, 0 if not — no early exit
}

function ctSelect(cond: number, a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  const mask = (-cond) >>> 0;  // 0xFFFFFFFF if cond=1, 0x00000000 if cond=0
  for (let i = 0; i < a.length; i++) {
    out[i] = ((a[i] & mask) | (b[i] & (~mask >>> 0))) & 0xff;
  }
  return out;
}

const match = ctEqual(ct, ctPrime);
return ctSelect(match, kPrime, kRej);
```

Every byte of both buffers is always compared, and the result is selected via bitmasking rather than branching. This prevents an attacker from learning whether a submitted ciphertext was valid by measuring decapsulation time.

---

## 4. Library Architecture

The library is organized in layers. Each layer depends only on the layers below it.

```
┌─────────────────────────────────────────────────────────────────┐
│  Public API  (src/index.ts)                                      │
│  generateKeyPair  encryptFile  decryptFile                       │
│  encryptPrivateKey  decryptPrivateKey  deriveKeyFromPassword      │
└────────────────────────┬────────────────────────────────────────┘
                         │
          ┌──────────────┴──────────────┐
          │                             │
┌─────────▼──────────┐       ┌──────────▼──────────────┐
│ src/kyber.ts        │       │ src/keyDerivation.ts     │
│ ML-KEM-1024 facade  │       │ Argon2id + HKDF          │
└─────────┬──────────┘       └──────────┬───────────────┘
          │                             │
┌─────────▼──────────┐       ┌──────────▼───────────────┐
│ src/mlkem/index.ts  │       │ src/argon2.ts             │
│ MlKem1024 class     │       │ WASM wrapper              │
└─────────┬──────────┘       └──────────────────────────┘
          │
┌─────────▼──────────────────────────────┐
│ src/mlkem/kem.ts                        │
│ cpaPKEKeyGen  cpaPKEEncrypt             │
│ cpaPKEDecrypt  mlKemKeyGenInternal      │
│ mlKemEncapsInternal  mlKemDecaps        │
└─────────┬──────────────────────────────┘
          │
   ┌──────┴────────────────────────────┐
   │                                   │
┌──▼───────────┐            ┌──────────▼────────────┐
│ src/mlkem/   │            │ src/mlkem/             │
│ poly.ts      │            │ encode.ts              │
│ NTT, CBD,    │            │ polyToBytes/FromBytes  │
│ Barrett,     │            │ compressU/V            │
│ Montgomery,  │            │ decompressU/V          │
│ genMatrix    │            │ polyToMsg/FromMsg      │
└──────┬───────┘            └────────────────────────┘
       │
┌──────▼───────────────┐
│ src/mlkem/keccak.ts   │
│ keccakF1600           │
│ sha3_256  sha3_512    │
│ shake128  shake256    │
└──────────────────────┘
```

The encryption and decryption flows (`src/encryption.ts`, `src/decryption.ts`) sit at the same level as `src/kyber.ts` — they import from it and from `src/keyDerivation.ts`, but are not imported by either. AES-GCM operations are performed directly via `crypto.subtle` in these files.

---

## 5. Encryption Flow

### `encryptFile(file, publicKey)`

**Step 1 — ML-KEM encapsulation:**

```
kyberEncapsulate(publicKey)
  → { ciphertext: Uint8Array(1568), secret: Uint8Array(32) }
```

`secret` is the 32-byte ML-KEM shared secret. It becomes the AES-GCM session key for this file. `ciphertext` is the 1568-byte KEM ciphertext that allows the private key holder to reproduce `secret`.

**Step 2 — Import session key:**

```
crypto.subtle.importKey('raw', secret, { name: 'AES-GCM' }, false, ['encrypt'])
  → sessionKey: CryptoKey
```

The shared secret bytes are imported directly as an AES-256 key. No additional key derivation step is applied between the KEM output and AES-GCM here — the KEM output is already 32 bytes of cryptographically strong random material.

**Step 3 — Build the metadata header:**

The KEM ciphertext is base64-encoded and serialized as a JSON object:

```json
{"kyberEncryptedSessionKey":"<base64 of 1568 bytes>","version":"1.1"}
```

This JSON string is UTF-8 encoded and written into a fixed 10 240-byte (10 KB) buffer, zero-padded to fill the remainder. The fixed size means the encrypted content always starts at byte offset 10 240, regardless of the JSON string length.

**Step 4 — Encrypt file chunks:**

The file is processed in 1 024-byte chunks. An empty file still produces one (empty) chunk. For each chunk:

1. `crypto.getRandomValues` generates a fresh 12-byte IV
2. `chunkAAD(index, isLast)` builds 5 bytes of additional authenticated data: `[4 bytes big-endian chunk index] [1 byte final flag: 1 for the last chunk, else 0]`
3. `crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, sessionKey, chunk)` produces the ciphertext (plaintext length + 16 bytes for the GCM authentication tag)
4. The chunk is serialized as: `[12 bytes IV] [4 bytes big-endian length] [N bytes ciphertext]`

The additional data is not stored — the decryptor recomputes it from the chunk's position. This binds every chunk to its index and marks the end of the file, so reordering, duplicating, dropping, truncating, or appending chunks fails GCM authentication. (Format 1.0 had no additional data and could not detect these.)

**Step 5 — Concatenate output:**

```
encryptedData = paddedMetadata(10240 bytes) + chunk0 + chunk1 + ...
```

### `encryptPrivateKey(privateKey, password)`

1. `crypto.getRandomValues` generates a 16-byte salt
2. Argon2id hashes the password with the salt (64 MB, 3 iterations, parallelism 4) → 32-byte hash
3. The hash is imported as HKDF key material
4. HKDF-SHA-256 with info `"dragbin-argon2-aes"` and empty HKDF salt derives a 256-bit AES-GCM key
5. `crypto.getRandomValues` generates a 12-byte IV
6. AES-GCM encrypts the 3168-byte private key
7. Returns `{ encryptedPrivateKey, salt, iv }` — all three must be stored

### Decryption: `decryptFile(encryptedData, password, encPrivKey, salt, iv)`

The steps are:

1. Parse the 10 240-byte metadata header: decode JSON, extract `kyberEncryptedSessionKey` (base64 → bytes)
2. Derive the AES-GCM key from `password` + `salt` via Argon2id + HKDF (same parameters as encryption)
3. Decrypt `encPrivKey` with AES-GCM using `iv` → 3168-byte ML-KEM private key
4. Run ML-KEM decapsulation: `kyberDecapsulate(kyberEncryptedSessionKey, privateKey)` → 32-byte shared secret
5. Import the shared secret as an AES-GCM decryption key
6. Walk the chunk stream starting at offset 10 240: for each chunk, read `[12-byte IV] [4-byte length] [ciphertext]`, decrypt with AES-GCM. For `"version": "1.1"` the additional data is `chunkAAD(index, chunkEndsAtEOF)` and a file with zero chunks is rejected; any other version is decrypted as legacy 1.0 with no additional data
7. Concatenate all decrypted chunks

If any AES-GCM authentication tag fails, `crypto.subtle.decrypt` throws and decryption stops. No partial plaintext is returned.

---

## 6. Encrypted File Format

All multi-byte integer fields are big-endian (see `numberToBytes` in `src/utils.ts`).

```
Offset          Size        Content
────────────────────────────────────────────────────────────────
0               10 240      Metadata header (null-padded to 10 KB)
                            UTF-8 JSON:
                            {
                              "kyberEncryptedSessionKey": "<base64>",
                              "version": "1.1"
                            }
                            Remaining bytes are 0x00.

10 240          variable    Encrypted chunk stream (repeats until EOF)

  Per chunk:
  10240 + n·(12+4+M)
    + 0             12        AES-GCM IV (random, per chunk)
    + 12             4        Encrypted chunk length (big-endian uint32)
    + 16             M        AES-GCM ciphertext
                              = plaintext (≤ 1024 bytes) + 16-byte GCM tag
                              Additional data (not stored, version 1.1):
                              chunk index (big-endian uint32) + final flag (1 byte)
────────────────────────────────────────────────────────────────
```

The base64-encoded KEM ciphertext in the metadata header encodes 1568 bytes, which expands to approximately 2092 base64 characters. The JSON header comfortably fits within the 10 240-byte limit.

The minimum valid file size is 10 240 + 12 + 4 + 16 = 10 272 bytes (empty file: one chunk holding only the GCM tag). Legacy 1.0 files encoded an empty file as the 10 240-byte header alone. A 1-byte file produces one chunk of 1 + 16 = 17 bytes ciphertext, total 10 240 + 12 + 4 + 17 = 10 273 bytes.

---

## 7. Attribution

The ML-KEM implementation (`src/mlkem/`) is a TypeScript port of:

> **antontutoveanu/crystals-kyber-javascript**
> https://github.com/antontutoveanu/crystals-kyber-javascript
> MIT License, Copyright © Anton Tutoveanu

Every source file in `src/mlkem/` carries the attribution header:

```typescript
/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
```

The port is direct — the algorithmic structure, constant tables (`NTT_ZETAS`, `NTT_ZETAS_INV`, `RC`, `RHO`), and core arithmetic (Montgomery, Barrett, NTT, CBD) are faithfully ported from the JavaScript original, with:

- Conversion from JavaScript to TypeScript with typed arrays (`Int16Array`, `Uint32Array`)
- The five FIPS 203 changes described in section 3
- Removal of the multi-variant Kyber-512/768 dispatch in favor of a single ML-KEM-1024 implementation

`@dragbin/crypto` itself is MIT licensed, Copyright © Dragbin 2026.

---

## 8. Security Properties

**Per-file session key isolation.** Each call to `encryptFile` triggers a fresh ML-KEM encapsulation with fresh randomness, producing a unique 32-byte shared secret. Compromising one file's session key gives no information about any other file's session key.

**Post-quantum resistance.** The security of the key encapsulation rests on the MLWE problem. No known quantum algorithm — including Grover's algorithm (quadratic speedup for unstructured search) — reduces the best-known attack complexity to below the NIST Level 5 target.

**Memory-hard password protection.** Argon2id with 64 MB memory and 3 iterations makes brute-force attacks against the password-protected private key expensive on both CPUs and GPUs. Each candidate password requires 64 MB of unique memory allocation per attempt.

**Authenticated encryption.** AES-GCM's 128-bit authentication tag is verified before any plaintext is released. If any byte of an encrypted chunk is modified in storage or transit, decryption returns an error. Format 1.1 additionally authenticates order and completion. Explicit legacy reads cannot establish order or completeness; do not use their result as authenticated evidence of a whole file.

**IND-CCA2 security / implicit rejection.** During decapsulation (`mlKemDecaps`), the implementation re-encrypts the decrypted message and compares the result to the submitted ciphertext in constant time. If they do not match — because the ciphertext was malformed or crafted by an attacker — the function returns a pseudorandom key derived from the implicit rejection value `z` (stored in the private key) rather than signaling failure. An adversary submitting malformed ciphertexts learns nothing about whether decapsulation succeeded, because both paths return opaque 32-byte outputs.

**Side-channel limitations.** `ctEqual` processes every byte of both ciphertext arrays unconditionally with `|=` accumulation, and `ctSelect` uses bitmasking rather than branching. JavaScript JIT engines can in principle reintroduce branches; this is an inherent limitation of software constant-time implementations in managed-runtime languages.

**Zero runtime npm dependencies.** All ML-KEM arithmetic is pure TypeScript. Argon2id runs via a bundled WASM binary (`src/wasm/argon2.wasm.js`). AES-GCM and HKDF use the platform Web Crypto API. Vendored third-party code still requires license notices, provenance tracking, review, and security updates. Zero npm runtime dependencies does not remove those obligations.

---

## 9. Platform Compatibility

| Platform | Minimum version | Notes |
|---|---|---|
| Node.js | 18.0.0 | Web Crypto API available as `globalThis.crypto` |
| Chrome | 60+ | Web Crypto API and WASM required |
| Firefox | 57+ | Web Crypto API and WASM required |
| Safari | 11+ | Web Crypto API and WASM required |
| Cloudflare Workers | Any current | `globalThis.crypto` available |
| Deno | 1.0+ | Web Crypto API and WASM supported |
| Bun | 1.0+ | Web Crypto API compatible |

The random number source follows this logic in `src/mlkem/index.ts`:

```typescript
if (typeof globalThis.crypto !== 'undefined') {
  globalThis.crypto.getRandomValues(buf);
} else {
  const { webcrypto } = await import('node:crypto');
  webcrypto.getRandomValues(buf);
}
```

In environments where `globalThis.crypto` is present (all modern browsers and Node.js 19+), it is used directly. The `node:crypto` fallback covers Node.js 18 where `globalThis.crypto` was not yet auto-exposed.

Key sizes that affect integration:

| Value | Size |
|---|---|
| ML-KEM public key | 1568 bytes |
| ML-KEM private key | 3168 bytes |
| ML-KEM KEM ciphertext | 1568 bytes |
| ML-KEM shared secret | 32 bytes |
| Argon2id salt | 16 bytes |
| AES-GCM IV (per operation) | 12 bytes |
| AES-GCM authentication tag | 16 bytes |
| Encrypted private key | 3168 + 16 bytes (3184 bytes) |
