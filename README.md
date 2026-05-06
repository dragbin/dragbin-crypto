# @dragbin/crypto

Zero-dependency file encryption library combining ML-KEM 1024 post-quantum key encapsulation, Argon2id password hashing, and AES-GCM-256 symmetric encryption.

## Features

- **Post-Quantum Secure**: ML-KEM 1024 (NIST FIPS 203, Level 5 — ~256-bit equivalent security)
- **Memory-Hard Password Hashing**: Argon2id with 64 MB memory requirement (GPU-resistant)
- **Chunked File Encryption**: AES-GCM-256 with per-chunk IVs for files of any size
- **Password-Protected Keys**: Secure private key storage encrypted with Argon2id-derived keys
- **Zero Runtime Dependencies**: All cryptographic primitives included — no external packages required
- **Universal**: Works in Node.js 18+, modern browsers, and other Web Crypto API environments
- **TypeScript**: Full type definitions included
- **Dual ESM/CJS**: Works with both `import` and `require`

## Installation

```bash
npm install @dragbin/crypto
```

## Quick Start

```typescript
import {
  generateKeyPair,
  encryptFile,
  decryptFile,
  encryptPrivateKey,
} from '@dragbin/crypto';

// 1. Generate an ML-KEM 1024 key pair
const { publicKey, privateKey } = await generateKeyPair();

// 2. Encrypt the private key with a password (for secure storage)
const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, 'mySecurePassword');

// 3. Encrypt a file
const fileData = new Uint8Array([...]); // your file bytes
const { encryptedData } = await encryptFile(fileData, publicKey);

// 4. Decrypt the file later
const decryptedFile = await decryptFile(encryptedData, 'mySecurePassword', encryptedPrivateKey, salt, iv);
```

## API Reference

### Key Generation

#### `generateKeyPair()`

Generates an ML-KEM 1024 key pair.

```typescript
const { publicKey, privateKey } = await generateKeyPair();
// publicKey: Uint8Array (1568 bytes)
// privateKey: Uint8Array (3168 bytes)
```

### File Encryption

#### `encryptFile(file, publicKey)`

Encrypts a file using the ML-KEM public key.

**Parameters:**
- `file: Uint8Array` — File data to encrypt
- `publicKey: Uint8Array` — ML-KEM public key (1568 bytes)

**Returns:**
```typescript
{
  encryptedData: Uint8Array;            // Complete encrypted file
  kyberEncryptedSessionKey: Uint8Array; // KEM ciphertext (stored in the file header)
}
```

**Example:**
```typescript
const { encryptedData } = await encryptFile(fileData, publicKey);
// Upload encryptedData to storage
```

### File Decryption

#### `decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv)`

Decrypts an encrypted file.

**Parameters:**
- `encryptedData: Uint8Array` — Encrypted file from `encryptFile()`
- `password: string` — Password to decrypt the private key
- `encryptedPrivateKey: Uint8Array` — Encrypted private key from `encryptPrivateKey()`
- `salt: Uint8Array` — Salt from `encryptPrivateKey()` (16 bytes)
- `iv: Uint8Array` — IV from `encryptPrivateKey()` (12 bytes)

**Returns:** `Uint8Array` — Original file data

### Private Key Protection

#### `encryptPrivateKey(privateKey, password)`

Encrypts an ML-KEM private key with a password for secure storage.

**Parameters:**
- `privateKey: Uint8Array` — ML-KEM private key (3168 bytes)
- `password: string` — Password to protect the key

**Returns:**
```typescript
{
  encryptedPrivateKey: Uint8Array; // Encrypted key
  salt: Uint8Array;                // 16 bytes — store alongside the encrypted key
  iv: Uint8Array;                  // 12 bytes — store alongside the encrypted key
}
```

#### `decryptPrivateKey(encryptedPrivateKey, password, salt, iv)`

Decrypts a password-protected private key.

**Returns:** `Uint8Array` — Original private key (3168 bytes)

### Key Derivation

#### `deriveKeyFromPassword(password, salt?)`

Derives an AES-GCM-256 key from a password using Argon2id + HKDF.

**Parameters:**
- `password: string` — User password
- `salt?: Uint8Array` — Optional salt; generated if not provided

**Returns:**
```typescript
{
  key: CryptoKey;   // AES-GCM-256 key
  salt: Uint8Array; // 16 bytes
}
```

### Utilities

#### `generateSalt()`

Generates a cryptographically secure 16-byte salt.

```typescript
const salt = generateSalt(); // Uint8Array (16 bytes)
```

## Security Design

### Encryption flow

```
encryptFile(file, publicKey):
  1. ML-KEM encap(publicKey) → { ciphertext, sharedSecret }
  2. Import sharedSecret as AES-GCM-256 session key
  3. Encrypt file in 1 KB chunks, each with its own random IV
  4. Write 10 KB header (base64 ciphertext + version) + encrypted chunks
```

```
decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv):
  1. Argon2id(password, salt) + HKDF → AES-GCM key
  2. AES-GCM-decrypt(encryptedPrivateKey) → privateKey
  3. ML-KEM decap(ciphertext, privateKey) → sharedSecret (session key)
  4. AES-GCM-decrypt each chunk → reassemble file
```

### Cryptographic parameters

| Primitive | Parameters |
|-----------|-----------|
| ML-KEM | 1024 (NIST Level 5, FIPS 203) |
| Argon2id | 64 MB memory, 3 iterations, parallelism=4 |
| AES-GCM | 256-bit key, 96-bit random IV per chunk |
| HKDF | SHA-256 |

### Encrypted file format

```
[0–10 KB]: JSON header (null-padded to 10 KB)
  { "kyberEncryptedSessionKey": "<base64 KEM ciphertext>", "version": "1.0" }

[10 KB+]: Encrypted chunks (repeated)
  12 bytes  — IV
   4 bytes  — encrypted chunk length (big-endian)
   N bytes  — AES-GCM ciphertext (≤ 1 KB plaintext per chunk + 16-byte GCM tag)
```

### Best practices

1. Use strong, unique passwords (12+ characters, mixed case, numbers, symbols)
2. Store `salt` and `iv` alongside encrypted private keys — they are not secret
3. Never store private keys unencrypted
4. Always transmit encrypted data over HTTPS

## Security Assessment

### Test coverage

Verified via `npm test` — **32/32 tests pass** across 6 suites:

| Suite | Tests | Focus |
|-------|-------|-------|
| `kat.test.ts` | 3 | NIST KAT vectors for ML-KEM 1024 (FIPS 203 compliance) |
| `keyGeneration.test.ts` | 3 | Key pair size, uniqueness, determinism guarantees |
| `argon2.test.ts` | 6 | Argon2id parameters, salt handling, derivation correctness |
| `encryption.test.ts` | 5 | File encryption, header format, chunk integrity |
| `decryption.test.ts` | 7 | Round-trip, wrong-password rejection, malformed input |
| `integration.test.ts` | 8 | 100 KB / 1 MB files, ciphertext non-leakage, byte-level tamper detection, password rotation |

### Threat model

| Threat | Mitigation |
|--------|-----------|
| Quantum adversary (Shor's algorithm) | ML-KEM 1024 — NIST Level 5, ~256-bit post-quantum security |
| Password brute-force / GPU cracking | Argon2id — 64 MB memory, 3 iterations, parallelism=4 (memory-hard, GPU-resistant) |
| Ciphertext tampering | AES-GCM 16-byte authentication tag per chunk — tamper detection verified by integration tests |
| IV reuse | Fresh 96-bit random IV per chunk via Web Crypto `getRandomValues` |
| Plaintext leakage in ciphertext | Verified — integration test scans ciphertext for plaintext byte patterns |
| Private key theft at rest | Encrypted with AES-GCM key derived from password via Argon2id + HKDF-SHA256 |
| Wrong-password / forged key acceptance | AES-GCM auth-tag failure raises before ML-KEM decap is attempted |
| Side-channel (KyberSlash) | Upstream `crystals-kyber-js` includes constant-time ciphertext validation and KyberSlash patch |
| Supply-chain risk | Zero runtime dependencies — all primitives bundled |

### Cryptographic provenance

- **ML-KEM 1024** — port of [`dajiaji/crystals-kyber-js`](https://github.com/dajiaji/crystals-kyber-js); validated against NIST KAT, C2SP CCTV ML-KEM vectors, and 10,000 consecutive `pq-crystals/kyber` test vectors.
- **AES-GCM-256, HKDF-SHA256, `getRandomValues`** — provided by the platform Web Crypto API (Node ≥18, modern browsers).
- **Argon2id** — bundled WASM build; parameters meet OWASP 2024 password-storage guidance for memory-hard KDFs.

### Reporting vulnerabilities

Email security issues to the maintainers privately. Do not file public GitHub issues for suspected vulnerabilities.

## Compatibility

**Node.js:** 18 or higher (Web Crypto API required)

**Browsers:** Any modern browser with Web Crypto API support (Chrome 60+, Firefox 57+, Safari 11+, Edge 79+)

**Module formats:**
```typescript
// ESM
import { generateKeyPair } from '@dragbin/crypto';

// CommonJS
const { generateKeyPair } = require('@dragbin/crypto');
```

## Credits

The ML-KEM 1024 implementation (`src/mlkem/`) is based on
[antontutoveanu/crystals-kyber-javascript](https://github.com/antontutoveanu/crystals-kyber-javascript)
(MIT, © Anton Tutoveanu), with the following improvements:

- ✅ ML-KEM (NIST FIPS 203) support
- ✅ Written in TypeScript
- ✅ Available on various JavaScript runtimes: Browsers, Node.js, Deno, Cloudflare Workers, etc.
- ✅ Deterministic key generation support
- ✅ Constant-time validation for ciphertext
- ✅ Better performance: the fastest pure TypeScript/JavaScript ML-KEM implementation available — approximately 5x faster than the original implementation. Run `deno bench` to see the benchmark results.
- ✅ No dependencies on other libraries
- ✅ Tree-shaking friendly
- ✅ Fix KyberSlash vulnerability
- ✅ Passed all the tests published by:
  - [post-quantum-cryptography/KAT/MLKEM](https://github.com/post-quantum-cryptography/KAT)
  - [C2SP/CCTV/ML-KEM](https://github.com/C2SP/CCTV)
  - [pq-crystals/kyber](https://github.com/pq-crystals/kyber) (10,000 consecutive tests)

See `THIRD_PARTY_LICENSES` for the full upstream license text.

## License

MIT — Copyright (c) 2026 Dragbin
