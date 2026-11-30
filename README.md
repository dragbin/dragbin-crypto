# @dragbin/crypto — Post-Quantum File Encryption for JavaScript & TypeScript

**Zero-dependency post-quantum file encryption library for Node.js and the browser.** Combines ML-KEM-1024 (NIST FIPS 203) key encapsulation, Argon2id password hashing, and AES-GCM-256 authenticated encryption into a client-side, zero-knowledge encryption pipeline.

Built and maintained by **[DragBin](https://www.dragbin.com/)**. This repository contains a file-encryption library. Deployed clients may use different implementations and formats; passing this library's tests does not establish the security or compatibility of the complete cloud-storage product.

> **Try it in production:** [DragBin — secure cloud storage & file sharing with post-quantum encryption](https://www.dragbin.com/) · 25 GB free · [Security architecture](https://www.dragbin.com/security/) · [Secure file sharing](https://www.dragbin.com/features/secure-file-sharing/)

## Why post-quantum encryption?

Classical key exchange (RSA, ECDH) is breakable by a sufficiently large quantum computer running Shor's algorithm. Encrypted data harvested today can be decrypted later — the "harvest now, decrypt later" attack. ML-KEM (formerly CRYSTALS-Kyber, standardized as NIST FIPS 203 in August 2024) replaces the key exchange with a lattice-based scheme that has no known quantum attack. This library uses ML-KEM-1024, the NIST Level 5 parameter set (~256-bit classical-equivalent security).

## Features

- **Post-Quantum Secure**: ML-KEM 1024 (NIST FIPS 203, Level 5 — ~256-bit equivalent security)
- **Memory-Hard Password Hashing**: Argon2id with 64 MB memory requirement (GPU-resistant)
- **Chunked File Encryption**: AES-GCM-256 with authenticated chunk order and completion; buffered input and output require memory proportional to file size
- **Password-Protected Keys**: Secure private key storage encrypted with Argon2id-derived keys
- **Zero Runtime Dependencies**: All cryptographic primitives included — no external packages required
- **Web Crypto API**: Requires `globalThis.crypto`, WebAssembly, and modern JavaScript; see the validation report for tested runtimes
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

#### `decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv, options?)`

Decrypts an encrypted file.

**Parameters:**
- `encryptedData: Uint8Array` — Encrypted file from `encryptFile()`
- `password: string` — Password to decrypt the private key
- `encryptedPrivateKey: Uint8Array` — Encrypted private key from `encryptPrivateKey()`
- `salt: Uint8Array` — Salt from `encryptPrivateKey()` (16 bytes)
- `iv: Uint8Array` — IV from `encryptPrivateKey()` (12 bytes)
- `options?: DecryptOptions` — `{ allowLegacy?: boolean }`, default `false`

The default accepts authenticated format 1.1 only. For a record independently known to use legacy format 1.0, pass `{ allowLegacy: true }`. Never select this option from the uploaded file's untrusted header or retry it automatically after decryption fails. Legacy reads cannot verify chunk order, completeness, or whether an empty file was truncated. This stricter default is a breaking change; coordinate all consumers before releasing it. See [migration guidance](docs/VALIDATION.md).

**Returns:** `Uint8Array` — Original file data

### Streaming files

`encryptFileStream(source, publicKey)` returns `{ encryptedStream, kyberEncryptedSessionKey }`.
`decryptFileStream(source, password, encryptedPrivateKey, salt, iv, options?)`
returns a `ReadableStream<Uint8Array>`. Both functions return promises. Streams use
standard Web Streams in Node and browsers, preserve the existing format 1.1,
and interoperate with the buffered APIs.

```typescript
const { encryptedStream } = await encryptFileStream(file.stream(), publicKey);
await encryptedStream.pipeTo(encryptedSink);

const plaintextStream = await decryptFileStream(download.body!, password,
  encryptedPrivateKey, salt, iv);
await plaintextStream.pipeTo(temporarySink);
// Only now commit/rename the temporary output as a complete file.
```

Provide trusted sink instances appropriate to your application. On rejection,
discard temporary output. Decryption emits independently authenticated chunks;
an early chunk does not establish file completeness. `pipeTo` must resolve after
successful EOF. Cancellation or an error is not successful completion. Format
1.0 still needs explicit `{ allowLegacy: true }` and cannot authenticate order or
completeness. The buffered `decryptFile` still returns nothing until all chunks
pass.

Streams use pull-based backpressure and cancel/release their upstream reader on
errors or cancellation. Input chunks are copied when read and must use ordinary,
fixed `ArrayBuffer` storage. Memory scales with one incoming source chunk plus
small record buffers; choose bounded upstream chunks for bounded memory. Future
queued input is not snapshotted when the function is called. Stream parsing
accepts the historical writer's maximum 1024-byte plaintext records (1040-byte
ciphertext); buffered readers retain their prior record-size acceptance. Format
1.1 indices are limited to `0xffffffff` (at most 2^32 records, roughly 4 TiB at
1024 bytes/record). These are format limits, not measured throughput claims.

See [format compatibility policy](docs/COMPATIBILITY.md).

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
   3. Encrypt file in 1 KB chunks, authenticating index and final flag, each with its own random IV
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
  { "kyberEncryptedSessionKey": "<base64 KEM ciphertext>", "version": "1.1" }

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

## Development checks

Use Node 22.12 or newer with global Web Crypto. From a clean checkout:

```sh
npm ci
npm run verify
npx playwright install chromium firefox webkit
npm run test:browser:all
node scripts/extract-wasm.js --check
```

Browser tests use a local HTTP ciphertext store, not the production DragBin
service. Published-package smoke tests install the packed artifact into an
isolated temporary consumer. See [validation and migration](docs/VALIDATION.md)
for the tested boundary and release requirements.

## Security Assessment

### Test coverage

Run `npm test` for the current suite. The expanded suite covers ML-KEM input checks and five upstream vector records, independent Argon2id/HKDF expectations, SHA3/SHAKE comparisons against Node/OpenSSL, chunk boundaries, malformed input, explicit legacy reads, and password rotation. Packed-package and browser harness checks are separate commands. See [validation evidence](docs/VALIDATION.md) for results and untested boundaries.

### Threat model

| Threat | Mitigation |
|--------|-----------|
| Quantum adversary (Shor's algorithm) | ML-KEM 1024 — NIST Level 5, ~256-bit post-quantum security |
| Password brute-force / GPU cracking | Argon2id — 64 MB memory, 3 iterations, parallelism=4 (memory-hard, GPU-resistant) |
| Ciphertext tampering | AES-GCM 16-byte authentication tag per chunk — tamper detection verified by integration tests |
| IV reuse | Fresh 96-bit random IV per chunk via Web Crypto `getRandomValues` |
| Plaintext patterns in ciphertext | Representative tests scan known patterns; passing this check is not a proof of confidentiality |
| Private key theft at rest | Encrypted with AES-GCM key derived from password via Argon2id + HKDF-SHA256 |
| Wrong-password / forged key acceptance | AES-GCM auth-tag failure raises before ML-KEM decap is attempted |
| Side channels | JavaScript execution is not proven constant-time; upstream results do not establish this port's side-channel properties |
| Supply-chain risk | Vendored primitives still require attribution, provenance checks, review, and security updates |

### Cryptographic provenance

- **ML-KEM 1024** — current source identifies a port of [`antontutoveanu/crystals-kyber-javascript`](https://github.com/antontutoveanu/crystals-kyber-javascript), adapted to FIPS 203. Earlier history includes [`dajiaji/crystals-kyber-js`](https://github.com/dajiaji/crystals-kyber-js). Both attributions are retained. The local KAT suite has five upstream records; complete CCTV or 10,000-vector runs are not established here.
- **AES-GCM-256, HKDF-SHA256, `getRandomValues`** — provided by platform Web Crypto; requires a tested runtime with global Web Crypto.
- **Argon2id** — vendored `hash-wasm` 4.12.0 browser bundle, byte-matched against that package. See [provenance](docs/PROVENANCE.md) for hashes, notices, and reproduction limits.

### Reporting vulnerabilities

Email security issues to the maintainers privately. Do not file public GitHub issues for suspected vulnerabilities. See the [DragBin security architecture](https://www.dragbin.com/security/) for how these primitives are deployed in production.

## Compatibility

**Node.js:** global Web Crypto is required. The validation report records the tested Node version; a package engine range is not evidence that every runtime was exercised.

**Browsers:** require Web Crypto in a secure context and WebAssembly. Run `npm run test:browser` for the configured real-browser checks; older browser version claims have not been established.

**Module formats:**
```typescript
// ESM
import { generateKeyPair } from '@dragbin/crypto';

// CommonJS
const { generateKeyPair } = require('@dragbin/crypto');
```

## FAQ

### What is ML-KEM-1024?

ML-KEM-1024 is the highest-security parameter set of the Module-Lattice-Based Key-Encapsulation Mechanism, standardized by NIST as FIPS 203 in August 2024. It was previously known as CRYSTALS-Kyber-1024. It provides NIST security Level 5 (roughly equivalent to AES-256) and is believed secure against both classical and quantum adversaries.

### Is ML-KEM the same as Kyber?

Effectively yes, with differences. ML-KEM is the NIST-standardized version of CRYSTALS-Kyber; FIPS 203 changed the key derivation and encoding details, so ML-KEM-1024 and Kyber-1024 are not wire-compatible. This library implements ML-KEM (FIPS 203) and is validated against the official NIST KAT vectors.

### Why is ML-KEM combined with AES-GCM instead of used alone?

ML-KEM is a key encapsulation mechanism, not a bulk cipher — it can only transport a shared secret, not encrypt arbitrary data. The standard pattern is KEM-DEM: ML-KEM encapsulates a 256-bit session key, and AES-GCM-256 encrypts the actual file with that key. AES-256 already has adequate post-quantum margin against Grover's algorithm, so the quantum-vulnerable part is only the key exchange.

### Does this work in the browser?

The package includes a browser ESM bundle. Symmetric operations use Web Crypto (`crypto.subtle`), ML-KEM uses TypeScript, and Argon2id uses bundled WASM. Runtime support must be verified with the browser tests; this repository does not establish compatibility with every browser, Deno, or Cloudflare Workers.

### What is zero-knowledge encryption?

Encryption where the service provider never holds the keys or the plaintext. The key is derived from the user's password on their own device via Argon2id, so the server stores only ciphertext it cannot decrypt. DragBin uses this model — see the [zero-knowledge architecture breakdown](https://www.dragbin.com/security/).

### Why Argon2id instead of PBKDF2 or bcrypt?

Argon2id won the Password Hashing Competition and is memory-hard: it requires 64 MB of RAM per guess in this configuration, which increases the cost of password guessing. Strong passwords and an appropriate threat model remain necessary. PBKDF2 is compute-hard only and parallelizes cheaply on GPUs. The parameters here (64 MB, 3 iterations, parallelism 4) meet OWASP 2024 password-storage guidance.

### Is there a file size limit?

Buffered APIs remain limited by memory and typed-array sizes. Use `encryptFileStream` / `decryptFileStream` for incremental I/O; their memory use depends on upstream chunk size rather than total file size. Format 1.1 chunk indices remain bounded to 32 bits, and successful EOF is required to establish completeness.

### Is this library audited?

No independent third-party audit is established by this repository. Local tests include five upstream ML-KEM vector records, independent Argon2id/HKDF expectations, SHA3/SHAKE comparisons against Node/OpenSSL, and integration regressions. They do not establish FIPS validation, constant-time execution, or complete product security. See [validation evidence and limits](docs/VALIDATION.md).

## Used in production

DragBin maintains this library alongside its cloud-storage products. Integrating a library release requires separate client, backend, and migration verification:

- [Secure file sharing with post-quantum encryption](https://www.dragbin.com/features/secure-file-sharing/) — password-protected links, expiry, view limits, geo restrictions
- [Security architecture](https://www.dragbin.com/security/) — full zero-knowledge and metadata-protection design
- [DragBin for Business](https://www.dragbin.com/business/) — team and enterprise deployments
- [Engineering blog](https://www.dragbin.com/blog/) — deep dives on post-quantum cryptography and encrypted storage

## Credits

The ML-KEM source is an attributed TypeScript port of
[antontutoveanu/crystals-kyber-javascript](https://github.com/antontutoveanu/crystals-kyber-javascript)
(MIT, © Anton Tutoveanu), adapted to FIPS 203. Repository history also includes
[dajiaji/crystals-kyber-js](https://github.com/dajiaji/crystals-kyber-js)
(MIT, © Ajitomi Daisuke). Argon2id is vendored from
[hash-wasm](https://github.com/Daninet/hash-wasm) (MIT, © Dani Biró).

This repository is source-derived, not a clean-room implementation. Upstream
benchmarks, audits, and broader test results are not claims about this port.
See `THIRD_PARTY_LICENSES` and [provenance records](docs/PROVENANCE.md).

## License

MIT — Copyright (c) 2026 Dragbin
