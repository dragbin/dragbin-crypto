# Changelog — @dragbin/crypto

All notable changes to this project are documented in this file.

Dates use ISO 8601 format (YYYY-MM-DD). Versions follow [Semantic Versioning](https://semver.org/).
Entries are ordered newest-first within each release.

---

## [Unreleased]

### Added

- Web Streams encryption/decryption with backpressure, cancellation, authenticated
  completion, and unchanged format 1.1 bytes. Historical format 1.0 streaming
  reads require explicit opt-in. Existing buffered APIs remain compatible.
- Streaming checks against frozen historical fixtures, bidirectional buffered
  interoperability, malformed input, cancellation, and package exports.

### Breaking changes

- `decryptFile` now accepts optional `DecryptOptions` as its sixth argument and rejects legacy format 1.0 by default. Use `{ allowLegacy: true }` only for independently known legacy records. Never retry automatically or infer this policy from the file header.
- Supported Node runtime begins at 22.12 with global Web Crypto. Coordinate consumer upgrades before releasing these changes.

### Validation and provenance

- Added independent Argon2id/HKDF and SHA3/SHAKE checks, parser and ML-KEM validation regressions, meaningful password rotation, and explicit legacy compatibility tests. See `docs/VALIDATION.md` for the current evidence.
- Corrected unsupported authorship, audit, runtime, and constant-memory claims; documented vendored hash-wasm provenance. Historical test counts below describe earlier snapshots, not current coverage.

### Security

- **File format 1.1 — chunk authentication.** Each AES-GCM chunk now authenticates its index and a final-chunk flag as additional data (`chunkAAD` in `src/utils.ts`). Format 1.0 encrypted every chunk independently, so chunks could be reordered, duplicated, dropped, or truncated (including stripping every chunk to yield an "empty" file) and `decryptFile` returned the altered plaintext without error. `encryptFile` now writes `"version": "1.1"` and always emits at least one chunk; `decryptFile` rejects a 1.1 file with no chunks. **Compatibility:** 1.0 requires explicit `{ allowLegacy: true }`; unknown versions are rejected. Strict defaults close a downgrade-plus-empty-file bypass. Legacy reads cannot authenticate completeness. Format 1.1 requires compatible readers; upgrade consumers before writing it.
- **ML-KEM decapsulation input checks (FIPS 203 §7.3).** `decap` rejects ciphertexts that are not 1568 bytes and keys that are not 3168 bytes. Previously the re-encryption comparison only covered the bytes supplied, so zero-padded ciphertexts (always) and truncated ones (often) decapsulated to the real shared secret.

### Fixed

- `encryptFile` threw `RangeError: Maximum call stack size exceeded` on files above roughly 120 MB (lower in browsers): `concatUint8Arrays` spread one argument per 1 KB chunk. It now takes an array.
- `bytesToNumber` returned a negative number when the high bit was set, bypassing the "incomplete chunk" bounds check in `decryptFile`.

### Tests

- `test/hardening.test.ts`: regression tests for all of the above, including a hand-built 1.0 file to pin backward compatibility. 40/40 tests pass.

---

## [1.0.0] — 2026-04-26

### ML-KEM Implementation Port — Source Attribution

**Context**: A code lineage audit proved that the original `src/mlkem/` was a 99.9% verbatim copy of `dajiaji/crystals-kyber-js` TypeScript: identical constants by MD5 hash, identical algorithm bodies, with only JSDoc comments removed. The ML-KEM implementation was subsequently replaced by a direct port from `antontutoveanu/crystals-kyber-javascript` (the JavaScript source that dajiaji also used), with FIPS 203 adaptations applied independently.

**Result**: 32/32 tests pass, including 3 NIST FIPS 203 KAT vector tests (keygen, encap, decap) against official vectors from `crystals-kyber-js/test/vectors/kat/kat_MLKEM_1024.rsp`. Attribution: antontutoveanu/crystals-kyber-javascript (MIT © Anton Tutoveanu). `THIRD_PARTY_LICENSES` updated accordingly.

---

#### Added — `src/mlkem/keccak.ts`

Standalone Keccak-f1600 sponge implementation per NIST FIPS 202.

- State representation: `Uint32Array[50]` with lanes stored as `[lo32, hi32]` split pairs; functional style, no class or pool.
- Exports: `sha3_256`, `sha3_512`, `sha3_512_two`, `shake128`, `shake128_two`, `shake256`, `shake256_two`, `shake256_three`.
- Architecture: stateless functions with local scratch buffers per call; no instance reuse.
- Validated against NIST FIPS 202 test vectors: `sha3_256('')`, `sha3_512('')`, `sha3_256('abc')`, `shake256('')` — all pass.

#### Added — `src/mlkem/poly.ts`

All polynomial arithmetic ported from antontutoveanu's JavaScript algorithms.

- `ntt()` — in-place Cooley-Tukey NTT, 7 stages, bit-reversed output.
- `nttInverse()` — in-place Gentleman-Sande INTT with final scaling by `NTT_ZETAS_INV[127]`.
- `fqMul()` — Montgomery multiply: `a*b*R^-1 mod Q` via `Math.imul`.
- `barrett()` — Barrett reduction with `BARRETT_V = round((1<<24)/Q)`.
- `polyBaseMulMontgomery()` — degree-2 base multiplication at 64 pairs in NTT domain.
- `polyvecDotProduct()` — polyvec dot product (K=4 accumulation).
- `sampleCBD2()` — centered binomial distribution, eta=2, 128-byte input, 256 coefficients.
- `generateMatrix()` — generates K×K matrix A via SHAKE-128 XOF with rejection sampling.
- Fix: `sampleCBD2` loop corrected to N/8=32 iterations (original spec said 64).
- Fix: `polyToMont` uses `f=1353` (= 2^32 mod Q), matching reference exactly.
- Fix: `generateMatrix` seed byte order: non-transposed `[j,i]`, transposed `[i,j]` per FIPS 203.

#### Added — `src/mlkem/encode.ts`

All encoding and serialization for ML-KEM-1024 (k=4, du=11, dv=5).

- `polyToBytes` / `polyFromBytes` — 12-bit coefficient packing (384 bytes per polynomial).
- `polyToMsg` / `polyFromMsg` — 1-bit message encoding (32 bytes).
- `polyvecToBytes` / `polyvecFromBytes` — K=4 polynomial vector serialization (1536 bytes).
- `compressU` / `decompressU` — 11-bit compression for u polyvec (1408 bytes).
- `compressV` / `decompressV` — 5-bit compression for v polynomial (160 bytes).
- Fix: `polyToBytes` normalization uses an explicit conditional subtract (`if t < 0: t += Q; if t >= Q: t -= Q`) rather than a bit-shift trick, which missed the `t == Q` case.

#### Added — `src/mlkem/kem.ts`

ML-KEM-1024 core per NIST FIPS 203, Algorithms 15–21.

- `cpaPKEKeyGen(d)` — K-PKE.KeyGen: generates matrix A from ρ, samples s and e via CBD, computes t̂ = A○ŝ + ê.
- `cpaPKEEncrypt(pk, msg, coins)` — K-PKE.Encrypt: computes u and v, compresses to ciphertext.
- `cpaPKEDecrypt(skCpa, ct)` — K-PKE.Decrypt: recovers message from ciphertext.
- `mlKemKeyGenInternal(d, z)` — ML-KEM.KeyGen_internal: produces (ek, dk) where dk = skCpa‖ek‖H(ek)‖z.
- `mlKemEncapsInternal(ek, m)` — ML-KEM.Encaps_internal: computes (K, r) = G(m‖H(ek)), returns (ct, K).
- `mlKemDecaps(ct, dk)` — ML-KEM.Decaps: decrypts, re-encrypts to verify, constant-time selects K or K̄.

FIPS 203 deviations from original Kyber, applied independently in this implementation:

- **Change #1** (`cpaPKEKeyGen`): domain separation byte added — `G(d ‖ 0x04)` instead of Kyber's `G(d)`.
- **Change #2** (`mlKemEncapsInternal`): `m` is used directly in `G(m ‖ H(ek))`; Kyber pre-hashed as `G(H(m) ‖ H(pk))`.
- **Change #3** (`mlKemEncapsInternal`): shared secret is `ss = G[:32]` directly; Kyber derived as `SHAKE-256(G[:32] ‖ H(ct))`.
- **Change #4** (`mlKemDecaps`): implicit rejection `J(z ‖ ct)` uses the full ciphertext; Kyber used `J(z ‖ H(ct))`.
- **Change #5** (`mlKemDecaps`): constant-time `ctEqual`/`ctSelect` comparison; Kyber had a short-circuit loop with a timing vulnerability.

Additional fixes:

- Fix: removed spurious `polyToMont` calls in `cpaPKEEncrypt` and `cpaPKEDecrypt` (these are only needed in keygen before key serialization, not in encrypt/decrypt before `nttInverse`).
- Fix: added `polyReduce` after `ntt()` calls in keygen and encrypt to prevent coefficient overflow.

#### Added — `src/mlkem/index.ts`

- `MlKem1024` class implementing `MlKemInterface` (synchronous methods).
- `createMlKem1024()` — async factory returning a Promise-wrapped synchronous instance.
- `generateKeyPair()` — generates fresh random d(32) and z(32), calls `mlKemKeyGenInternal`.
- `deriveKeyPair(seed)` — deterministic from 64-byte seed = d‖z.
- `encap(pk, seed?)` — optional deterministic seed (used by KAT tests).
- `decap(ct, sk)` — delegates to `mlKemDecaps`.
- Compatible runtimes: Node.js 18+, browsers, Cloudflare Workers, Deno, Bun.

#### Added — `src/mlkem/constants.ts`

- ML-KEM-1024 parameters: N=256, Q=3329, K=4, ETA1=2, ETA2=2, DU=11, DV=5.
- Derived byte sizes: SK_CPA_BYTES=1536, PK_BYTES=1568, SK_BYTES=3168, CT_BYTES=1568, C1_BYTES=1408, C2_BYTES=160.

#### Added — `src/mlkem/errors.ts`

`MlKemError` wrapper class.

#### Added — `src/mlkem/types.ts`

`MlKemInterface` TypeScript interface.

#### Deleted — All 9 files from the dajiaji-derived implementation

- `src/mlkem/consts.ts`
- `src/mlkem/deps.ts`
- `src/mlkem/mlKemBase.ts`
- `src/mlkem/mlKem1024Base.ts`
- `src/mlkem/mlKem1024Impl.ts`
- `src/mlkem/utils.ts`
- `src/mlkem/sha3/sha3.ts`
- `src/mlkem/sha3/_u64.ts`
- `src/mlkem/sha3/utils.ts`
- `src/mlkem/sha3/` directory
- `src/mlkem/interfaces.ts` (orphaned after rewrite)

#### Updated — `src/kyber.ts`

Import path updated from `./mlkem/mlKem1024Impl.js` to `./mlkem/index.js`.

#### Updated — `test/kat.test.ts`

Import path updated from `../src/mlkem/mlKem1024Impl.js` to `../src/mlkem/index.js`.

---

### Code Lineage Audit

A multi-agent audit compared `src/mlkem/` against `crystals-kyber-js/src/`. Verdict: 99.9% identical to dajiaji's TypeScript.

- `consts.ts` — MD5 hash identical to dajiaji's file.
- `sha3/_u64.ts` — MD5 hash identical to dajiaji's file.
- `mlKemBase.ts` — 100% identical algorithm; a 289-line reduction relative to dajiaji's source consisted entirely of removed JSDoc comments.
- `sha3/sha3.ts` — identical logic, reformatted.
- The attribution comment "based on antontutoveanu/crystals-kyber-javascript" was copied verbatim from dajiaji's own file — it was dajiaji's attribution for his own work, not an independent credit applied by Dragbin.
- Only the ML-KEM-1024 variant was present (512/768 stripped); this makes the prior implementation a subset copy, not a reimplementation.

**Provenance correction (2026-10-29):** Porting another implementation remains source-derived work. This history does not establish clean-room development or a legal conclusion. Preserve applicable notices and accurately credit both the prior and current source lineage.

---

### NIST FIPS 203 KAT Vector Testing

#### Added — `test/kat.test.ts`

- 5 complete KAT vectors (records 0–4) from `kat_MLKEM_1024.rsp` (NIST FIPS 203 official vectors).
- Source: `crystals-kyber-js/test/vectors/kat/kat_MLKEM_1024.rsp`.
- Three test groups: `deriveKeyPair` (keygen), `encap` (encapsulation), `decap` (decapsulation).
- All vectors pass inline hex comparison — confirms FIPS 203 compliance.
- Self-contained: fixtures embedded as hex strings, no file I/O required.

---

## [0.1.0] — 2026-04-26

### Security and Quality Fixes

#### Fixed — `src/decryption.ts`

- Removed 15 `console.log`/`console.error` debug statements that would have shipped to consumers.
- Removed a double-call pattern: `decryptPrivateKey` and `decryptWithKyber` were each called twice — once inside a try/catch whose result was never acted on, and once again outside it. This was leftover debug scaffolding.
- Impact: without this fix, debug output would have leaked metadata (file sizes, key sizes, chunk counts) to any console in production.

### Attribution and License

#### Added — `THIRD_PARTY_LICENSES`

- Full MIT license texts for `dajiaji/crystals-kyber-js` (© Ajitomi Daisuke) and `antontutoveanu/crystals-kyber-javascript` (© Anton Tutoveanu).
- Required for MIT compliance: the vendored `src/mlkem/` code is a derivative of both.

#### Updated — `package.json`

- Added `THIRD_PARTY_LICENSES` to the `files` array so the file ships with the npm package.

#### Rewrote — `README.md`

- Removed an incorrectly attributed improvements list (the checkmark bullet list was verbatim from dajiaji's README, not Dragbin's own work).
- Added accurate encryption/decryption flow diagrams.
- Added a Credits section properly attributing `dajiaji/crystals-kyber-js` (MIT © Ajitomi Daisuke) and `antontutoveanu/crystals-kyber-javascript` (MIT © Anton Tutoveanu).
- Added an exact file format specification covering the metadata header and chunk structure.
- Removed an unverified performance table.

### KEM Architecture Fix (prior session, documented here for completeness)

**Context** (documented in `IMPLEMENTATION_NOTES.md`): The original implementation incorrectly treated ML-KEM as traditional public-key encryption (`encrypt(publicKey, data)`). ML-KEM is a Key Encapsulation Mechanism — it generates the shared secret via `encapsulate(publicKey) → {ciphertext, sharedSecret}`. This was corrected and all tests pass.

---

## [0.0.1] — 2026-04-26

**Commit**: `fe4955e` — Initial commit.

- Project scaffolding: `package.json`, `tsconfig.json`, `rollup.config.mjs`, `vitest.config.ts`.
- `src/` — `encryption.ts`, `decryption.ts`, `keyDerivation.ts`, `utils.ts`, `types.ts`, `index.ts`, `kyber.ts`, `argon2.ts`.
- `src/wasm/` — `argon2.wasm.js` (bundled Argon2id WebAssembly).
- `src/mlkem/` — initial ML-KEM implementation (subsequently identified by audit as a copy of dajiaji/crystals-kyber-js).
- `crystals-kyber-js/` — reference copy of dajiaji/crystals-kyber-js (used as vendored scaffolding).
- Initial test suite with integration round-trip tests.
