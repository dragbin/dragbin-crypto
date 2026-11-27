import { createHash } from 'node:crypto';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import { createMlKem1024 } from '../src/mlkem/index.js';

// Independent maintained provider, exact-pinned as a test-only dependency.
// This is interoperability evidence, not FIPS module validation or a timing audit.
const RECORDS = [
  { name: 'zero', seed: new Uint8Array(64), message: new Uint8Array(32) },
  { name: 'all-ones', seed: new Uint8Array(64).fill(255), message: new Uint8Array(32).fill(255) },
  ...Array.from({ length: 4 }, (_, i) => ({
    name: `sha512-derived-${i}`,
    seed: new Uint8Array(createHash('sha512').update(`dragbin-interop-key-${i}`).digest()),
    message: new Uint8Array(createHash('sha256').update(`dragbin-interop-encap-${i}`).digest()),
  })),
];

describe('ML-KEM-1024 interoperability with @noble/post-quantum 0.7.1', () => {
  it.each(RECORDS)('matches keygen, encapsulation, decapsulation and implicit rejection ($name)', async ({ seed, message }) => {
    const kem = await createMlKem1024();
    const expected = ml_kem1024.keygen(seed);
    const [publicKey, secretKey] = kem.deriveKeyPair(seed);
    expect(publicKey).toEqual(expected.publicKey);
    expect(secretKey).toEqual(expected.secretKey);

    const oracle = ml_kem1024.encapsulate(expected.publicKey, message);
    const [ciphertext, sharedSecret] = kem.encap(publicKey, message);
    expect(ciphertext).toEqual(oracle.cipherText);
    expect(sharedSecret).toEqual(oracle.sharedSecret);
    expect(kem.decap(oracle.cipherText, secretKey)).toEqual(oracle.sharedSecret);
    expect(ml_kem1024.decapsulate(ciphertext, expected.secretKey)).toEqual(sharedSecret);

    for (const position of [0, 767, ciphertext.length - 1]) {
      const corrupted = ciphertext.slice();
      corrupted[position] ^= 1;
      const rejected = kem.decap(corrupted, secretKey);
      expect(rejected).toEqual(ml_kem1024.decapsulate(corrupted, expected.secretKey));
      expect(rejected).not.toEqual(sharedSecret);
    }
  });
});
