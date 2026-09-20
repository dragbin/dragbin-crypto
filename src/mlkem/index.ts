/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
import { mlKemKeyGenInternal, mlKemEncapsInternal, mlKemDecaps } from './kem.js';
import { MlKemError } from './errors.js';
import { CT_BYTES, SK_BYTES } from './constants.js';
import type { MlKemInterface } from './types.js';

async function getRandom(n: number): Promise<Uint8Array> {
  const buf = new Uint8Array(n);
  // Works in Node.js 18+, browsers, Deno, Cloudflare Workers
  if (typeof globalThis.crypto !== 'undefined') {
    globalThis.crypto.getRandomValues(buf);
  } else {
    const { webcrypto } = await import('node:crypto');
    webcrypto.getRandomValues(buf);
  }
  return buf;
}

class MlKem1024 implements MlKemInterface {
  generateKeyPair(): [Uint8Array, Uint8Array] {
    const d = new Uint8Array(32);
    const z = new Uint8Array(32);
    globalThis.crypto.getRandomValues(d);
    globalThis.crypto.getRandomValues(z);
    const { ek, dk } = mlKemKeyGenInternal(d, z);
    return [ek, dk];
  }

  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array] {
    if (seed.length !== 64) throw new MlKemError('seed must be 64 bytes');
    const d = seed.slice(0, 32);
    const z = seed.slice(32, 64);
    const { ek, dk } = mlKemKeyGenInternal(d, z);
    return [ek, dk];
  }

  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array] {
    const m = seed ?? (() => {
      const buf = new Uint8Array(32);
      globalThis.crypto.getRandomValues(buf);
      return buf;
    })();
    const { ct, ss } = mlKemEncapsInternal(pk, m);
    return [ct, ss];
  }

  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array {
    // FIPS 203 §7.3 input checks. Without the ciphertext length check the
    // re-encryption comparison only covers the bytes supplied, so padded or
    // truncated ciphertexts decapsulate to the real shared secret.
    if (ct.length !== CT_BYTES) throw new MlKemError(`ciphertext must be ${CT_BYTES} bytes`);
    if (sk.length !== SK_BYTES) throw new MlKemError(`decapsulation key must be ${SK_BYTES} bytes`);
    return mlKemDecaps(ct, sk);
  }
}

// Singleton — createMlKem1024 is async to match the interface used in tests
// but the implementation is actually synchronous after construction
let _instance: MlKemInterface | null = null;

export function createMlKem1024(): Promise<MlKemInterface> {
  if (!_instance) _instance = new MlKem1024();
  return Promise.resolve(_instance);
}

export type { MlKemInterface } from './types.js';
export { MlKemError } from './errors.js';
