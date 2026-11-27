/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
import { mlKemKeyGenInternal, mlKemEncapsInternal, mlKemDecaps } from './kem.js';
import { MlKemError } from './errors.js';
import { CT_BYTES, PK_BYTES, Q, SK_BYTES, SK_CPA_BYTES } from './constants.js';
import { sha3_256 } from './keccak.js';
import type { MlKemInterface } from './types.js';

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
    if (!(seed instanceof Uint8Array) || seed.length !== 64) throw new MlKemError('seed must be 64 bytes');
    const d = seed.slice(0, 32);
    const z = seed.slice(32, 64);
    const { ek, dk } = mlKemKeyGenInternal(d, z);
    return [ek, dk];
  }

  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array] {
    if (!(pk instanceof Uint8Array) || pk.length !== PK_BYTES) {
      throw new MlKemError(`encapsulation key must be ${PK_BYTES} bytes`);
    }
    // FIPS 203 §7.2: the encoded polynomial coefficients must be canonical
    // elements of Z_q. Decoding a 12-bit value >= q must not reduce it silently.
    for (let i = 0; i < SK_CPA_BYTES; i += 3) {
      const first = pk[i] | ((pk[i + 1] & 0x0f) << 8);
      const second = (pk[i + 1] >>> 4) | (pk[i + 2] << 4);
      if (first >= Q || second >= Q) {
        throw new MlKemError('encapsulation key contains a non-canonical coefficient');
      }
    }
    if (seed !== undefined && (!(seed instanceof Uint8Array) || seed.length !== 32)) {
      throw new MlKemError('encapsulation seed must be 32 bytes');
    }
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
    if (!(ct instanceof Uint8Array) || ct.length !== CT_BYTES) throw new MlKemError(`ciphertext must be ${CT_BYTES} bytes`);
    if (!(sk instanceof Uint8Array) || sk.length !== SK_BYTES) throw new MlKemError(`decapsulation key must be ${SK_BYTES} bytes`);
    // FIPS 203 §7.3 requires the stored hash to match the embedded public key.
    // A malformed secret key is an input error, unlike implicit rejection of a
    // correctly sized ciphertext that fails the re-encryption check.
    const publicKeyHash = sha3_256(sk.subarray(SK_CPA_BYTES, SK_CPA_BYTES + PK_BYTES));
    let hashDifference = 0;
    for (let i = 0; i < publicKeyHash.length; i++) {
      hashDifference |= publicKeyHash[i] ^ sk[SK_CPA_BYTES + PK_BYTES + i];
    }
    if (hashDifference !== 0) throw new MlKemError('decapsulation key hash mismatch');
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
