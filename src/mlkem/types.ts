/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
export interface MlKemInterface {
  generateKeyPair(): [Uint8Array, Uint8Array];
  deriveKeyPair(seed: Uint8Array): [Uint8Array, Uint8Array];
  encap(pk: Uint8Array, seed?: Uint8Array): [Uint8Array, Uint8Array];
  decap(ct: Uint8Array, sk: Uint8Array): Uint8Array;
}
