import { describe, it, expect } from 'vitest';
import { createMlKem1024 } from '../src/mlkem/index.js';
import { bytesToNumber, concatUint8Arrays, numberToBytes } from '../src/utils.js';

describe('ML-KEM decapsulation input checks', () => {
  it('should reject ciphertexts that are not exactly 1568 bytes', async () => {
    const kem = await createMlKem1024();
    const [pk, sk] = kem.generateKeyPair();
    const [ct, ss] = kem.encap(pk);

    expect(kem.decap(ct, sk)).toEqual(ss);

    const padded = new Uint8Array(ct.length + 8);
    padded.set(ct);
    expect(() => kem.decap(padded, sk)).toThrow();
    expect(() => kem.decap(ct.subarray(0, ct.length - 1), sk)).toThrow();
    expect(() => kem.decap(new Uint8Array(0), sk)).toThrow();
  });

  it('should reject decapsulation keys that are not exactly 3168 bytes', async () => {
    const kem = await createMlKem1024();
    const [pk, sk] = kem.generateKeyPair();
    const [ct] = kem.encap(pk);

    expect(() => kem.decap(ct, sk.subarray(0, sk.length - 1))).toThrow();
  });
});

describe('Utils', () => {
  it('should read 4-byte lengths as unsigned', () => {
    expect(bytesToNumber(new Uint8Array([0x80, 0, 0, 0]))).toBe(0x80000000);
    expect(bytesToNumber(new Uint8Array([0xff, 0xff, 0xff, 0xff]))).toBe(0xffffffff);
    expect(bytesToNumber(numberToBytes(1040))).toBe(1040);
  });

  it('should concatenate more arrays than the engine argument limit', () => {
    // One array per 1 KB chunk: 200 000 arrays is what a ~195 MB file produces.
    const parts = new Array<Uint8Array>(200_000).fill(new Uint8Array([7]));
    const out = concatUint8Arrays(parts);

    expect(out.length).toBe(200_000);
    expect(out[199_999]).toBe(7);
  });
});
