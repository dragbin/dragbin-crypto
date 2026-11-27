import { describe, it, expect } from 'vitest';
import { createMlKem1024 } from '../src/mlkem/index.js';
import { generateKeyPair, encryptFile, decryptFile, encryptPrivateKey } from '../src/index.js';
import { kyberEncapsulate } from '../src/kyber.js';
import { bytesToBase64, bytesToNumber, concatUint8Arrays, numberToBytes } from '../src/utils.js';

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

describe('Chunk authentication (format 1.1)', () => {
  const METADATA_SIZE = 10 * 1024;
  const CHUNK = 12 + 4 + 1024 + 16; // IV + length + ciphertext + GCM tag
  const password = 'testPassword123';

  it('should reject reordered, dropped, duplicated and appended chunks', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    const original = new Uint8Array(3 * 1024);
    original.fill(0xaa, 0, 1024);
    original.fill(0xbb, 1024, 2048);
    original.fill(0xcc, 2048);

    const { encryptedData } = await encryptFile(original, publicKey);
    const header = encryptedData.subarray(0, METADATA_SIZE);
    const chunk = (i: number) =>
      encryptedData.subarray(METADATA_SIZE + i * CHUNK, METADATA_SIZE + (i + 1) * CHUNK);
    const decrypt = (parts: Uint8Array[]) =>
      decryptFile(concatUint8Arrays(parts), password, encryptedPrivateKey, salt, iv);

    expect(await decrypt([header, chunk(0), chunk(1), chunk(2)])).toEqual(original);

    await expect(decrypt([header, chunk(2), chunk(1), chunk(0)])).rejects.toThrow(); // reordered
    await expect(decrypt([header, chunk(0), chunk(1)])).rejects.toThrow(); // truncated
    await expect(decrypt([header])).rejects.toThrow(); // all chunks dropped
    await expect(decrypt([header, chunk(0), chunk(0), chunk(1), chunk(2)])).rejects.toThrow(); // duplicated
    await expect(decrypt([header, chunk(0), chunk(1), chunk(2), chunk(2)])).rejects.toThrow(); // appended
  }, 60000);

  it('should round-trip an empty file but reject a header with no chunks', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    const { encryptedData } = await encryptFile(new Uint8Array(0), publicKey);
    expect(encryptedData.length).toBeGreaterThan(METADATA_SIZE);

    const decrypted = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);
    expect(decrypted.length).toBe(0);

    await expect(
      decryptFile(encryptedData.subarray(0, METADATA_SIZE), password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow('no chunks');
  });

  it('should still decrypt legacy 1.0 files (no additional data)', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    // Build a file exactly as encryptFile 1.0 did.
    const original = new Uint8Array(1500).map((_, i) => (i * 31) & 0xff);
    const { ciphertext, secret } = await kyberEncapsulate(publicKey);
    const key = await crypto.subtle.importKey('raw', new Uint8Array(secret), { name: 'AES-GCM' }, false, ['encrypt']);

    const header = new Uint8Array(METADATA_SIZE);
    header.set(
      new TextEncoder().encode(
        JSON.stringify({ kyberEncryptedSessionKey: bytesToBase64(ciphertext), version: '1.0' }),
      ),
    );

    const parts: Uint8Array[] = [header];
    for (let offset = 0; offset < original.length; offset += 1024) {
      const chunkIv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: chunkIv },
          key,
          original.subarray(offset, offset + 1024),
        ),
      );
      parts.push(chunkIv, numberToBytes(encrypted.length), encrypted);
    }

    const decrypted = await decryptFile(
      concatUint8Arrays(parts),
      password,
      encryptedPrivateKey,
      salt,
      iv,
      { allowLegacy: true },
    );
    expect(decrypted).toEqual(original);
  });

  it('should reject a 1.1 file whose header is rewritten to 1.0', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    const { encryptedData } = await encryptFile(new Uint8Array([1, 2, 3]), publicKey);
    const downgraded = new Uint8Array(encryptedData);
    const json = new TextDecoder().decode(downgraded.subarray(0, downgraded.indexOf(0)));
    expect(json).toContain('"version":"1.1"');
    downgraded.set(new TextEncoder().encode(json.replace('"version":"1.1"', '"version":"1.0"')));

    await expect(
      decryptFile(downgraded, password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow();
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
