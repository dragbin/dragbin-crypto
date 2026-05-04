import { describe, it, expect } from 'vitest';
import {
  generateKeyPair,
  encryptFile,
  decryptFile,
  encryptPrivateKey,
  decryptPrivateKey,
} from '../src/index.js';

describe('Integration Tests', () => {
  it('should complete full round-trip: encrypt and decrypt', async () => {
    // 1. Generate key pair
    const { publicKey, privateKey } = await generateKeyPair();

    // 2. Create test file
    const originalFile = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);

    // 3. Encrypt private key with password
    const password = 'mySecurePassword123';
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    // 4. Encrypt file
    const { encryptedData } = await encryptFile(originalFile, publicKey);

    // 5. Decrypt file
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    // 6. Verify match
    expect(decryptedFile).toEqual(originalFile);
  });

  it('should handle 1 KB file', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = new Uint8Array(1024);
    crypto.getRandomValues(originalFile);

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(originalFile, publicKey);
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    expect(decryptedFile).toEqual(originalFile);
  });

  it('should handle 100 KB file', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = new Uint8Array(100 * 1024);
    // Fill in chunks due to crypto.getRandomValues 65KB limit
    for (let i = 0; i < originalFile.length; i += 65536) {
      const chunk = originalFile.subarray(i, Math.min(i + 65536, originalFile.length));
      crypto.getRandomValues(chunk);
    }

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(originalFile, publicKey);
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    expect(decryptedFile).toEqual(originalFile);
  }, 30000); // Increase timeout for large files

  it('should handle 1 MB file', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = new Uint8Array(1024 * 1024);
    // Fill in chunks due to crypto.getRandomValues 65KB limit
    for (let i = 0; i < originalFile.length; i += 65536) {
      const chunk = originalFile.subarray(i, Math.min(i + 65536, originalFile.length));
      crypto.getRandomValues(chunk);
    }

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(originalFile, publicKey);
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    expect(decryptedFile).toEqual(originalFile);
  }, 60000); // Increase timeout for large files

  it('should handle empty file', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = new Uint8Array(0);

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(originalFile, publicKey);
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    expect(decryptedFile).toEqual(originalFile);
  });

  it('should handle file with single byte', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = new Uint8Array([42]);

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(originalFile, publicKey);
    const decryptedFile = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);

    expect(decryptedFile).toEqual(originalFile);
  });

  it('should verify ciphertext does not leak plaintext bytes and survives byte-level tamper detection', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'tamperTestPassword123';

    // 4 KB of distinctive plaintext so a real leak would be detectable as a
    // contiguous byte run inside the ciphertext.
    const original = new Uint8Array(4096);
    for (let i = 0; i < original.length; i++) original[i] = (i * 37 + 11) & 0xff;

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(original, publicKey);

    // Sanity: ciphertext payload (after the 10 KB metadata header) must not
    // contain any 32-byte slice of the plaintext verbatim.
    const METADATA_SIZE = 10 * 1024;
    const body = encryptedData.subarray(METADATA_SIZE);
    function bodyContains(needle: Uint8Array): boolean {
      outer: for (let i = 0; i + needle.length <= body.length; i++) {
        for (let j = 0; j < needle.length; j++) {
          if (body[i + j] !== needle[j]) continue outer;
        }
        return true;
      }
      return false;
    }
    for (let off = 0; off + 32 <= original.length; off += 256) {
      const slice = original.subarray(off, off + 32);
      expect(bodyContains(slice)).toBe(false);
    }

    // Round-trip must still match.
    const decrypted = await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv);
    expect(decrypted).toEqual(original);

    // Flipping a single bit anywhere in an encrypted chunk must cause the
    // AES-GCM authentication tag to reject the file. This proves we have real
    // authenticated encryption, not just obfuscation.
    const tampered = new Uint8Array(encryptedData);
    tampered[METADATA_SIZE + 100] ^= 0x01;
    await expect(
      decryptFile(tampered, password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow();

    // Flipping a byte inside the metadata header must also cause failure
    // (the JSON either fails to parse or the embedded KEM ciphertext fails decap).
    const tamperedMeta = new Uint8Array(encryptedData);
    tamperedMeta[200] ^= 0xff;
    await expect(
      decryptFile(tamperedMeta, password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow();
  });

  it('should verify private key can be decrypted and used', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    // Encrypt private key
    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);

    // Decrypt private key
    const decryptedPrivateKey = await decryptPrivateKey(
      encryptedPrivateKey,
      password,
      salt,
      iv,
    );

    // Use decrypted private key to decrypt a file
    const originalFile = new Uint8Array([1, 2, 3]);
    const { encryptedData } = await encryptFile(originalFile, publicKey);

    // Re-encrypt the decrypted private key for use in decryptFile
    const { encryptedPrivateKey: reEncryptedKey, salt: newSalt, iv: newIv } =
      await encryptPrivateKey(decryptedPrivateKey, password);

    const decryptedFile = await decryptFile(
      encryptedData,
      password,
      reEncryptedKey,
      newSalt,
      newIv,
    );

    expect(decryptedFile).toEqual(originalFile);
  });
});
