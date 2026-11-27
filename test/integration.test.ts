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

  it.each([1023, 1024, 1025, 2048, 2049])('preserves every byte across chunk boundaries (%i bytes)', async (size) => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';

    const originalFile = Uint8Array.from({ length: size }, (_, i) => (i * 31 + 7) & 0xff);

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

  it('omits a sampled plaintext pattern and rejects selected ciphertext mutations', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'tamperTestPassword123';

    // 4 KB of distinctive plaintext so a real leak would be detectable as a
    // contiguous byte run inside the ciphertext.
    const original = new Uint8Array(4096);
    for (let i = 0; i < original.length; i++) original[i] = (i * 37 + 11) & 0xff;

    const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(privateKey, password);
    const { encryptedData } = await encryptFile(original, publicKey);

    // Regression smoke check only: sampled plaintext absence cannot prove
    // confidentiality. The repeated pattern intentionally has one 32-byte sample.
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

    // A selected payload mutation must fail authentication.
    const tampered = new Uint8Array(encryptedData);
    tampered[METADATA_SIZE + 100] ^= 0x01;
    await expect(
      decryptFile(tampered, password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow();

    // This selected header mutation must be rejected. It does not establish
    // authentication of every header byte (for example, unused padding).
    const tamperedMeta = new Uint8Array(encryptedData);
    tamperedMeta[200] ^= 0xff;
    await expect(
      decryptFile(tamperedMeta, password, encryptedPrivateKey, salt, iv),
    ).rejects.toThrow();
  });

  it('rotates the wrapping password without re-encrypting stored files', async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const password = 'testPassword123';
    const newPassword = 'differentPassword456';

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

    // Rewrap the same private key under a genuinely different password.
    const { encryptedPrivateKey: reEncryptedKey, salt: newSalt, iv: newIv } =
      await encryptPrivateKey(decryptedPrivateKey, newPassword);

    const decryptedFile = await decryptFile(
      encryptedData,
      newPassword,
      reEncryptedKey,
      newSalt,
      newIv,
    );

    expect(decryptedFile).toEqual(originalFile);
    await expect(decryptPrivateKey(reEncryptedKey, password, newSalt, newIv)).rejects.toThrow();

    // Rotation does not revoke copies of the previous envelope. Deleting old
    // server records is an integration responsibility outside this package.
    expect(await decryptPrivateKey(encryptedPrivateKey, password, salt, iv)).toEqual(privateKey);
  });
});
