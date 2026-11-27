import { describe, it, expect } from 'vitest';
import { deriveKeyFromPassword } from '../src/index.js';
import { generateSalt } from '../src/index.js';
import { hashPassword } from '../src/argon2.js';

// Independently generated with Python cryptography 50.0.2 (OpenSSL), not this
// package's WASM. Reproduce with Argon2id(length=32, iterations=3, lanes=4,
// memory_cost=65536, salt=bytes.hex().encode('ascii')), then HKDF-SHA256 with
// length=32, salt=b'', info=b'dragbin-argon2-aes'. Legacy salts are ASCII hex,
// not raw bytes; changing this would make existing encrypted keys unreadable.
const VECTORS = [
  {
    password: 'pāssword🔐',
    salt: '000102030405060708090a0b0c0d0e0f',
    argon2: 'bf2d2fbe71079acad93f1cba5919e8699709f3b4fd93f6dcbf99c08904357fa3',
    aes: 'e5a829b348b4187cf187152a46aa1959c705efcbf8e686411b0953da2ee69118',
  },
  {
    password: 'one\u0000two',
    salt: '101112131415161718191a1b1c1d1e1f',
    argon2: '2ed03a7d003fc5c90043bbf9a90828a77b397745f56d9edc50b9d8d575bdb1fb',
    aes: '8de74c367306727313926078effb6eabdbc4593ed8f9522deb988ae8e36d9686',
  },
];

describe('Argon2id Password Hashing', () => {
  it('should derive a key from password and salt', async () => {
    const password = 'testPassword123';
    const salt = generateSalt();

    const { key, salt: returnedSalt } = await deriveKeyFromPassword(password, salt);

    expect(key).toBeInstanceOf(CryptoKey);
    expect(key.type).toBe('secret');
    expect(key.algorithm).toEqual({ name: 'AES-GCM', length: 256 });
    expect(key.usages).toEqual(['encrypt', 'decrypt']);
    expect(returnedSalt).toEqual(salt);
  });

  it('should generate salt if not provided', async () => {
    const password = 'testPassword123';

    const { key, salt } = await deriveKeyFromPassword(password);

    expect(key).toBeInstanceOf(CryptoKey);
    expect(salt).toBeInstanceOf(Uint8Array);
    expect(salt.length).toBe(16);
  });

  it('should produce the same key for same password and salt', async () => {
    const password = 'testPassword123';
    const salt = generateSalt();

    const { key: key1 } = await deriveKeyFromPassword(password, salt);
    const { key: key2 } = await deriveKeyFromPassword(password, salt);

    // Export both keys to compare
    const rawKey1 = await crypto.subtle.exportKey('raw', key1);
    const rawKey2 = await crypto.subtle.exportKey('raw', key2);

    expect(new Uint8Array(rawKey1)).toEqual(new Uint8Array(rawKey2));
  });

  it('should produce different keys for different salts', async () => {
    const password = 'testPassword123';
    const salt1 = generateSalt();
    const salt2 = generateSalt();

    const { key: key1 } = await deriveKeyFromPassword(password, salt1);
    const { key: key2 } = await deriveKeyFromPassword(password, salt2);

    const rawKey1 = await crypto.subtle.exportKey('raw', key1);
    const rawKey2 = await crypto.subtle.exportKey('raw', key2);

    expect(new Uint8Array(rawKey1)).not.toEqual(new Uint8Array(rawKey2));
  });

  it('should produce different keys for different passwords', async () => {
    const salt = generateSalt();
    const password1 = 'testPassword123';
    const password2 = 'differentPassword456';

    const { key: key1 } = await deriveKeyFromPassword(password1, salt);
    const { key: key2 } = await deriveKeyFromPassword(password2, salt);

    const rawKey1 = await crypto.subtle.exportKey('raw', key1);
    const rawKey2 = await crypto.subtle.exportKey('raw', key2);

    expect(new Uint8Array(rawKey1)).not.toEqual(new Uint8Array(rawKey2));
  });

  it.each(VECTORS)('matches independent Argon2id and HKDF vectors for $salt', async (vector) => {
    const salt = new Uint8Array(Buffer.from(vector.salt, 'hex'));
    expect(Buffer.from(await hashPassword(vector.password, salt)).toString('hex')).toBe(vector.argon2);
    const { key } = await deriveKeyFromPassword(vector.password, salt);
    expect(Buffer.from(await crypto.subtle.exportKey('raw', key)).toString('hex')).toBe(vector.aes);
  });

  it('keeps concurrent password derivations independent', async () => {
    const results = await Promise.all(VECTORS.map(async (vector) => {
      const { key } = await deriveKeyFromPassword(
        vector.password,
        new Uint8Array(Buffer.from(vector.salt, 'hex')),
      );
      return Buffer.from(await crypto.subtle.exportKey('raw', key)).toString('hex');
    }));
    expect(results).toEqual(VECTORS.map((vector) => vector.aes));
  });

  it.each([0, 8, 15, 17, 32])('rejects a %i-byte salt', async (size) => {
    await expect(deriveKeyFromPassword('password', new Uint8Array(size)))
      .rejects.toThrow('Salt must be exactly 16 bytes');
  });
});
