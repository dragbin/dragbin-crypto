import { beforeAll, describe, expect, it } from 'vitest';
import { createMlKem1024 } from '../src/mlkem/index.js';
import type { MlKemInterface } from '../src/mlkem/types.js';
import { hashPassword } from '../src/argon2.js';
import { decryptFile, encryptFile, encryptPrivateKey, generateKeyPair } from '../src/index.js';

const METADATA_SIZE = 10 * 1024;

function withMetadata(encryptedData: Uint8Array, metadata: unknown): Uint8Array {
  const result = encryptedData.slice();
  result.fill(0, 0, METADATA_SIZE);
  result.set(new TextEncoder().encode(JSON.stringify(metadata)));
  return result;
}

describe('ML-KEM boundary validation', () => {
  let kem: MlKemInterface;
  let publicKey: Uint8Array;
  let privateKey: Uint8Array;

  beforeAll(async () => {
    kem = await createMlKem1024();
    [publicKey, privateKey] = kem.deriveKeyPair(new Uint8Array(64).fill(7));
  });

  it.each([0, 1567, 1569])('rejects an encapsulation key of length %i', (length) => {
    expect(() => kem.encap(new Uint8Array(length))).toThrow('encapsulation key must be');
  });

  it.each([0, 31, 33])('rejects an encapsulation seed of length %i', (length) => {
    expect(() => kem.encap(publicKey, new Uint8Array(length))).toThrow('seed must be 32 bytes');
  });

  it.each([0, 1, 1022, 1023])('rejects coefficient q at polynomial position %i', (index) => {
    const malformed = publicKey.slice();
    const offset = Math.floor(index / 2) * 3;
    // Encode 3329 (q) into either packed 12-bit coefficient, preserving its neighbour.
    if (index % 2 === 0) {
      malformed[offset] = 0x01;
      malformed[offset + 1] = (malformed[offset + 1] & 0xf0) | 0x0d;
    } else {
      malformed[offset + 1] = (malformed[offset + 1] & 0x0f) | 0x10;
      malformed[offset + 2] = 0xd0;
    }
    expect(() => kem.encap(malformed)).toThrow('non-canonical coefficient');
  });

  it('rejects a secret key with a corrupt embedded public-key hash', () => {
    const [ciphertext] = kem.encap(publicKey);
    const malformed = privateKey.slice();
    malformed[3104] ^= 1;
    expect(() => kem.decap(ciphertext, malformed)).toThrow('hash mismatch');
  });

  it('rejects a secret key with a corrupt embedded public key', () => {
    const [ciphertext] = kem.encap(publicKey);
    const malformed = privateKey.slice();
    malformed[1536] ^= 1;
    expect(() => kem.decap(ciphertext, malformed)).toThrow('hash mismatch');
  });

  it('keeps implicit rejection for correctly sized but tampered ciphertexts', () => {
    const [ciphertext, secret] = kem.encap(publicKey);
    ciphertext[0] ^= 1;
    const rejectedSecret = kem.decap(ciphertext, privateKey);
    expect(rejectedSecret).toHaveLength(32);
    expect(rejectedSecret).not.toEqual(secret);
    expect(kem.decap(ciphertext, privateKey)).toEqual(rejectedSecret);
  });
});

describe('Argon2 invocation isolation', () => {
  it('keeps parallel derivations equivalent to isolated calls', async () => {
    const inputs = [
      { password: 'parallel-one', salt: new Uint8Array(16).fill(0x12) },
      { password: 'parallel-two', salt: new Uint8Array(16).fill(0x34) },
      { password: 'parallel-three', salt: new Uint8Array(16).fill(0x56) },
    ];
    const expected: Uint8Array[] = [];
    for (const input of inputs) expected.push(await hashPassword(input.password, input.salt));
    const actual = await Promise.all(inputs.map((input) => hashPassword(input.password, input.salt)));
    expect(actual).toEqual(expected);
  }, 30000);
});

describe('Encrypted file version and metadata validation', () => {
  const password = 'crypto-parser-regression';
  let encryptedData: Uint8Array;
  let encryptedPrivateKey: Uint8Array;
  let salt: Uint8Array;
  let iv: Uint8Array;
  let metadata: { kyberEncryptedSessionKey: string; version: string };

  beforeAll(async () => {
    const pair = await generateKeyPair();
    ({ encryptedPrivateKey, salt, iv } = await encryptPrivateKey(pair.privateKey, password));
    ({ encryptedData } = await encryptFile(new Uint8Array([1, 2, 3]), pair.publicKey));
    metadata = JSON.parse(new TextDecoder().decode(encryptedData.subarray(0, encryptedData.indexOf(0))));
  });

  it('decrypts authenticated format 1.1 by default', async () => {
    expect(await decryptFile(encryptedData, password, encryptedPrivateKey, salt, iv))
      .toEqual(new Uint8Array([1, 2, 3]));
  });

  it('rejects a combined version downgrade and removal of every chunk', async () => {
    const downgraded = withMetadata(encryptedData, { ...metadata, version: '1.0' }).subarray(0, METADATA_SIZE);
    await expect(decryptFile(downgraded, password, encryptedPrivateKey, salt, iv))
      .rejects.toThrow('explicit allowLegacy');
  });

  it.each(['0.9', '1.2', '2.0', '', null, 1.1])('rejects unsupported version %s even with legacy opt-in', async (version) => {
    const malformed = withMetadata(encryptedData, { ...metadata, version });
    await expect(decryptFile(malformed, password, encryptedPrivateKey, salt, iv, { allowLegacy: true }))
      .rejects.toThrow('Unsupported encrypted file version');
  });

  it('rejects missing version instead of guessing legacy mode', async () => {
    const malformed = withMetadata(encryptedData, { kyberEncryptedSessionKey: metadata.kyberEncryptedSessionKey });
    await expect(decryptFile(malformed, password, encryptedPrivateKey, salt, iv, { allowLegacy: true }))
      .rejects.toThrow('Unsupported encrypted file version');
  });

  it.each([null, [], 'header', 42])('rejects non-object metadata %s', async (header) => {
    await expect(decryptFile(withMetadata(encryptedData, header), password, encryptedPrivateKey, salt, iv))
      .rejects.toThrow('expected an object');
  });

  it.each([undefined, null, [], 42, ''])('rejects invalid ciphertext field %s', async (kyberEncryptedSessionKey) => {
    const malformed = withMetadata(encryptedData, { ...metadata, kyberEncryptedSessionKey });
    await expect(decryptFile(malformed, password, encryptedPrivateKey, salt, iv))
      .rejects.toThrow('missing kyberEncryptedSessionKey');
  });

  it('rejects wrong-sized KEM ciphertext before password processing', async () => {
    const malformed = withMetadata(encryptedData, { ...metadata, kyberEncryptedSessionKey: 'AQID' });
    await expect(decryptFile(malformed, password, new Uint8Array(0), new Uint8Array(0), new Uint8Array(0)))
      .rejects.toThrow('ML-KEM ciphertext must be 1568 bytes');
  });

  it('rejects chunks shorter than the GCM authentication tag', async () => {
    const malformed = encryptedData.slice();
    malformed.set([0, 0, 0, 15], METADATA_SIZE + 12);
    await expect(decryptFile(malformed, password, encryptedPrivateKey, salt, iv))
      .rejects.toThrow('shorter than the authentication tag');
  });

  it('rejects invalid UTF-8 in metadata rather than replacing bytes', async () => {
    const malformed = encryptedData.slice();
    malformed[1] = 0xff;
    await expect(decryptFile(malformed, password, encryptedPrivateKey, salt, iv)).rejects.toThrow();
  });
});
