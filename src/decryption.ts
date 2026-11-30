/**
 * File decryption using Kyber + AES-GCM
 */

import { deriveKeyFromPassword } from './keyDerivation.js';
import { bytesToNumber, concatUint8Arrays } from './utils.js';
import { METADATA_SIZE, importFileDecryptionKey, openFileChunk, parseFileMetadata } from './fileFormat.js';
import type { DecryptOptions } from './types.js';

/**
 * Decrypt a Kyber private key using password
 *
 * Process:
 * 1. Derive AES-GCM key from password + salt using Argon2id + HKDF
 * 2. Decrypt the encrypted private key using AES-GCM
 *
 * @param encryptedPrivateKey - Encrypted Kyber private key
 * @param password - Password used to protect the private key
 * @param salt - Salt used for key derivation (16 bytes)
 * @param iv - Initialization vector for AES-GCM (12 bytes)
 * @returns Decrypted Kyber private key (3168 bytes)
 *
 * @example
 * ```typescript
 * // After encrypting a private key with encryptPrivateKey...
 * const privateKey = await decryptPrivateKey(
 *   encryptedPrivateKey,
 *   'mySecurePassword123',
 *   salt,
 *   iv
 * );
 * ```
 */
export async function decryptPrivateKey(
  encryptedPrivateKey: Uint8Array,
  password: string,
  salt: Uint8Array,
  iv: Uint8Array,
): Promise<Uint8Array> {
  if (salt.length !== 16) {
    throw new Error('Salt must be exactly 16 bytes');
  }
  if (iv.length !== 12) {
    throw new Error('IV must be exactly 12 bytes');
  }

  const { key } = await deriveKeyFromPassword(password, salt);

  const decryptedData = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as any },
    key,
    encryptedPrivateKey as any,
  );

  return new Uint8Array(decryptedData);
}

/**
 * Decrypt an encrypted file
 *
 * Process:
 * 1. Extract and parse metadata (first 10KB)
 * 2. Decrypt Kyber private key using password
 * 3. Decrypt session key using Kyber private key
 * 4. Decrypt file chunks using session key
 * 5. Combine chunks into original file
 *
 * @param encryptedData - Complete encrypted file (metadata + chunks)
 * @param password - Password to decrypt the Kyber private key
 * @param encryptedPrivateKey - Encrypted Kyber private key
 * @param salt - Salt for password key derivation (16 bytes)
 * @param iv - IV for private key decryption (12 bytes)
 * @param options - Explicit legacy-format opt-in; defaults to authenticated format 1.1 only
 * @returns Decrypted file data
 *
 * @example
 * ```typescript
 * // Download encrypted file from storage
 * const encryptedFile = new Uint8Array([...]); // From storage
 *
 * // Decrypt with stored credentials
 * const decryptedFile = await decryptFile(
 *   encryptedFile,
 *   'mySecurePassword123',
 *   encryptedPrivateKey,
 *   salt,
 *   iv
 * );
 *
 * // Save or use decrypted file
 * ```
 */
export async function decryptFile(
  encryptedData: Uint8Array,
  password: string,
  encryptedPrivateKey: Uint8Array,
  salt: Uint8Array,
  iv: Uint8Array,
  options: DecryptOptions = {},
): Promise<Uint8Array> {
  if (encryptedData.length < METADATA_SIZE) {
    throw new Error('Invalid encrypted file: too small');
  }

  const { ciphertext, authenticated } = parseFileMetadata(encryptedData.subarray(0, METADATA_SIZE), options);
  const privateKey = await decryptPrivateKey(encryptedPrivateKey, password, salt, iv);
  let sessionKey: CryptoKey;
  try { sessionKey = await importFileDecryptionKey(ciphertext, privateKey); }
  finally { privateKey.fill(0); }

  const decryptedChunks: Uint8Array[] = [];
  let offset = METADATA_SIZE;
  let index = 0;

  while (offset < encryptedData.length) {
    if (offset + 12 > encryptedData.length) {
      throw new Error('Invalid encrypted file: incomplete IV');
    }
    const chunkIv = encryptedData.subarray(offset, offset + 12);
    offset += 12;

    if (offset + 4 > encryptedData.length) {
      throw new Error('Invalid encrypted file: incomplete length');
    }
    const chunkLength = bytesToNumber(encryptedData.subarray(offset, offset + 4));
    offset += 4;

    if (chunkLength < 16) {
      throw new Error('Invalid encrypted file: chunk is shorter than the authentication tag');
    }

    if (offset + chunkLength > encryptedData.length) {
      throw new Error('Invalid encrypted file: incomplete chunk');
    }
    const encryptedChunk = encryptedData.subarray(offset, offset + chunkLength);
    offset += chunkLength;

    decryptedChunks.push(await openFileChunk(sessionKey, chunkIv, encryptedChunk,
      index++, offset === encryptedData.length, authenticated));
  }

  // encryptFile (1.1) always writes at least one chunk, even for an empty file
  if (authenticated && index === 0) {
    throw new Error('Invalid encrypted file: no chunks');
  }

  // Step 5: Combine all decrypted chunks
  return concatUint8Arrays(decryptedChunks);
}
