/**
 * File decryption using Kyber + AES-GCM
 */

import { decryptWithKyber } from './kyber.js';
import { deriveKeyFromPassword } from './keyDerivation.js';
import { base64ToBytes, bytesToNumber, concatUint8Arrays, chunkAAD } from './utils.js';
import type { DecryptOptions } from './types.js';

/**
 * Fixed size for metadata header (10 KB)
 */
const METADATA_SIZE = 10 * 1024;

/**
 * Metadata format in encrypted files
 */
interface FileMetadata {
  kyberEncryptedSessionKey: string; // Base64-encoded
  version: string;
}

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

  // Step 1: Extract and parse metadata
  const metadataBuffer = encryptedData.subarray(0, METADATA_SIZE);
  let metadataEnd = metadataBuffer.indexOf(0);
  if (metadataEnd === -1) {
    metadataEnd = metadataBuffer.length;
  }

  const metadataString = new TextDecoder('utf-8', { fatal: true }).decode(metadataBuffer.subarray(0, metadataEnd));
  const parsed: unknown = JSON.parse(metadataString);
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid metadata: expected an object');
  }
  const metadata = parsed as Partial<FileMetadata>;
  if (typeof metadata.kyberEncryptedSessionKey !== 'string' || !metadata.kyberEncryptedSessionKey) {
    throw new Error('Invalid metadata: missing kyberEncryptedSessionKey');
  }
  if (metadata.version !== '1.1' && metadata.version !== '1.0') {
    throw new Error('Unsupported encrypted file version');
  }
  if (metadata.version === '1.0' && options.allowLegacy !== true) {
    throw new Error('Legacy file format requires explicit allowLegacy opt-in');
  }
  const kyberEncryptedSessionKey = base64ToBytes(metadata.kyberEncryptedSessionKey);
  if (kyberEncryptedSessionKey.length !== 1568) {
    throw new Error('Invalid metadata: ML-KEM ciphertext must be 1568 bytes');
  }

  // Step 2: Decrypt Kyber private key
  const privateKey = await decryptPrivateKey(encryptedPrivateKey, password, salt, iv);

  // Step 3: Decrypt session key
  const rawSessionKey = await decryptWithKyber(kyberEncryptedSessionKey, privateKey);

  // Import session key for AES-GCM
  const sessionKey = await crypto.subtle.importKey(
    'raw',
    rawSessionKey as any,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  );

  // Step 4: Decrypt file chunks
  // Format 1.1 authenticates each chunk's index and final flag. Legacy 1.0
  // requires explicit opt-in: its header alone cannot distinguish a genuine
  // empty file from a downgraded 1.1 file with every chunk removed.
  const authenticated = metadata.version === '1.1';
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

    const params: AesGcmParams = { name: 'AES-GCM', iv: chunkIv as any };
    if (authenticated) {
      params.additionalData = chunkAAD(index++, offset === encryptedData.length) as any;
    }

    const decryptedChunk = await crypto.subtle.decrypt(params, sessionKey, encryptedChunk as any);
    decryptedChunks.push(new Uint8Array(decryptedChunk));
  }

  // encryptFile (1.1) always writes at least one chunk, even for an empty file
  if (authenticated && index === 0) {
    throw new Error('Invalid encrypted file: no chunks');
  }

  // Step 5: Combine all decrypted chunks
  return concatUint8Arrays(decryptedChunks);
}
