import { kyberEncapsulate, decryptWithKyber } from './kyber.js';
import { base64ToBytes, bytesToBase64, chunkAAD, concatUint8Arrays, generateIV, numberToBytes } from './utils.js';
import type { DecryptOptions, FileMetadata } from './types.js';

export const METADATA_SIZE = 10 * 1024;
export const CHUNK_SIZE = 1024;
export const MAX_CHUNK_CIPHERTEXT = CHUNK_SIZE + 16;

export function parseFileMetadata(header: Uint8Array, options: DecryptOptions) {
  let end = header.indexOf(0);
  if (end === -1) end = header.length;
  const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(header.subarray(0, end)));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid metadata: expected an object');
  }
  const metadata = parsed as Partial<FileMetadata>;
  if (typeof metadata.kyberEncryptedSessionKey !== 'string' || !metadata.kyberEncryptedSessionKey) {
    throw new Error('Invalid metadata: missing kyberEncryptedSessionKey');
  }
  if (metadata.version !== '1.1' && metadata.version !== '1.0') throw new Error('Unsupported encrypted file version');
  if (metadata.version === '1.0' && options.allowLegacy !== true) {
    throw new Error('Legacy file format requires explicit allowLegacy opt-in');
  }
  const ciphertext = base64ToBytes(metadata.kyberEncryptedSessionKey);
  if (ciphertext.length !== 1568) throw new Error('Invalid metadata: ML-KEM ciphertext must be 1568 bytes');
  return { ciphertext, authenticated: metadata.version === '1.1' };
}

export async function createFileEncryption(publicKey: Uint8Array) {
  const { ciphertext: kyberEncryptedSessionKey, secret } = await kyberEncapsulate(publicKey);
  try {
    const key = await crypto.subtle.importKey('raw', secret as any, 'AES-GCM', false, ['encrypt']);
    const metadata = new Uint8Array(METADATA_SIZE);
    metadata.set(new TextEncoder().encode(JSON.stringify({
      kyberEncryptedSessionKey: bytesToBase64(kyberEncryptedSessionKey), version: '1.1',
    })));
    return { key, metadata, kyberEncryptedSessionKey };
  } finally { secret.fill(0); }
}

export async function importFileDecryptionKey(ciphertext: Uint8Array, privateKey: Uint8Array): Promise<CryptoKey> {
  const raw = await decryptWithKyber(ciphertext, privateKey);
  try { return await crypto.subtle.importKey('raw', raw as any, 'AES-GCM', false, ['decrypt']); }
  finally { raw.fill(0); }
}

export function checkChunkIndex(index: number): void {
  if (!Number.isSafeInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error('File exceeds the format 1.1 chunk index limit');
  }
}

export async function sealFileChunk(key: CryptoKey, chunk: Uint8Array, index: number, final: boolean): Promise<Uint8Array> {
  checkChunkIndex(index);
  const iv = generateIV();
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as any,
    additionalData: chunkAAD(index, final) as any }, key, chunk as any));
  return concatUint8Arrays([iv, numberToBytes(encrypted.length), encrypted]);
}

export async function openFileChunk(key: CryptoKey, iv: Uint8Array, ciphertext: Uint8Array,
  index: number, final: boolean, authenticated: boolean): Promise<Uint8Array> {
  checkChunkIndex(index);
  const params: AesGcmParams = { name: 'AES-GCM', iv: iv as any };
  if (authenticated) params.additionalData = chunkAAD(index, final) as any;
  return new Uint8Array(await crypto.subtle.decrypt(params, key, ciphertext as any));
}
