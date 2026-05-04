/**
 * ML-KEM 1024 (FIPS 203) wrapper — pure TypeScript, no WASM dependency.
 */

import { createMlKem1024 } from './mlkem/index.js';
import type { MlKemInterface } from './mlkem/types.js';
import type { KyberKeyPair } from './types.js';

// Lazy-initialized singleton: setup runs once, all subsequent operations are sync.
let mlkemInstance: Promise<MlKemInterface> | null = null;

async function getMlKem(): Promise<MlKemInterface> {
  if (!mlkemInstance) {
    mlkemInstance = createMlKem1024();
  }
  return mlkemInstance;
}

/**
 * Generate an ML-KEM 1024 key pair for post-quantum key encapsulation.
 * @returns Key pair with public key (1568 bytes) and private key (3168 bytes)
 */
export async function generateKyberKeyPair(): Promise<KyberKeyPair> {
  const mlkem = await getMlKem();
  const [publicKey, privateKey] = mlkem.generateKeyPair();
  return { publicKey, privateKey };
}

/**
 * Perform ML-KEM encapsulation — generates a shared secret and ciphertext.
 * @param publicKey - ML-KEM public key (1568 bytes)
 * @returns Ciphertext (1568 bytes) and shared secret (32 bytes)
 */
export async function kyberEncapsulate(
  publicKey: Uint8Array,
): Promise<{ ciphertext: Uint8Array; secret: Uint8Array }> {
  if (publicKey.length !== 1568) {
    throw new Error('Invalid ML-KEM public key size. Expected 1568 bytes.');
  }

  const mlkem = await getMlKem();
  const [ciphertext, secret] = mlkem.encap(publicKey);
  return { ciphertext, secret };
}

/**
 * Perform ML-KEM decapsulation — recovers the shared secret from a ciphertext.
 * @param ciphertext - Ciphertext from encapsulation (1568 bytes)
 * @param privateKey - ML-KEM private key (3168 bytes)
 * @returns Shared secret (32 bytes)
 */
export async function kyberDecapsulate(
  ciphertext: Uint8Array,
  privateKey: Uint8Array,
): Promise<Uint8Array> {
  if (privateKey.length !== 3168) {
    throw new Error('Invalid ML-KEM private key size. Expected 3168 bytes.');
  }

  const mlkem = await getMlKem();
  return mlkem.decap(ciphertext, privateKey);
}

/**
 * @deprecated Use kyberEncapsulate instead.
 */
export async function encryptWithKyber(
  publicKey: Uint8Array,
  _data?: Uint8Array,
): Promise<Uint8Array> {
  if (publicKey.length !== 1568) {
    throw new Error('Invalid ML-KEM public key size. Expected 1568 bytes.');
  }

  const mlkem = await getMlKem();
  const [ciphertext] = mlkem.encap(publicKey);
  return ciphertext;
}

/**
 * @deprecated Use kyberDecapsulate instead.
 */
export async function decryptWithKyber(
  ciphertext: Uint8Array,
  privateKey: Uint8Array,
): Promise<Uint8Array> {
  return kyberDecapsulate(ciphertext, privateKey);
}
