import { decryptPrivateKey } from './decryption.js';
import { CHUNK_SIZE, MAX_CHUNK_CIPHERTEXT, METADATA_SIZE, checkChunkIndex,
  createFileEncryption, importFileDecryptionKey, openFileChunk, parseFileMetadata, sealFileChunk } from './fileFormat.js';
import { copyStreamBytes, StreamReader } from './streamReader.js';
import { bytesToNumber } from './utils.js';
import type { DecryptOptions, EncryptedFileStream } from './types.js';

/** Encrypt format 1.1 incrementally. Consumes input only when output is requested. */
export async function encryptFileStream(source: ReadableStream<Uint8Array>, publicKey: Uint8Array): Promise<EncryptedFileStream> {
  const recipient = copyStreamBytes(publicKey);
  const input = new StreamReader(source);
  try {
    let key: CryptoKey | undefined;
    let metadata: Uint8Array;
    let kyberEncryptedSessionKey: Uint8Array;
    ({ key, metadata, kyberEncryptedSessionKey } = await createFileEncryption(recipient));
    let index = 0;
    let headerSent = false;
    const encryptedStream = new ReadableStream<Uint8Array>({
      async pull(controller) {
        let part: Uint8Array | undefined;
        try {
          if (!headerSent) {
            headerSent = true;
            controller.enqueue(metadata);
            return;
          }
          checkChunkIndex(index);
          part = await input.read(CHUNK_SIZE);
          const final = !await input.hasMore();
          const encrypted = await sealFileChunk(key!, part, index++, final);
          if (input.disposed) return;
          controller.enqueue(encrypted);
          if (final) {
            key = undefined;
            await input.dispose();
            controller.close();
          }
        } catch (error) {
          if (!input.disposed) {
            key = undefined;
            controller.error(error);
            await input.dispose(error);
          }
        } finally { part?.fill(0); }
      },
      async cancel(reason) { key = undefined; await input.dispose(reason); },
    }, { highWaterMark: 0 });
    return { encryptedStream, kyberEncryptedSessionKey };
  } catch (error) { void input.dispose(error); throw error; }
  finally { recipient.fill(0); }
}

/**
 * Emit authenticated chunks. Successful EOF is required to establish completeness.
 * Stage output and commit only after pipeTo resolves; cancellation is not success.
 */
export async function decryptFileStream(source: ReadableStream<Uint8Array>, password: string,
  encryptedPrivateKey: Uint8Array, salt: Uint8Array, iv: Uint8Array,
  options: DecryptOptions = {}): Promise<ReadableStream<Uint8Array>> {
  const envelope = copyStreamBytes(encryptedPrivateKey);
  const keySalt = copyStreamBytes(salt);
  const keyIv = copyStreamBytes(iv);
  const policy = { allowLegacy: options.allowLegacy === true };
  const input = new StreamReader(source);
  let key: CryptoKey | undefined;
  let metadata: ReturnType<typeof parseFileMetadata>;
  let initialized = false;
  let initializing = false;
  let index = 0;
  const clearCredentials = () => { envelope.fill(0); keySalt.fill(0); keyIv.fill(0); };
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      let plaintext: Uint8Array | undefined;
      let privateKey: Uint8Array | undefined;
      try {
        if (!initialized) {
          initializing = true;
          try {
            metadata = parseFileMetadata(await input.read(METADATA_SIZE, true), policy);
            privateKey = await decryptPrivateKey(envelope, password, keySalt, keyIv);
            if (input.disposed) return;
            key = await importFileDecryptionKey(metadata.ciphertext, privateKey);
            initialized = true;
          } finally {
            initializing = false;
            clearCredentials();
            privateKey?.fill(0);
          }
          if (input.disposed) { key = undefined; return; }
        }
        if (!await input.hasMore()) {
          if (metadata.authenticated && index === 0) throw new Error('Invalid encrypted file: no chunks');
          key = undefined;
          await input.dispose();
          controller.close();
          return;
        }
        checkChunkIndex(index);
        const prefix = await input.read(16, true);
        const length = bytesToNumber(prefix.subarray(12));
        if (length < 16 || length > MAX_CHUNK_CIPHERTEXT) {
          throw new Error('Invalid encrypted file: stream chunk length must be 16..1040 bytes');
        }
        const encrypted = await input.read(length, true);
        const final = !await input.hasMore();
        plaintext = await openFileChunk(key!, prefix.subarray(0, 12), encrypted, index++, final, metadata.authenticated);
        if (input.disposed) return;
        controller.enqueue(plaintext);
        plaintext = undefined;
        if (final) {
          key = undefined;
          await input.dispose();
          controller.close();
        }
      } catch (error) {
        if (!input.disposed) {
          key = undefined;
          controller.error(error);
          await input.dispose(error);
        }
      } finally { plaintext?.fill(0); }
    },
    async cancel(reason) {
      key = undefined;
      if (!initializing) clearCredentials();
      await input.dispose(reason);
    },
  }, { highWaterMark: 0 });
}
