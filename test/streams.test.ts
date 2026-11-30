import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { decryptFile, decryptFileStream, encryptFile, encryptFileStream } from '../src/index.js';
import { concatUint8Arrays } from '../src/utils.js';

const directory = new URL('./fixtures/historical/format-1.1/', import.meta.url);
const manifest = JSON.parse(readFileSync(new URL('manifest.json', directory), 'utf8'));
const fixture = (name: string) => new Uint8Array(readFileSync(new URL(name, directory)));
const publicKey = fixture('public-key.bin');
const envelope = fixture('encrypted-private-key.bin');
const salt = fixture('salt.bin');
const iv = fixture('iv.bin');
const password: string = manifest.password;
const decrypt = (bytes: Uint8Array) => decryptFile(bytes, password, envelope, salt, iv);
const decryptStream = (source: ReadableStream<Uint8Array>) => decryptFileStream(source, password, envelope, salt, iv);

function source(bytes: Uint8Array, fragment = 97): ReadableStream<Uint8Array> {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset === bytes.length) { controller.close(); return; }
      controller.enqueue(bytes.subarray(offset, offset += Math.min(fragment, bytes.length - offset)));
    },
  }, { highWaterMark: 0 });
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  await stream.pipeTo(new WritableStream({ write(part) { parts.push(part); } }));
  return concatUint8Arrays(parts);
}

describe('format 1.1 file streams', () => {
  it.each([0, 1, 1023, 1024, 1025, 5121])('interoperates with buffered readers and writers (%i bytes)', async length => {
    const plaintext = Uint8Array.from({ length }, (_, i) => (i * 13) & 255);
    const old = await encryptFile(plaintext, publicKey);
    expect(await collect(await decryptStream(source(old.encryptedData, 1)))).toEqual(plaintext);
    const streamed = await encryptFileStream(source(plaintext, 31), publicKey);
    const encrypted = await collect(streamed.encryptedStream);
    expect(await decrypt(encrypted)).toEqual(plaintext);
    expect(await collect(await decryptStream(source(encrypted, 13)))).toEqual(plaintext);
    const metadata = JSON.parse(new TextDecoder().decode(encrypted.subarray(0, encrypted.indexOf(0))));
    expect(metadata.version).toBe('1.1');
    expect(Buffer.from(metadata.kyberEncryptedSessionKey, 'base64')).toEqual(Buffer.from(streamed.kyberEncryptedSessionKey));
  });

  it.each(['1.0', '1.1'])('decodes frozen historical %s files and empty files', async version => {
    const base = new URL(`./fixtures/historical/format-${version}/`, import.meta.url);
    const load = (file: string) => new Uint8Array(readFileSync(new URL(file, base)));
    const info = JSON.parse(readFileSync(new URL('manifest.json', base), 'utf8'));
    const options = version === '1.0' ? { allowLegacy: true } : {};
    for (const file of ['file.bin', 'empty-file.bin']) {
      const result = await decryptFileStream(source(load(file)), info.password,
        load('encrypted-private-key.bin'), load('salt.bin'), load('iv.bin'), options);
      expect(await collect(result)).toEqual(file === 'file.bin' ? load('plaintext.bin') : new Uint8Array());
    }
    if (version === '1.0') {
      const input = source(load('file.bin'));
      await expect(collect(await decryptFileStream(input, info.password,
        load('encrypted-private-key.bin'), load('salt.bin'), load('iv.bin')))).rejects.toThrow('explicit allowLegacy');
      expect(input.locked).toBe(false);
    }
  });

  let encrypted: Uint8Array;
  beforeAll(async () => { encrypted = (await encryptFile(new Uint8Array(3073).fill(7), publicKey)).encryptedData; });

  it('rejects tampering, truncation, trailing bytes, reordered and spliced records', async () => {
    const tampered = encrypted.slice(); tampered[tampered.length - 1] ^= 1;
    const reordered = encrypted.slice();
    reordered.set(encrypted.subarray(10240 + 1056, 10240 + 2112), 10240);
    reordered.set(encrypted.subarray(10240, 10240 + 1056), 10240 + 1056);
    const other = (await encryptFile(new Uint8Array(3073).fill(8), publicKey)).encryptedData;
    const spliced = encrypted.slice(); spliced.set(other.subarray(10240, 10240 + 1056), 10240);
    for (const bytes of [tampered, reordered, spliced, encrypted.subarray(0, 10240),
      encrypted.subarray(0, 10240 + 1056), encrypted.subarray(0, -1), concatUint8Arrays([encrypted, new Uint8Array(1)])]) {
      const input = source(bytes);
      await expect((async () => collect(await decryptStream(input)))()).rejects.toThrow();
      expect(input.locked).toBe(false);
    }
  });

  it('rejects oversized lengths before reading their body', async () => {
    const prefix = new Uint8Array(16); new DataView(prefix.buffer).setUint32(12, 0xffffffff);
    let pulls = 0; let cancelled = false;
    const input = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls++;
        if (pulls === 1) controller.enqueue(encrypted.subarray(0, 10240));
        else if (pulls === 2) controller.enqueue(prefix);
        else throw new Error('Body must not be read');
      },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    await expect(collect(await decryptStream(input))).rejects.toThrow('16..1040');
    expect(pulls).toBe(2); expect(cancelled).toBe(true); expect(input.locked).toBe(false);
  });

  it('keeps backpressure and cancels without draining upstream', async () => {
    let pulls = 0; let cancelled: unknown;
    const input = new ReadableStream<Uint8Array>({
      pull(controller) { pulls++; controller.enqueue(new Uint8Array(256)); },
      cancel(reason) { cancelled = reason; },
    }, { highWaterMark: 0 });
    const { encryptedStream } = await encryptFileStream(input, publicKey);
    const output = encryptedStream.getReader();
    expect(pulls).toBe(0);
    expect((await output.read()).value?.length).toBe(10240);
    expect(pulls).toBe(0);
    expect((await output.read()).value?.length).toBe(1056);
    expect(pulls).toBe(5);
    await output.cancel('stop');
    expect(cancelled).toBe('stop'); expect(input.locked).toBe(false);
  });

  it('cancels a pending input read and releases its reader', async () => {
    let notifyRead!: () => void;
    const readStarted = new Promise<void>(resolve => { notifyRead = resolve; });
    let cancelled = false;
    const input = new ReadableStream<Uint8Array>({
      pull() { notifyRead(); return new Promise<void>(() => {}); },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    const output = (await encryptFileStream(input, publicKey)).encryptedStream.getReader();
    await output.read();
    const pending = output.read();
    await readStarted;
    await output.cancel();
    expect(await pending).toEqual({ done: true, value: undefined });
    expect(cancelled).toBe(true); expect(input.locked).toBe(false);
  });

  it('snapshots source chunks without modifying caller buffers', async () => {
    const plaintext = new Uint8Array(2048).fill(9);
    let reads = 0;
    const input = new ReadableStream<Uint8Array>({
      pull(controller) { if (reads++ === 0) controller.enqueue(plaintext); else controller.close(); },
    }, { highWaterMark: 0 });
    const output = (await encryptFileStream(input, publicKey)).encryptedStream.getReader();
    const header = (await output.read()).value!;
    const first = (await output.read()).value!;
    expect(plaintext).toEqual(new Uint8Array(2048).fill(9));
    plaintext.fill(99);
    const last = (await output.read()).value!;
    expect((await output.read()).done).toBe(true);
    expect(await decrypt(concatUint8Arrays([header, first, last]))).toEqual(new Uint8Array(2048).fill(9));
  });

  it('preserves primary failure when upstream cancellation rejects', async () => {
    const input = new ReadableStream<Uint8Array>({
      pull(controller) { controller.enqueue(new Uint8Array(10240)); },
      cancel() { throw new Error('cancel failed'); },
    }, { highWaterMark: 0 });
    await expect(collect(await decryptStream(input))).rejects.not.toThrow('cancel failed');
    expect(input.locked).toBe(false);
  });

  it('allows cancelling while the metadata header is still pending', async () => {
    let notifyRead!: () => void;
    const started = new Promise<void>(resolve => { notifyRead = resolve; });
    let cancelled = false;
    const input = new ReadableStream<Uint8Array>({
      pull() { notifyRead(); return new Promise<void>(() => {}); },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    const output = (await decryptStream(input)).getReader();
    const pending = output.read();
    await started;
    await output.cancel();
    expect(await pending).toEqual({ done: true, value: undefined });
    expect(cancelled).toBe(true); expect(input.locked).toBe(false);
  });

  it('reports parser failure and unlocks input even when cancellation never settles', async () => {
    const input = new ReadableStream<Uint8Array>({
      pull(controller) { controller.enqueue(new Uint8Array(10240)); },
      cancel() { return new Promise<void>(() => {}); },
    }, { highWaterMark: 0 });
    const output = (await decryptStream(input)).getReader();
    await expect(output.read()).rejects.toThrow();
    expect(input.locked).toBe(false);
  }, 1000);

  it('rejects invalid keys promptly even when upstream cancellation never settles', async () => {
    const input = new ReadableStream<Uint8Array>({
      cancel() { return new Promise<void>(() => {}); },
    }, { highWaterMark: 0 });
    await expect(encryptFileStream(input, new Uint8Array(1))).rejects.toThrow();
    expect(input.locked).toBe(false);
  }, 1000);

  it('rejects invalid chunk types and shared/resizable buffers', async () => {
    for (const value of [null, [1, 2], new Uint8Array(new SharedArrayBuffer(1)),
      new Uint8Array(new (ArrayBuffer as any)(1, { maxByteLength: 8 }))]) {
      const input = new ReadableStream<Uint8Array>({ start(controller) { controller.enqueue(value as Uint8Array); } });
      const output = (await encryptFileStream(input, publicKey)).encryptedStream;
      await expect(collect(output)).rejects.toThrow('fixed ArrayBuffer');
      expect(input.locked).toBe(false);
    }
  });

  it('does not turn authenticated early output into successful completion after final-tag failure', async () => {
    const tampered = encrypted.slice(); tampered[tampered.length - 1] ^= 1;
    const output = (await decryptStream(source(tampered))).getReader();
    expect((await output.read()).value).toEqual(new Uint8Array(1024).fill(7));
    await output.read(); await output.read();
    await expect(output.read()).rejects.toThrow();
    await expect(decrypt(tampered)).rejects.toThrow();
  });
});
