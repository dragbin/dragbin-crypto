import { test, expect } from '@playwright/test';

// Exercise the built artifact in Node too; no source-code runtime import.
const library = require('../../dist/index.js') as typeof import('../../src/index.js');

test('streaming browser ciphertext interoperates with Node and rejects incomplete files', async ({ page }) => {
  await page.goto('/');
  const wire = await page.evaluate(async () => {
    const moduleUrl = '/crypto.mjs';
    const cryptoModule = await import(moduleUrl);
    const { publicKey, privateKey } = await cryptoModule.generateKeyPair();
    const password = 'stream-browser-password';
    const envelope = await cryptoModule.encryptPrivateKey(privateKey, password);
    const original = Uint8Array.from({ length: 2049 }, (_, i) => i & 255);
    const stream = (bytes: Uint8Array) => new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(bytes); controller.close(); },
    });
    const { encryptedStream } = await cryptoModule.encryptFileStream(stream(original), publicKey);
    const encrypted = new Uint8Array(await new Response(encryptedStream).arrayBuffer());
    const read = async (bytes: Uint8Array) => {
      const plaintext = await cryptoModule.decryptFileStream(stream(bytes), password,
        envelope.encryptedPrivateKey, envelope.salt, envelope.iv);
      return new Uint8Array(await new Response(plaintext).arrayBuffer());
    };
    const recovered = await read(encrypted);
    let truncatedRejected = false;
    try { await read(encrypted.subarray(0, -1)); } catch { truncatedRejected = true; }
    return { original: Array.from(original), recovered: Array.from(recovered), truncatedRejected,
      encrypted: Array.from(encrypted), password,
      envelope: Array.from(envelope.encryptedPrivateKey as Uint8Array),
      salt: Array.from(envelope.salt as Uint8Array), iv: Array.from(envelope.iv as Uint8Array) };
  });
  expect(wire.recovered).toEqual(wire.original);
  expect(wire.truncatedRejected).toBe(true);
  const plaintext = await library.decryptFile(new Uint8Array(wire.encrypted), wire.password,
    new Uint8Array(wire.envelope), new Uint8Array(wire.salt), new Uint8Array(wire.iv));
  expect(Array.from(plaintext)).toEqual(wire.original);
});

test('browser upload/download survives reload, authenticates data, rotates password, and decrypts in Node', async ({ page, request }) => {
  await page.goto('/');
  const wire = await page.evaluate(async () => {
    const moduleUrl = '/crypto.mjs';
    const cryptoModule = await import(moduleUrl);
    const { publicKey, privateKey } = await cryptoModule.generateKeyPair();
    const password = 'browser-password-🔐';
    const envelope = await cryptoModule.encryptPrivateKey(privateKey, password);
    const original = Uint8Array.from({ length: 2049 }, (_, i) => (i * 31 + 7) & 255);
    const { encryptedData } = await cryptoModule.encryptFile(original, publicKey);
    const response = await fetch('/files/browser-file', { method: 'PUT', body: encryptedData });
    if (response.status !== 201) throw new Error('Upload failed');
    return {
      original: Array.from(original),
      encryptedData: Array.from(encryptedData as Uint8Array),
      encryptedPrivateKey: Array.from(envelope.encryptedPrivateKey as Uint8Array),
      salt: Array.from(envelope.salt as Uint8Array),
      iv: Array.from(envelope.iv as Uint8Array),
      password,
    };
  });
  const stored = await request.get('/files/browser-file');
  expect(stored.status()).toBe(200);
  expect(await stored.body()).toEqual(Buffer.from(wire.encryptedData));

  // Drop all in-page key/module state, then reopen from serialized credentials.
  await page.reload();
  const checks = await page.evaluate(async (wire) => {
    const moduleUrl = '/crypto.mjs';
    const cryptoModule = await import(moduleUrl);
    const response = await fetch('/files/browser-file');
    if (!response.ok) throw new Error('Download failed');
    const encryptedData = new Uint8Array(await response.arrayBuffer());
    const envelope = new Uint8Array(wire.encryptedPrivateKey);
    const salt = new Uint8Array(wire.salt);
    const iv = new Uint8Array(wire.iv);
    const rejects = async (action: () => Promise<unknown>) => {
      try { await action(); return false; } catch { return true; }
    };
    const decrypt = (data: Uint8Array, password = wire.password) =>
      cryptoModule.decryptFile(data, password, envelope, salt, iv);
    const original = await decrypt(encryptedData);
    const tampered = encryptedData.slice();
    tampered[tampered.length - 1] ^= 1;
    const privateKey = await cryptoModule.decryptPrivateKey(envelope, wire.password, salt, iv);
    const rotated = await cryptoModule.encryptPrivateKey(privateKey, 'rotated-browser-password');
    const rotatedFile = await cryptoModule.decryptFile(encryptedData, 'rotated-browser-password',
      rotated.encryptedPrivateKey, rotated.salt, rotated.iv);
    return {
      original: Array.from(original as Uint8Array),
      rotated: Array.from(rotatedFile as Uint8Array),
      wrongPasswordRejected: await rejects(() => decrypt(encryptedData, 'incorrect')),
      tamperRejected: await rejects(() => decrypt(tampered)),
      truncationRejected: await rejects(() => decrypt(encryptedData.subarray(0, -1))),
      oldPasswordRejected: await rejects(() => cryptoModule.decryptPrivateKey(
        rotated.encryptedPrivateKey, wire.password, rotated.salt, rotated.iv,
      )),
    };
  }, wire);
  expect(checks).toEqual({
    original: wire.original,
    rotated: wire.original,
    wrongPasswordRejected: true,
    tamperRejected: true,
    truncationRejected: true,
    oldPasswordRejected: true,
  });
  const fromBrowser = await library.decryptFile(new Uint8Array(await stored.body()), wire.password,
    new Uint8Array(wire.encryptedPrivateKey), new Uint8Array(wire.salt), new Uint8Array(wire.iv));
  expect(Array.from(fromBrowser)).toEqual(wire.original);
});

test('browser decrypts a Node-encrypted file downloaded from local storage', async ({ page, request }) => {
  const { publicKey, privateKey } = await library.generateKeyPair();
  const password = 'node-password-🔐';
  const envelope = await library.encryptPrivateKey(privateKey, password);
  const original = Uint8Array.from({ length: 1025 }, (_, i) => (i * 17 + 3) & 255);
  const { encryptedData } = await library.encryptFile(original, publicKey);
  const uploaded = await request.put('/files/node-file', {
    data: Buffer.from(encryptedData), headers: { 'content-type': 'application/octet-stream' },
  });
  expect(uploaded.status()).toBe(201);
  await page.goto('/');
  const plaintext = await page.evaluate(async ({ password, encryptedPrivateKey, salt, iv }) => {
    const moduleUrl = '/crypto.mjs';
    const cryptoModule = await import(moduleUrl);
    const response = await fetch('/files/node-file');
    if (!response.ok) throw new Error('Download failed');
    const plaintext = await cryptoModule.decryptFile(new Uint8Array(await response.arrayBuffer()),
      password, new Uint8Array(encryptedPrivateKey), new Uint8Array(salt), new Uint8Array(iv));
    return Array.from(plaintext as Uint8Array);
  }, {
    password,
    encryptedPrivateKey: Array.from(envelope.encryptedPrivateKey),
    salt: Array.from(envelope.salt),
    iv: Array.from(envelope.iv),
  });
  expect(plaintext).toEqual(Array.from(original));
});
