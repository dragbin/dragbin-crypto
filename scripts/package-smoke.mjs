import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'dragbin-package-'));
const run = (command, args, cwd = directory) => execFileSync(command, args, {
  cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 60_000,
});
try {
  const packed = JSON.parse(run('npm', ['pack', '--json', '--ignore-scripts', '--cache', join(directory, '.npm-cache'), '--pack-destination', directory], root))[0];
  const modules = packed.files.filter(({ path }) => /\.(?:m?js)$/.test(path)).map(({ path }) => path).sort();
  assert.deepEqual(modules, ['dist/index.js', 'dist/index.mjs'], 'Only the two public bundles should ship as executable modules');
  const packageDirectory = join(directory, 'node_modules', '@dragbin', 'crypto');
  await mkdir(packageDirectory, { recursive: true });
  run('tar', ['-xzf', join(directory, packed.filename), '-C', packageDirectory, '--strip-components=1']);
  const manifest = JSON.parse(await readFile(join(packageDirectory, 'package.json'), 'utf8'));
  assert.equal(Object.keys(manifest.dependencies ?? {}).length, 0);

  const scenario = `
    const { publicKey, privateKey } = await library.generateKeyPair();
    const envelope = await library.encryptPrivateKey(privateKey, 'package-consumer-password');
    const original = Uint8Array.from({length: 1025}, (_, i) => i & 255);
    const { encryptedData } = await library.encryptFile(original, publicKey);
    const decrypted = await library.decryptFile(encryptedData, 'package-consumer-password',
      envelope.encryptedPrivateKey, envelope.salt, envelope.iv);
    assert.deepEqual(decrypted, original);
    await assert.rejects(library.decryptFile(encryptedData, 'wrong-password',
      envelope.encryptedPrivateKey, envelope.salt, envelope.iv));
    const source = new ReadableStream({ start(controller) { controller.enqueue(original); controller.close(); } });
    const streamed = await library.encryptFileStream(source, publicKey);
    const recovered = await library.decryptFileStream(streamed.encryptedStream, 'package-consumer-password',
      envelope.encryptedPrivateKey, envelope.salt, envelope.iv);
    const parts = [];
    await recovered.pipeTo(new WritableStream({ write(chunk) { parts.push(chunk); } }));
    assert.deepEqual(Buffer.concat(parts), Buffer.from(original));
  `;
  await writeFile(join(directory, 'consumer.mjs'), `import assert from 'node:assert/strict';
    import * as library from '@dragbin/crypto'; ${scenario}`);
  await writeFile(join(directory, 'consumer.cjs'), `const assert = require('node:assert/strict');
    const library = require('@dragbin/crypto');
    (async () => { ${scenario} })().catch(error => { console.error(error); process.exitCode = 1; });`);
  run(process.execPath, ['consumer.mjs']);
  run(process.execPath, ['consumer.cjs']);

  const typedConsumer = `import { generateKeyPair, decryptFile, encryptFileStream, decryptFileStream, type EncryptedFileStream, type DecryptOptions } from '@dragbin/crypto';
    const options: DecryptOptions = { allowLegacy: true };
    const pair = generateKeyPair();
    const encrypted: Promise<EncryptedFileStream> = encryptFileStream(new ReadableStream<Uint8Array>(), new Uint8Array());
    const decrypted: Promise<ReadableStream<Uint8Array>> = decryptFileStream(new ReadableStream<Uint8Array>(), 'password', new Uint8Array(), new Uint8Array(), new Uint8Array(), options);
    void [pair, decryptFile, options, encrypted, decrypted];\n`;
  await writeFile(join(directory, 'consumer.mts'), typedConsumer);
  await writeFile(join(directory, 'consumer.cts'), typedConsumer);
  run(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '--noEmit', '--strict',
    '--module', 'NodeNext', '--moduleResolution', 'NodeNext', '--target', 'ES2020',
    '--lib', 'ES2020,DOM', '--skipLibCheck', 'consumer.mts', 'consumer.cts']);
  console.log(`Packed artifact verified: ESM, CommonJS, NodeNext types, encryption and rejection (${packed.filename}).`);
} finally {
  await rm(directory, { recursive: true, force: true });
}
