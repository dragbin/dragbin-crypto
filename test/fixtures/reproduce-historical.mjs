// Offline fixture reproduction only. Every key, password, salt and nonce below
// is public test data. NEVER use this deterministic randomness in application code.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('../../', import.meta.url));
const fixtureRoot = fileURLToPath(new URL('./historical/', import.meta.url));
const write = process.argv[2] === '--write';
if (process.argv.length > 3 || (process.argv[2] && !['--write', '--check'].includes(process.argv[2]))) {
  throw new Error('Usage: node test/fixtures/reproduce-historical.mjs [--check|--write]');
}
const revisions = [
  { version: '1.0', commit: '082409378778fd3bdbce2965395fc1253988ca51' },
  { version: '1.1', commit: '232e52413647d51ad27021a5ec1db87a39e4c70d' },
];
const password = 'PUBLIC TEST ONLY: historical DragBin p\u0101ssword\u{1f510}';
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

async function compileDirectory(source, target) {
  await mkdir(target, { recursive: true });
  for (const entry of await readdir(source, { withFileTypes: true })) {
    const sourcePath = join(source, entry.name);
    if (entry.isDirectory()) {
      await compileDirectory(sourcePath, join(target, entry.name));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      const result = ts.transpileModule(await readFile(sourcePath, 'utf8'), {
        fileName: sourcePath,
        reportDiagnostics: true,
        compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.ESNext },
      });
      assert.equal(result.diagnostics.filter((item) => item.category === ts.DiagnosticCategory.Error).length, 0);
      await writeFile(join(target, entry.name.replace(/\.ts$/, '.js')), result.outputText);
    } else if (entry.name.endsWith('.js')) {
      await copyFile(sourcePath, join(target, entry.name));
    }
  }
}

for (const revision of revisions) {
  const temporary = await mkdtemp(join(tmpdir(), 'dragbin-history-'));
  const cryptoDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  try {
    // Export immutable committed source. Never read the working tree's src/.
    const archive = execFileSync('git', ['archive', '--format=tar', revision.commit, 'src'], { cwd: root });
    execFileSync('tar', ['-xf', '-', '-C', temporary], { input: archive });
    const compiled = join(temporary, 'compiled');
    await compileDirectory(join(temporary, 'src'), compiled);
    await writeFile(join(compiled, 'package.json'), '{"type":"module"}\n');
    const library = await import(pathToFileURL(join(compiled, 'index.js')).href);

    // Each getRandomValues invocation gets a separate SHA-256 stream. The
    // revision and counters make the recipe stable and intentionally public.
    let call = 0;
    Object.defineProperty(globalThis, 'crypto', {
      configurable: true,
      value: {
        subtle: webcrypto.subtle,
        getRandomValues(target) {
          assert.ok(target instanceof Uint8Array);
          const invocation = call++;
          for (let offset = 0, block = 0; offset < target.length; offset += 32, block++) {
            const bytes = createHash('sha256')
              .update(`DragBin public historical fixture v1\0${revision.commit}\0${invocation}\0${block}`)
              .digest();
            target.set(bytes.subarray(0, Math.min(32, target.length - offset)), offset);
          }
          return target;
        },
      },
    });

    const pair = await library.generateKeyPair();
    const envelope = await library.encryptPrivateKey(pair.privateKey, password);
    const plaintext = Uint8Array.from({ length: 1025 }, (_, index) => (index * 31 + 7) & 255);
    const file = await library.encryptFile(plaintext, pair.publicKey);
    const empty = await library.encryptFile(new Uint8Array(), pair.publicKey);
    const artifacts = {
      publicKey: { name: 'public-key.bin', bytes: pair.publicKey },
      privateKey: { name: 'private-key.bin', bytes: pair.privateKey },
      encryptedPrivateKey: { name: 'encrypted-private-key.bin', bytes: envelope.encryptedPrivateKey },
      salt: { name: 'salt.bin', bytes: envelope.salt },
      iv: { name: 'iv.bin', bytes: envelope.iv },
      plaintext: { name: 'plaintext.bin', bytes: plaintext },
      encryptedFile: { name: 'file.bin', bytes: file.encryptedData },
      encryptedEmptyFile: { name: 'empty-file.bin', bytes: empty.encryptedData },
    };
    for (const encrypted of [file.encryptedData, empty.encryptedData]) {
      const metadata = JSON.parse(new TextDecoder().decode(encrypted.subarray(0, encrypted.indexOf(0))));
      assert.equal(metadata.version, revision.version);
    }
    // Sanity-check the producer before recording bytes for current-reader tests.
    assert.deepEqual(await library.decryptFile(file.encryptedData, password,
      envelope.encryptedPrivateKey, envelope.salt, envelope.iv), plaintext);
    assert.deepEqual(await library.decryptFile(empty.encryptedData, password,
      envelope.encryptedPrivateKey, envelope.salt, envelope.iv), new Uint8Array());

    const manifest = {
      warning: 'PUBLIC TEST SECRETS. Deterministic fixture randomness is unsafe for real data.',
      sourceCommit: revision.commit,
      sourceArchiveSha256: sha256(archive),
      formatVersion: revision.version,
      password,
      artifacts: Object.fromEntries(Object.entries(artifacts).map(([key, artifact]) => [key, {
        file: artifact.name, length: artifact.bytes.length, sha256: sha256(artifact.bytes),
      }])),
    };
    const destination = join(fixtureRoot, `format-${revision.version}`);
    const files = [
      ...Object.values(artifacts).map(({ name, bytes }) => [name, bytes]),
      ['manifest.json', Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`)],
    ];
    if (write) await mkdir(destination, { recursive: true });
    for (const [name, bytes] of files) {
      const path = join(destination, name);
      if (write) await writeFile(path, bytes);
      else assert.deepEqual(await readFile(path), Buffer.from(bytes), `${revision.commit}: ${name} changed`);
    }
    console.log(`${write ? 'Wrote' : 'Verified'} format ${revision.version} from ${revision.commit}`);
  } finally {
    if (cryptoDescriptor) Object.defineProperty(globalThis, 'crypto', cryptoDescriptor);
    else delete globalThis.crypto;
    await rm(temporary, { recursive: true, force: true });
  }
}
console.log(`Fixture tooling: Node ${process.version}, TypeScript ${ts.version}. No downloads or checkout changes.`);
