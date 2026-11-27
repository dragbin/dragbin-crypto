import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { decryptFile, decryptPrivateKey } from '../src/index.js';

type ArtifactName = 'publicKey' | 'privateKey' | 'encryptedPrivateKey' | 'salt' | 'iv'
  | 'plaintext' | 'encryptedFile' | 'encryptedEmptyFile';
interface Manifest {
  sourceCommit: string;
  formatVersion: string;
  password: string;
  artifacts: Record<ArtifactName, { file: string; length: number; sha256: string }>;
}

// These bytes were generated from immutable Git exports, not the current writer.
// They contain only public test secrets; see fixtures/historical/README.md.
const producers = [
  { version: '1.0', commit: '082409378778fd3bdbce2965395fc1253988ca51' },
  { version: '1.1', commit: '232e52413647d51ad27021a5ec1db87a39e4c70d' },
];

describe.each(producers)('Historical format $version compatibility', ({ version, commit }) => {
  const directory = new URL(`./fixtures/historical/format-${version}/`, import.meta.url);
  const manifest: Manifest = JSON.parse(readFileSync(new URL('manifest.json', directory), 'utf8'));
  const artifacts = Object.fromEntries(Object.entries(manifest.artifacts).map(([name, artifact]) => [
    name, new Uint8Array(readFileSync(new URL(artifact.file, directory))),
  ])) as Record<ArtifactName, Uint8Array>;
  // Trusted test configuration selects legacy policy; the file header never does.
  const options = version === '1.0' ? { allowLegacy: true } : undefined;
  const readFile = (data: Uint8Array, password = manifest.password) => decryptFile(
    data, password, artifacts.encryptedPrivateKey, artifacts.salt, artifacts.iv, options,
  );

  it('pins the historical producer and every artifact hash', () => {
    expect(manifest.sourceCommit).toBe(commit);
    expect(manifest.formatVersion).toBe(version);
    for (const name of Object.keys(manifest.artifacts) as ArtifactName[]) {
      expect(artifacts[name].length).toBe(manifest.artifacts[name].length);
      expect(createHash('sha256').update(artifacts[name]).digest('hex'))
        .toBe(manifest.artifacts[name].sha256);
    }
  });

  it('restores the historical password-protected private key exactly', async () => {
    expect(await decryptPrivateKey(artifacts.encryptedPrivateKey, manifest.password,
      artifacts.salt, artifacts.iv)).toEqual(artifacts.privateKey);
  });

  it('restores historical plaintext across the 1 KiB chunk boundary', async () => {
    expect(await readFile(artifacts.encryptedFile)).toEqual(artifacts.plaintext);
  });

  it('reads the historical empty-file representation', async () => {
    expect(await readFile(artifacts.encryptedEmptyFile)).toEqual(new Uint8Array());
  });

  it('rejects the wrong password for the historical envelope and file', async () => {
    const wrongPassword = `${manifest.password}:wrong`;
    await expect(decryptPrivateKey(artifacts.encryptedPrivateKey, wrongPassword,
      artifacts.salt, artifacts.iv)).rejects.toThrow();
    await expect(readFile(artifacts.encryptedFile, wrongPassword)).rejects.toThrow();
  });

  if (version === '1.0') {
    it.each(['encryptedFile', 'encryptedEmptyFile'] as const)(
      'rejects historical %s without explicit legacy policy', async (name) => {
        await expect(decryptFile(artifacts[name], manifest.password,
          artifacts.encryptedPrivateKey, artifacts.salt, artifacts.iv))
          .rejects.toThrow('explicit allowLegacy');
      },
    );
  }
});
