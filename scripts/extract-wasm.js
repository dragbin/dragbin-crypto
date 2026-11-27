#!/usr/bin/env node
/**
 * Verify the pinned Argon2 bundle, or reproduce its local module wrapper.
 * No package installation or Kyber extraction is performed.
 *
 * node scripts/extract-wasm.js --check
 * node scripts/extract-wasm.js /absolute/path/to/hash-wasm [--write]
 * Install hash-wasm@4.12.0 separately with an exact version first.
 * --write only accepts the pinned version AND the expected upstream bytes.
 */
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const TARGET = path.join(__dirname, '..', 'src', 'wasm', 'argon2.wasm.js');
const VERSION = '4.12.0';
const UPSTREAM_SHA256 = 'dcec617a2e1b700fa132d1583a186cb70611113395e869f2dd6cc82b415d3094';
const WRAPPED_SHA256 = '1a895e6d7669a9e936f24bb0579c81816e0633f4e774bf5483f274d44e1c9c66';
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const HEADER = "// Auto-generated WASM bundle. Do not edit manually.\n\n// The UMD bundle below detects its module system via `typeof module`. In an\n// ESM context (e.g. dist/index.mjs) `module` is undefined, so the UMD falls\n// through to attaching its API to `globalThis.hashwasm`, leaving the local\n// `exports` empty and `argon2id` undefined. Defining a local `module` shim\n// forces the UMD into the CommonJS branch and populates the local `exports`\n// reliably under both ESM and CJS.\nconst exports = {};\nconst module = { exports };\n\n";
const FOOTER = "\n\nexport const argon2id = exports.argon2id;\n";

try {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === '--check') {
    if (hash(fs.readFileSync(TARGET)) !== WRAPPED_SHA256) throw new Error('Vendored Argon2 bundle hash mismatch');
    console.log('Pinned hash-wasm 4.12.0 wrapped bundle verified');
  } else {
    if (args.length < 1 || args.length > 2 || args[0].startsWith('--') || (args.length === 2 && args[1] !== '--write')) {
      throw new Error('Usage: node scripts/extract-wasm.js --check | /path/to/hash-wasm [--write]');
    }
    const directory = path.resolve(args[0]);
    const metadata = JSON.parse(fs.readFileSync(path.join(directory, 'package.json'), 'utf8'));
    if (metadata.name !== 'hash-wasm' || metadata.version !== VERSION) throw new Error('Expected hash-wasm@4.12.0');
    const source = fs.readFileSync(path.join(directory, 'dist', 'argon2.umd.min.js'));
    if (hash(source) !== UPSTREAM_SHA256) throw new Error('Upstream Argon2 bundle hash mismatch');
    const wrapped = Buffer.concat([Buffer.from(HEADER), source, Buffer.from(FOOTER)]);
    if (hash(wrapped) !== WRAPPED_SHA256) throw new Error('Reconstructed wrapper hash mismatch');
    if (args[1] === '--write') fs.writeFileSync(TARGET, wrapped);
    console.log(args[1] === '--write' ? 'Reproduced pinned Argon2 wrapper' : 'Upstream bytes and wrapper verified; no files changed');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
