#!/usr/bin/env node

/**
 * Manual WASM regeneration utility.
 *
 * The pre-built WASM bundles in src/wasm/ are committed to the repository.
 * Only run this script when updating kyber-crystals or hash-wasm versions:
 *
 *   npm install --save-dev kyber-crystals hash-wasm
 *   node scripts/extract-wasm.js
 *   npm uninstall kyber-crystals hash-wasm
 *   git add src/wasm/kyber.wasm.js src/wasm/argon2.wasm.js
 */

const fs = require('fs');
const path = require('path');

const OUTPUT_DIR = path.join(__dirname, '..', 'src', 'wasm');

if (!fs.existsSync(OUTPUT_DIR)) {
  fs.mkdirSync(OUTPUT_DIR, { recursive: true });
}

console.log('Extracting WASM bundles...');

try {
  // Extract Kyber WASM
  const kyberPath = require.resolve('kyber-crystals');
  const kyberPkg = require(path.join(path.dirname(kyberPath), '..', 'package.json'));
  const kyberSource = fs.readFileSync(kyberPath, 'utf8');
  const kyberOutput = path.join(OUTPUT_DIR, 'kyber.wasm.js');

  const kyberWrapper =
    `// Vendored from kyber-crystals@${kyberPkg.version} (https://github.com/cyph/pqcrypto.js)\n` +
    `// Copyright (c) Cyph, Inc. <pqcrypto.js@cyph.com>\n` +
    `// SPDX-License-Identifier: MIT\n\n` +
    `// Auto-generated WASM bundle. Do not edit manually.\n\n` +
    `${kyberSource}\n\n` +
    `export default kyber;\n`;

  fs.writeFileSync(kyberOutput, kyberWrapper);
  console.log('✓ Extracted Kyber WASM to', kyberOutput);

  // Extract Argon2 WASM
  const argon2Path = require.resolve('hash-wasm/dist/argon2.umd.min.js');
  const argon2Source = fs.readFileSync(argon2Path, 'utf8');
  const argon2Output = path.join(OUTPUT_DIR, 'argon2.wasm.js');

  const argon2Wrapper =
    `// Auto-generated WASM bundle. Do not edit manually.\n\n` +
    `// Local CJS-style scope so the embedded UMD always writes argon2id\n` +
    `// into our own \`exports\` regardless of the host module system.\n` +
    `const exports = {};\n` +
    `const module = { exports };\n\n` +
    `${argon2Source}\n\n` +
    `export const argon2id = exports.argon2id;\n`;

  fs.writeFileSync(argon2Output, argon2Wrapper);
  console.log('✓ Extracted Argon2 WASM to', argon2Output);

  console.log('\n✅ WASM extraction complete!');
} catch (error) {
  console.error('❌ Error extracting WASM:', error.message);
  console.error('Make sure kyber-crystals and hash-wasm are installed:');
  console.error('  npm install --save-dev kyber-crystals hash-wasm');
  process.exit(1);
}
