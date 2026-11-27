import { execFileSync } from 'node:child_process';
import { copyFile, mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { rollup } from 'rollup';
import configurations from '../rollup.config.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
process.chdir(root);
// A successful build must not ship stale modules from an earlier compiler run.
await rm(new URL('../dist/', import.meta.url), { recursive: true, force: true });
execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '--emitDeclarationOnly'], {
  cwd: root,
  stdio: 'inherit',
});
const compilation = await realpath(await mkdtemp(join(tmpdir(), 'dragbin-build-')));
try {
  // @rollup/plugin-typescript's watch compiler retains FSWatcher handles on
  // macOS even after close(). Use the one-shot compiler, then bundle its JS.
  execFileSync(process.execPath, ['node_modules/typescript/bin/tsc', '--declaration', 'false', '--outDir', compilation], {
    cwd: root,
    stdio: 'inherit',
  });
  await mkdir(join(compilation, 'wasm'), { recursive: true });
  await copyFile(join(root, 'src/wasm/argon2.wasm.js'), join(compilation, 'wasm/argon2.wasm.js'));
  for (const { output, ...input } of configurations) {
    const bundle = await rollup({
      ...input,
      input: join(compilation, 'index.js'),
    });
    try {
      for (const target of Array.isArray(output) ? output : [output]) {
        await bundle.write({
          ...target,
          // Embed the compiled source under stable virtual paths rather than
          // leaking randomized temporary directory names into published maps.
          sourcemapPathTransform(source, mapPath) {
            const absolute = resolve(dirname(mapPath), source);
            return absolute.startsWith(`${compilation}${sep}`)
              ? `../compiled/${relative(compilation, absolute).split(sep).join('/')}`
              : source;
          },
        });
      }
    } finally {
      await bundle.close();
    }
  }
} finally {
  await rm(compilation, { recursive: true, force: true });
}
console.log('Built clean ESM, CommonJS, and TypeScript declarations.');
