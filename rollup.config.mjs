// Output settings consumed by scripts/build.mjs after the one-shot TypeScript
// compile. All imports are local JS files; no resolver or transform plugins.
export default [
  // ESM build
  {
    output: {
      file: 'dist/index.mjs',
      format: 'es',
      sourcemap: true,
    },
  },
  // CommonJS build
  {
    output: {
      file: 'dist/index.js',
      format: 'cjs',
      sourcemap: true,
      exports: 'named',
    },
  },
];
