/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const N = 256;
const Q = 3329;
const Q_INV = 62209; // Q * Q_INV ≡ 1 (mod 2^16)

// deno-fmt-ignore
const NTT_ZETAS = Int16Array.from([
  2285, 2571, 2970, 1812, 1493, 1422, 287, 202, 3158, 622, 1577, 182, 962,
  2127, 1855, 1468, 573, 2004, 264, 383, 2500, 1458, 1727, 3199, 2648, 1017,
  732, 608, 1787, 411, 3124, 1758, 1223, 652, 2777, 1015, 2036, 1491, 3047,
  1785, 516, 3321, 3009, 2663, 1711, 2167, 126, 1469, 2476, 3239, 3058, 830,
  107, 1908, 3082, 2378, 2931, 961, 1821, 2604, 448, 2264, 677, 2054, 2226,
  430, 555, 843, 2078, 871, 1550, 105, 422, 587, 177, 3094, 3038, 2869, 1574,
  1653, 3083, 778, 1159, 3182, 2552, 1483, 2727, 1119, 1739, 644, 2457, 349,
  418, 329, 3173, 3254, 817, 1097, 603, 610, 1322, 2044, 1864, 384, 2114, 3193,
  1218, 1994, 2455, 220, 2142, 1670, 2144, 1799, 2051, 794, 1819, 2475, 2459,
  478, 3221, 3021, 996, 991, 958, 1869, 1522, 1628,
]);

// deno-fmt-ignore
const NTT_ZETAS_INV = Int16Array.from([
  1701, 1807, 1460, 2371, 2338, 2333, 308, 108, 2851, 870, 854, 1510, 2535,
  1278, 1530, 1185, 1659, 1187, 3109, 874, 1335, 2111, 136, 1215, 2945, 1465,
  1285, 2007, 2719, 2726, 2232, 2512, 75, 156, 3000, 2911, 2980, 872, 2685,
  1590, 2210, 602, 1846, 777, 147, 2170, 2551, 246, 1676, 1755, 460, 291, 235,
  3152, 2742, 2907, 3224, 1779, 2458, 1251, 2486, 2774, 2899, 1103, 1275, 2652,
  1065, 2881, 725, 1508, 2368, 398, 951, 247, 1421, 3222, 2499, 271, 90, 853,
  1860, 3203, 1162, 1618, 666, 320, 8, 2813, 1544, 282, 1838, 1293, 2314, 552,
  2677, 2106, 1571, 205, 2918, 1542, 2721, 2597, 2312, 681, 130, 1602, 1871,
  829, 2946, 3065, 1325, 2756, 1861, 1474, 1202, 2367, 3147, 1752, 2707, 171,
  3127, 3042, 1907, 1836, 1517, 359, 758, 1441,
]);

// ---------------------------------------------------------------------------
// Integer helpers
// ---------------------------------------------------------------------------

function int16(n: number): number { return (n << 16) >> 16; }
function uint16(n: number): number { return n & 0xffff; }
function byte_(n: number): number { return n & 0xff; }

// Exported for external callers that need the same helpers.
export { int16, uint16, byte_ as byte };

// ---------------------------------------------------------------------------
// Montgomery reduce
// ---------------------------------------------------------------------------
//
// Given a: a 32-bit integer (product of two 16-bit values before the call),
// returns a 16-bit integer congruent to a * R^{-1} mod Q where R = 2^16.
//
// From antontutoveanu's byteopsMontgomeryReduce:
//   u = int16(int32(a) * paramsQinv)
//   t = a - u * paramsQ
//   return t >> 16

function montReduce(a: number): number {
  const u = int16(Math.imul(a, Q_INV));
  return int16((a - Math.imul(u, Q)) >> 16);
}

// ---------------------------------------------------------------------------
// fqMul — Montgomery multiplication
// ---------------------------------------------------------------------------

function fqMul(a: number, b: number): number {
  // For int16 × int16, the product fits in 32 bits so plain * is safe,
  // but Math.imul matches the reference exactly.
  const ab = Math.imul(a, b);
  const u = int16(Math.imul(ab, Q_INV));
  return int16((ab - Math.imul(u, Q)) >> 16);
}

// ---------------------------------------------------------------------------
// Barrett reduce
// ---------------------------------------------------------------------------
//
// BARRETT_V = ((1<<24) + Q/2) / Q  (float, not rounded; >> 24 truncates)
// From antontutoveanu's barrett:
//   t = v * a >> 24
//   t = t * Q
//   return a - t

const BARRETT_V = ((1 << 24) + Q / 2) / Q; // ≈ 5040.216

function barrett(a: number): number {
  let t = BARRETT_V * a >> 24;
  t = t * Q;
  return a - t;
}

// ---------------------------------------------------------------------------
// Polynomial creation and arithmetic
// ---------------------------------------------------------------------------

export function polyNew(): Int16Array { return new Int16Array(N); }

export function polyAdd(out: Int16Array, a: Int16Array, b: Int16Array): void {
  for (let i = 0; i < N; i++) out[i] = a[i] + b[i];
}

export function polySub(out: Int16Array, a: Int16Array, b: Int16Array): void {
  for (let i = 0; i < N; i++) out[i] = a[i] - b[i];
}

// Barrett-reduce all coefficients in-place.
export function polyReduce(p: Int16Array): void {
  for (let i = 0; i < N; i++) p[i] = int16(barrett(p[i]));
}

// Convert to Montgomery domain by multiplying each coefficient by 2^32 mod Q.
// f = 1353 = (2^32) mod 3329.  Source: antontutoveanu polyToMont.
export function polyToMont(p: Int16Array): void {
  const f = 1353; // (2^32) % Q — update if Q ever changes
  for (let i = 0; i < N; i++) {
    const a = Math.imul(p[i], f);
    const u = int16(Math.imul(a, Q_INV));
    p[i] = int16((a - Math.imul(u, Q)) >> 16);
  }
}

// ---------------------------------------------------------------------------
// NTT — in-place Cooley-Tukey, input in standard order, output bit-reversed
// ---------------------------------------------------------------------------

export function ntt(p: Int16Array): void {
  for (let k = 1, l = 128; l >= 2; l >>= 1) {
    for (let start = 0, j = 0; start < N; start = j + l) {
      const zeta = NTT_ZETAS[k++];
      for (j = start; j < start + l; j++) {
        const t = fqMul(zeta, p[j + l]);
        p[j + l] = int16(p[j] - t);
        p[j]     = int16(p[j] + t);
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Inverse NTT — in-place Gentleman-Sande, input bit-reversed, output standard
// ---------------------------------------------------------------------------

export function nttInverse(p: Int16Array): void {
  for (let k = 0, l = 2, j = 0; l <= 128; l <<= 1) {
    for (let start = 0; start < N; start = j + l) {
      const zeta = NTT_ZETAS_INV[k++];
      for (j = start; j < start + l; j++) {
        const t = p[j];
        p[j]     = int16(barrett(t + p[j + l]));
        p[j + l] = fqMul(zeta, int16(t - p[j + l]));
      }
    }
  }
  // Final scaling by NTT_ZETAS_INV[127] = 1441
  for (let j = 0; j < N; j++) {
    p[j] = fqMul(p[j], NTT_ZETAS_INV[127]);
  }
}

// ---------------------------------------------------------------------------
// Base multiplication for polyvec dot products
// ---------------------------------------------------------------------------

// Degree-2 base multiplication: (a0+a1*X)(b0+b1*X) mod (X^2 - zeta)
// Reads all inputs to locals first to be safe against aliasing (out === a).
function baseMul(
  out: Int16Array, outOff: number,
  a: Int16Array, aOff: number,
  b: Int16Array, bOff: number,
  zeta: number,
): void {
  const a0 = a[aOff], a1 = a[aOff + 1];
  const b0 = b[bOff], b1 = b[bOff + 1];
  out[outOff]     = int16(fqMul(fqMul(a1, b1), zeta) + fqMul(a0, b0));
  out[outOff + 1] = int16(fqMul(a0, b1) + fqMul(a1, b0));
}

// Multiply two NTT-domain polynomials pointwise (64 pairs of degree-2 products).
export function polyBaseMulMontgomery(
  out: Int16Array,
  a: Int16Array,
  b: Int16Array,
): void {
  for (let i = 0; i < 64; i++) {
    const zeta = NTT_ZETAS[64 + i];
    baseMul(out, 4 * i,     a, 4 * i,     b, 4 * i,     zeta);
    baseMul(out, 4 * i + 2, a, 4 * i + 2, b, 4 * i + 2, -zeta);
  }
}

// Polyvec inner product (NTT domain): out += sum_i a[i] * b[i].
// Caller is responsible for zeroing out before the first call and for
// calling polyReduce on out afterwards.
export function polyvecDotProduct(
  out: Int16Array,
  a: Int16Array[],
  b: Int16Array[],
): void {
  const tmp = new Int16Array(N);
  for (let i = 0; i < a.length; i++) {
    polyBaseMulMontgomery(tmp, a[i], b[i]);
    polyAdd(out, out, tmp);
  }
}

// ---------------------------------------------------------------------------
// CBD noise sampling (eta = 2, the only value used for ML-KEM-1024)
// ---------------------------------------------------------------------------
//
// From antontutoveanu's byteopsCbd (eta=2):
//   buf is eta*N/4 = 128 bytes; 32 iterations of 4 bytes each.

export function sampleCBD2(buf: Uint8Array): Int16Array {
  const r = new Int16Array(N);
  for (let i = 0; i < N / 8; i++) { // 32 iterations
    // Load 4 bytes as unsigned 32-bit little-endian integer
    const t = (
      (buf[4 * i]       |
      (buf[4 * i + 1] <<  8) |
      (buf[4 * i + 2] << 16) |
      (buf[4 * i + 3] << 24)) >>> 0
    );
    const d = (t & 0x55555555) + ((t >>> 1) & 0x55555555);
    for (let j = 0; j < 8; j++) {
      const a = (d >>> (4 * j))      & 0x3;
      const b = (d >>> (4 * j + 2))  & 0x3;
      r[8 * i + j] = int16(a - b);
    }
  }
  return r;
}

// Given already-computed PRF output (eta*N/4 bytes), return a CBD polynomial.
export function sampleNoiseFromPRF(prf: Uint8Array, eta: number): Int16Array {
  if (eta === 2) return sampleCBD2(prf);
  throw new Error("only eta=2 supported for ML-KEM-1024");
}

// ---------------------------------------------------------------------------
// Rejection uniform sampling from XOF output
// ---------------------------------------------------------------------------

// Parse `buf[0..bufLen)` and append accepted coefficients into out[offset..].
// Returns the new total count of accepted coefficients (may be < N if buf is short).
export function rejUniformPartial(
  out: Int16Array,
  offset: number,
  buf: Uint8Array,
  bufLen: number,
): number {
  let ctr = offset;
  let pos = 0;
  while (ctr < N && pos + 3 <= bufLen) {
    const d1 = uint16(buf[pos]) | ((uint16(buf[pos + 1]) & 0x0f) << 8);
    const d2 = (uint16(buf[pos + 1]) >> 4) | (uint16(buf[pos + 2]) << 4);
    pos += 3;
    if (d1 < Q) out[ctr++] = int16(d1);
    if (d2 < Q && ctr < N) out[ctr++] = int16(d2);
  }
  return ctr;
}

// ---------------------------------------------------------------------------
// Matrix generation (A in NTT domain)
// ---------------------------------------------------------------------------
//
// FIPS 203 / CRYSTALS-Kyber seed convention:
//   non-transposed (keygen, A[i][j]):  rho || j || i
//   transposed     (encap,  A^T[i][j]): rho || i || j
//
// Concretely, the two suffix bytes appended to rho are [col, row] for normal
// and [row, col] for transposed — matching the reference _sampleMatrix code.

const XOF_BLOCK = 168; // SHAKE-128 rate in bytes

export function generateMatrix(
  rho: Uint8Array,
  k: number,
  transposed: boolean,
  shake128_two: (a: Uint8Array, b: Uint8Array, outLen: number) => Uint8Array,
): Int16Array[][] {
  const mat: Int16Array[][] = [];
  for (let i = 0; i < k; i++) {
    mat[i] = [];
    for (let j = 0; j < k; j++) {
      // For non-transposed: seed suffix is [j, i] (col then row).
      // For transposed:     seed suffix is [i, j] (row then col).
      const seed = transposed
        ? new Uint8Array([i, j])
        : new Uint8Array([j, i]);

      const poly = new Int16Array(N);
      let ctr = 0;
      let outLen = XOF_BLOCK * 4; // start with 4 blocks = 672 bytes

      // Keep re-running XOF (deterministic; longer dkLen extends the prefix)
      // until 256 coefficients have been accepted.
      while (ctr < N) {
        const buf = shake128_two(rho, seed, outLen);
        // Re-sample from scratch each time to avoid double-counting previously
        // accepted coefficients: reset ctr and re-parse the full buffer.
        ctr = rejUniformPartial(poly, 0, buf, buf.length);
        if (ctr < N) outLen += XOF_BLOCK;
      }

      mat[i][j] = poly;
    }
  }
  return mat;
}
