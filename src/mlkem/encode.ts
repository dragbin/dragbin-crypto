/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */

// ML-KEM-1024 parameters (fixed)
const N = 256;
const Q = 3329;
const K = 4;
const DU = 11; // compression bits for u polyvec
const DV = 5;  // compression bits for v poly

function int16(n: number): number { return (n << 16) >> 16; }
function uint16(n: number): number { return n & 0xffff; }
function byte_(n: number): number { return n & 0xff; }

// ---------------------------------------------------------------------------
// polyToBytes / polyFromBytes
// ---------------------------------------------------------------------------

/**
 * Serializes a degree-255 polynomial (coefficients in [0, Q)) into 384 bytes.
 * Each pair of 12-bit values is packed into 3 bytes.
 */
export function polyToBytes(p: Int16Array): Uint8Array {
  const out = new Uint8Array(384);
  for (let i = 0; i < 128; i++) {
    // Normalize to [0, Q-1]: add Q if negative, then subtract Q if >= Q.
    // After Barrett reduce, coefficients are in [-(Q-1), 2Q-1] so two steps suffice.
    let t0 = int16(p[2 * i]);
    if (t0 < 0) t0 += Q;
    if (t0 >= Q) t0 -= Q;
    let t1 = int16(p[2 * i + 1]);
    if (t1 < 0) t1 += Q;
    if (t1 >= Q) t1 -= Q;
    out[3 * i]     = byte_(t0);
    out[3 * i + 1] = byte_(t0 >> 8) | byte_(t1 << 4);
    out[3 * i + 2] = byte_(t1 >> 4);
  }
  return out;
}

/**
 * Deserializes 384 bytes into a degree-255 polynomial with 12-bit coefficients.
 * Reads from b starting at the given byte offset.
 */
export function polyFromBytes(b: Uint8Array, offset = 0): Int16Array {
  const r = new Int16Array(N);
  for (let i = 0; i < 128; i++) {
    r[2 * i]     = int16(((b[offset + 3 * i]     | (b[offset + 3 * i + 1] << 8)) & 0xfff));
    r[2 * i + 1] = int16(((b[offset + 3 * i + 1] >> 4) | (b[offset + 3 * i + 2] << 4)) & 0xfff);
  }
  return r;
}

// ---------------------------------------------------------------------------
// polyToMsg / polyFromMsg
// ---------------------------------------------------------------------------

/**
 * Converts a polynomial to a 32-byte message by rounding each coefficient
 * to the nearest {0, 1} representative in Z_q.
 */
export function polyToMsg(p: Int16Array): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < N; i++) {
    let t = uint16(int16(p[i]));
    t += (t >> 15) & Q;
    t = (((t << 1) + Math.floor(Q / 2)) / Q) & 1;
    out[i >> 3] |= t << (i & 7);
  }
  return out;
}

/**
 * Converts a 32-byte message into a polynomial by mapping each bit to
 * 0 or floor((Q+1)/2) = 1665.
 */
export function polyFromMsg(msg: Uint8Array): Int16Array {
  const r = new Int16Array(N);
  const half = (Q + 1) >> 1; // 1665
  for (let i = 0; i < 32; i++) {
    for (let j = 0; j < 8; j++) {
      const mask = -((msg[i] >> j) & 1); // 0xFFFFFFFF or 0
      r[8 * i + j] = int16(mask & half);
    }
  }
  return r;
}

// ---------------------------------------------------------------------------
// polyvecToBytes / polyvecFromBytes  (K=4 polynomials)
// ---------------------------------------------------------------------------

/**
 * Serializes a vector of K=4 polynomials into K*384 = 1536 bytes.
 */
export function polyvecToBytes(vec: Int16Array[]): Uint8Array {
  const out = new Uint8Array(K * 384); // 1536 bytes
  for (let i = 0; i < K; i++) {
    out.set(polyToBytes(vec[i]), i * 384);
  }
  return out;
}

/**
 * Deserializes K*384 = 1536 bytes into a vector of K=4 polynomials.
 */
export function polyvecFromBytes(b: Uint8Array): Int16Array[] {
  const vec: Int16Array[] = [];
  for (let i = 0; i < K; i++) {
    vec.push(polyFromBytes(b, i * 384));
  }
  return vec;
}

// ---------------------------------------------------------------------------
// compressU / decompressU  (du=11, K*DU*N/8 = 1408 bytes)
// ---------------------------------------------------------------------------

/**
 * Compresses K=4 polynomials (the u component of the ciphertext) to 1408 bytes
 * using du=11 bits per coefficient, packing 8 coefficients into 11 bytes.
 */
export function compressU(u: Int16Array[]): Uint8Array {
  const out = new Uint8Array(1408); // K*DU*N/8 = 4*11*256/8 = 1408
  for (let blk = 0; blk < K * N / 8; blk++) { // 128 blocks of 8 coefficients
    const t: number[] = new Array(8);
    for (let j = 0; j < 8; j++) {
      const idx = blk * 8 + j;
      let v = uint16(int16(u[Math.floor(idx / N)][idx % N]));
      v += (v >> 15) & Q;
      t[j] = Math.floor((v * 2048 + Math.floor(Q / 2)) / Q) & 0x7ff;
    }
    out[11 * blk + 0]  = byte_(t[0]);
    out[11 * blk + 1]  = byte_(t[0] >> 8)  | byte_(t[1] << 3);
    out[11 * blk + 2]  = byte_(t[1] >> 5)  | byte_(t[2] << 6);
    out[11 * blk + 3]  = byte_(t[2] >> 2);
    out[11 * blk + 4]  = byte_(t[2] >> 10) | byte_(t[3] << 1);
    out[11 * blk + 5]  = byte_(t[3] >> 7)  | byte_(t[4] << 4);
    out[11 * blk + 6]  = byte_(t[4] >> 4)  | byte_(t[5] << 7);
    out[11 * blk + 7]  = byte_(t[5] >> 1);
    out[11 * blk + 8]  = byte_(t[5] >> 9)  | byte_(t[6] << 2);
    out[11 * blk + 9]  = byte_(t[6] >> 6)  | byte_(t[7] << 5);
    out[11 * blk + 10] = byte_(t[7] >> 3);
  }
  return out;
}

/**
 * Decompresses 1408 bytes into K=4 polynomials using du=11 bits per coefficient,
 * unpacking 11 bytes into 8 coefficients per block.
 */
export function decompressU(b: Uint8Array): Int16Array[] {
  const u: Int16Array[] = Array.from({ length: K }, () => new Int16Array(N));
  for (let blk = 0; blk < K * N / 8; blk++) {
    const t: number[] = [
      b[11 * blk + 0] | (b[11 * blk + 1] << 8),
      (b[11 * blk + 1] >> 3) | (b[11 * blk + 2] << 5),
      (b[11 * blk + 2] >> 6) | (b[11 * blk + 3] << 2) | (b[11 * blk + 4] << 10),
      (b[11 * blk + 4] >> 1) | (b[11 * blk + 5] << 7),
      (b[11 * blk + 5] >> 4) | (b[11 * blk + 6] << 4),
      (b[11 * blk + 6] >> 7) | (b[11 * blk + 7] << 1) | (b[11 * blk + 8] << 9),
      (b[11 * blk + 8] >> 2) | (b[11 * blk + 9] << 6),
      (b[11 * blk + 9] >> 5) | (b[11 * blk + 10] << 3),
    ];
    for (let j = 0; j < 8; j++) {
      const idx = blk * 8 + j;
      u[Math.floor(idx / N)][idx % N] = int16(((uint16(t[j] & 0x7ff) * Q) + 1024) >> 11);
    }
  }
  return u;
}

// ---------------------------------------------------------------------------
// compressV / decompressV  (dv=5, DV*N/8 = 160 bytes)
// ---------------------------------------------------------------------------

/**
 * Compresses the v polynomial to 160 bytes using dv=5 bits per coefficient,
 * packing 8 coefficients into 5 bytes.
 */
export function compressV(v: Int16Array): Uint8Array {
  const out = new Uint8Array(160); // DV*N/8 = 5*256/8 = 160
  for (let i = 0; i < N / 8; i++) {
    const t: number[] = new Array(8);
    for (let j = 0; j < 8; j++) {
      let c = uint16(int16(v[8 * i + j]));
      c += (c >> 15) & Q;
      t[j] = Math.floor(((c << DV) + Math.floor(Q / 2)) / Q) & 0x1f;
    }
    out[5 * i + 0] = byte_(t[0])      | byte_(t[1] << 5);
    out[5 * i + 1] = byte_(t[1] >> 3) | byte_(t[2] << 2) | byte_(t[3] << 7);
    out[5 * i + 2] = byte_(t[3] >> 1) | byte_(t[4] << 4);
    out[5 * i + 3] = byte_(t[4] >> 4) | byte_(t[5] << 1) | byte_(t[6] << 6);
    out[5 * i + 4] = byte_(t[6] >> 2) | byte_(t[7] << 3);
  }
  return out;
}

/**
 * Decompresses 160 bytes into the v polynomial using dv=5 bits per coefficient,
 * unpacking 5 bytes into 8 coefficients per block.
 */
export function decompressV(b: Uint8Array): Int16Array {
  const r = new Int16Array(N);
  for (let i = 0; i < N / 8; i++) {
    const t: number[] = [
      b[5 * i + 0] & 31,
      (b[5 * i + 0] >> 5) | ((b[5 * i + 1] & 7) << 3),
      (b[5 * i + 1] >> 2) & 31,
      (b[5 * i + 1] >> 7) | ((b[5 * i + 2] & 15) << 1),
      (b[5 * i + 2] >> 4) | ((b[5 * i + 3] & 1) << 4),
      (b[5 * i + 3] >> 1) & 31,
      (b[5 * i + 3] >> 6) | ((b[5 * i + 4] & 7) << 2),
      b[5 * i + 4] >> 3,
    ];
    for (let j = 0; j < 8; j++) {
      r[8 * i + j] = int16(((uint16(t[j]) * Q) + 16) >> DV);
    }
  }
  return r;
}
