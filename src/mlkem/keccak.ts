/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM). Keccak-f1600 per NIST FIPS 202.
 */

// ---------------------------------------------------------------------------
// Round constants: NIST FIPS 202 Table 2, stored as [lo32, hi32] pairs.
// ---------------------------------------------------------------------------
const RC: Array<[number, number]> = [
  [0x00000001, 0x00000000], [0x00008082, 0x00000000],
  [0x0000808a, 0x80000000], [0x80008000, 0x80000000],
  [0x0000808b, 0x00000000], [0x80000001, 0x00000000],
  [0x80008081, 0x80000000], [0x00008009, 0x80000000],
  [0x0000008a, 0x00000000], [0x00000088, 0x00000000],
  [0x80008009, 0x00000000], [0x8000000a, 0x00000000],
  [0x8000808b, 0x00000000], [0x0000008b, 0x80000000],
  [0x00008089, 0x80000000], [0x00008003, 0x80000000],
  [0x00008002, 0x80000000], [0x00000080, 0x80000000],
  [0x0000800a, 0x00000000], [0x8000000a, 0x80000000],
  [0x80008081, 0x80000000], [0x00008080, 0x80000000],
  [0x80000001, 0x00000000], [0x80008008, 0x80000000],
];

// ---------------------------------------------------------------------------
// Rho rotation amounts per NIST FIPS 202 Table 2.
// Index = linear lane index (5*y + x), R[0] = 0 (lane (0,0) is never rotated).
// ---------------------------------------------------------------------------
const RHO: number[] = [
  // lane(0,0)  lane(1,0)  lane(2,0)  lane(3,0)  lane(4,0)
       0,         1,         62,        28,         27,
  // lane(0,1)  lane(1,1)  lane(2,1)  lane(3,1)  lane(4,1)
      36,        44,          6,        55,         20,
  // lane(0,2)  lane(1,2)  lane(2,2)  lane(3,2)  lane(4,2)
       3,        10,         43,        25,         39,
  // lane(0,3)  lane(1,3)  lane(2,3)  lane(3,3)  lane(4,3)
      41,        45,         15,        21,          8,
  // lane(0,4)  lane(1,4)  lane(2,4)  lane(3,4)  lane(4,4)
      18,         2,         61,        56,         14,
];

// ---------------------------------------------------------------------------
// 64-bit left rotation of a (lo32, hi32) split integer.
// Returns [new_lo, new_hi].
// ---------------------------------------------------------------------------
function rotl(lo: number, hi: number, shift: number): [number, number] {
  if (shift === 0) return [lo, hi];
  if (shift < 32) {
    return [
      (lo << shift) | (hi >>> (32 - shift)),
      (hi << shift) | (lo >>> (32 - shift)),
    ];
  }
  if (shift === 32) return [hi, lo];
  const s = shift - 32;
  return [
    (hi << s) | (lo >>> (32 - s)),
    (lo << s) | (hi >>> (32 - s)),
  ];
}

// ---------------------------------------------------------------------------
// keccakF1600: applies 24 rounds of Keccak-f1600 to the 50-element state
// in place. Lane i is stored as state[2*i] (lo32) and state[2*i+1] (hi32).
// ---------------------------------------------------------------------------
function keccakF1600(state: Uint32Array): void {
  // Temporary arrays for theta C and D values (5 lanes each = 10 u32 words).
  const C = new Uint32Array(10); // C[2*x], C[2*x+1] = lo/hi of column x parity
  const B = new Uint32Array(50); // scratch for rho/pi and chi

  for (let round = 0; round < 24; round++) {
    // -----------------------------------------------------------------------
    // Theta (θ)
    // C[x] = A[x,0] XOR A[x,1] XOR A[x,2] XOR A[x,3] XOR A[x,4]
    // D[x] = C[(x+4)%5] XOR ROT64(C[(x+1)%5], 1)
    // A[x,y] ^= D[x]  for all y
    // -----------------------------------------------------------------------
    for (let x = 0; x < 5; x++) {
      let cLo = state[2 * x] ^ state[2 * (x + 5)] ^ state[2 * (x + 10)] ^ state[2 * (x + 15)] ^ state[2 * (x + 20)];
      let cHi = state[2 * x + 1] ^ state[2 * (x + 5) + 1] ^ state[2 * (x + 10) + 1] ^ state[2 * (x + 15) + 1] ^ state[2 * (x + 20) + 1];
      C[2 * x] = cLo;
      C[2 * x + 1] = cHi;
    }
    for (let x = 0; x < 5; x++) {
      const prevX = (x + 4) % 5;
      const nextX = (x + 1) % 5;
      const [rLo, rHi] = rotl(C[2 * nextX], C[2 * nextX + 1], 1);
      const dLo = C[2 * prevX] ^ rLo;
      const dHi = C[2 * prevX + 1] ^ rHi;
      // XOR D[x] into all 5 rows at column x
      for (let y = 0; y < 5; y++) {
        const idx = 2 * (5 * y + x);
        state[idx] ^= dLo;
        state[idx + 1] ^= dHi;
      }
    }

    // -----------------------------------------------------------------------
    // Rho (ρ) + Pi (π) combined into B
    // B[pi(x,y)] = ROT64(A[x,y], rho(x,y))
    // pi: (x,y) -> (y, (2x+3y) mod 5)
    // We iterate all 25 lanes, apply rho then place into pi-permuted position.
    // -----------------------------------------------------------------------
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const srcIdx = 5 * y + x;
        const dstX = y;
        const dstY = (2 * x + 3 * y) % 5;
        const dstIdx = 5 * dstY + dstX;
        const rot = RHO[srcIdx];
        const [rLo, rHi] = rotl(state[2 * srcIdx], state[2 * srcIdx + 1], rot);
        B[2 * dstIdx] = rLo;
        B[2 * dstIdx + 1] = rHi;
      }
    }

    // -----------------------------------------------------------------------
    // Chi (χ)
    // A[x,y] = B[x,y] XOR ((~B[(x+1)%5, y]) AND B[(x+2)%5, y])
    // Process row by row, snapshotting the 5 lane values before overwriting.
    // -----------------------------------------------------------------------
    for (let y = 0; y < 5; y++) {
      // Snapshot the 5 lanes of this row from B
      const b0lo = B[2 * (5 * y + 0)]; const b0hi = B[2 * (5 * y + 0) + 1];
      const b1lo = B[2 * (5 * y + 1)]; const b1hi = B[2 * (5 * y + 1) + 1];
      const b2lo = B[2 * (5 * y + 2)]; const b2hi = B[2 * (5 * y + 2) + 1];
      const b3lo = B[2 * (5 * y + 3)]; const b3hi = B[2 * (5 * y + 3) + 1];
      const b4lo = B[2 * (5 * y + 4)]; const b4hi = B[2 * (5 * y + 4) + 1];

      state[2 * (5 * y + 0)] = b0lo ^ (~b1lo & b2lo);
      state[2 * (5 * y + 0) + 1] = b0hi ^ (~b1hi & b2hi);
      state[2 * (5 * y + 1)] = b1lo ^ (~b2lo & b3lo);
      state[2 * (5 * y + 1) + 1] = b1hi ^ (~b2hi & b3hi);
      state[2 * (5 * y + 2)] = b2lo ^ (~b3lo & b4lo);
      state[2 * (5 * y + 2) + 1] = b2hi ^ (~b3hi & b4hi);
      state[2 * (5 * y + 3)] = b3lo ^ (~b4lo & b0lo);
      state[2 * (5 * y + 3) + 1] = b3hi ^ (~b4hi & b0hi);
      state[2 * (5 * y + 4)] = b4lo ^ (~b0lo & b1lo);
      state[2 * (5 * y + 4) + 1] = b4hi ^ (~b0hi & b1hi);
    }

    // -----------------------------------------------------------------------
    // Iota (ι): XOR round constant into lane (0,0)
    // -----------------------------------------------------------------------
    state[0] ^= RC[round][0];
    state[1] ^= RC[round][1];
  }
}

// ---------------------------------------------------------------------------
// absorbMulti: core sponge absorb for multiple concatenated input buffers.
// Absorbs all buffers as if concatenated, then applies the domain padding and
// fires keccakF1600. This allows _two/_three variants with zero allocation.
//
// padding: 0x06 for SHA-3, 0x1f for SHAKE.
// ---------------------------------------------------------------------------
function absorbMulti(
  state: Uint32Array,
  rate: number,
  padding: number,
  buffers: Uint8Array[],
): void {
  // Position within the current rate-block (byte offset into state lanes)
  let pos = 0;

  for (const buf of buffers) {
    for (let i = 0; i < buf.length; i++) {
      // XOR byte into state. Lane = pos >> 3, byte within lane = pos & 7.
      const lane = pos >>> 3;
      const bytePos = pos & 7;
      if (bytePos < 4) {
        state[2 * lane] ^= buf[i] << (8 * bytePos);
      } else {
        state[2 * lane + 1] ^= buf[i] << (8 * (bytePos - 4));
      }
      pos++;
      if (pos === rate) {
        keccakF1600(state);
        pos = 0;
      }
    }
  }

  // Apply domain-separation padding byte at current position
  {
    const lane = pos >>> 3;
    const bytePos = pos & 7;
    if (bytePos < 4) {
      state[2 * lane] ^= padding << (8 * bytePos);
    } else {
      state[2 * lane + 1] ^= padding << (8 * (bytePos - 4));
    }
  }

  // Set the last byte of the rate block to 0x80 (OR with existing content)
  {
    const lastByteIdx = rate - 1;
    const lane = lastByteIdx >>> 3;
    const bytePos = lastByteIdx & 7;
    if (bytePos < 4) {
      state[2 * lane] ^= 0x80 << (8 * bytePos);
    } else {
      state[2 * lane + 1] ^= 0x80 << (8 * (bytePos - 4));
    }
  }

  keccakF1600(state);
}

// ---------------------------------------------------------------------------
// squeeze: extract outLen bytes from the state sponge after absorb.
// Reads state in little-endian byte order (lo32 first, then hi32 per lane).
// Re-applies keccakF1600 every rate bytes for XOF output.
// ---------------------------------------------------------------------------
function squeeze(state: Uint32Array, rate: number, outLen: number): Uint8Array {
  const out = new Uint8Array(outLen);
  let pos = 0; // position within the current rate-block

  for (let outPos = 0; outPos < outLen; outPos++) {
    if (pos === rate) {
      keccakF1600(state);
      pos = 0;
    }
    const lane = pos >>> 3;
    const bytePos = pos & 7;
    let word: number;
    let shift: number;
    if (bytePos < 4) {
      word = state[2 * lane];
      shift = 8 * bytePos;
    } else {
      word = state[2 * lane + 1];
      shift = 8 * (bytePos - 4);
    }
    out[outPos] = (word >>> shift) & 0xff;
    pos++;
  }

  return out;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/** SHA3-256: rate=136, output=32 bytes */
export function sha3_256(data: Uint8Array): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 136, 0x06, [data]);
  return squeeze(state, 136, 32);
}

/** SHA3-512: rate=72, output=64 bytes */
export function sha3_512(data: Uint8Array): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 72, 0x06, [data]);
  return squeeze(state, 72, 64);
}

/** SHA3-512 of two concatenated inputs (avoids allocation) */
export function sha3_512_two(a: Uint8Array, b: Uint8Array): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 72, 0x06, [a, b]);
  return squeeze(state, 72, 64);
}

/** SHAKE-128: rate=168, variable output length */
export function shake128(data: Uint8Array, outLen: number): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 168, 0x1f, [data]);
  return squeeze(state, 168, outLen);
}

/** SHAKE-128 with two concatenated inputs */
export function shake128_two(a: Uint8Array, b: Uint8Array, outLen: number): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 168, 0x1f, [a, b]);
  return squeeze(state, 168, outLen);
}

/** SHAKE-256: rate=136, variable output length */
export function shake256(data: Uint8Array, outLen: number): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 136, 0x1f, [data]);
  return squeeze(state, 136, outLen);
}

/** SHAKE-256 with two concatenated inputs (used in encap/decap) */
export function shake256_two(a: Uint8Array, b: Uint8Array, outLen: number): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 136, 0x1f, [a, b]);
  return squeeze(state, 136, outLen);
}

/** SHAKE-256 with three concatenated inputs (used in PRF) */
export function shake256_three(a: Uint8Array, b: Uint8Array, c: Uint8Array, outLen: number): Uint8Array {
  const state = new Uint32Array(50);
  absorbMulti(state, 136, 0x1f, [a, b, c]);
  return squeeze(state, 136, outLen);
}
