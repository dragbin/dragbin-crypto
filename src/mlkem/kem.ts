/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
import { sha3_256, sha3_512_two, shake128_two, shake256_two } from './keccak.js';
import {
  polyNew, polyAdd, polySub, polyReduce, polyToMont,
  ntt, nttInverse, polyvecDotProduct,
  sampleNoiseFromPRF, generateMatrix,
} from './poly.js';
import {
  polyToBytes, polyFromBytes, polyToMsg, polyFromMsg,
  polyvecToBytes, polyvecFromBytes,
  compressU, decompressU, compressV, decompressV,
} from './encode.js';

const N = 256;
const K = 4;
const ETA1 = 2;
const ETA2 = 2;
const DU = 11;
const SK_CPA_BYTES = K * 384;   // 1536
const PK_BYTES = K * 384 + 32;  // 1568
const SK_BYTES = SK_CPA_BYTES + PK_BYTES + 32 + 32;  // 3168
const C1_BYTES = K * DU * 32;   // 1408

// ---------------------------------------------------------------------------
// Constant-time helpers
// ---------------------------------------------------------------------------

function ctEqual(a: Uint8Array, b: Uint8Array): number {
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return ((diff - 1) >>> 31) & 1;
}

function ctSelect(cond: number, a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  const mask = (-cond) >>> 0;  // 0xFFFFFFFF or 0
  for (let i = 0; i < a.length; i++) {
    out[i] = ((a[i] & mask) | (b[i] & (~mask >>> 0))) & 0xff;
  }
  return out;
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 15: K-PKE.KeyGen
// ---------------------------------------------------------------------------

function cpaPKEKeyGen(d: Uint8Array): { pk: Uint8Array; skCpa: Uint8Array } {
  // FIPS 203 change #1: G(d || K_BYTE) where K_BYTE = 0x04 (domain separation)
  const G = sha3_512_two(d, new Uint8Array([4]));
  const rho = G.slice(0, 32);
  const sigma = G.slice(32, 64);

  const A = generateMatrix(rho, K, false, shake128_two);

  let nonce = 0;
  const s: Int16Array[] = [];
  const e: Int16Array[] = [];

  for (let i = 0; i < K; i++) {
    s[i] = sampleNoiseFromPRF(shake256_two(sigma, new Uint8Array([nonce++]), ETA1 * N / 4), ETA1);
  }
  for (let i = 0; i < K; i++) {
    e[i] = sampleNoiseFromPRF(shake256_two(sigma, new Uint8Array([nonce++]), ETA1 * N / 4), ETA1);
  }

  for (let i = 0; i < K; i++) { ntt(s[i]); polyReduce(s[i]); }
  for (let i = 0; i < K; i++) ntt(e[i]);

  // t = A*s + e (all in NTT domain)
  const t: Int16Array[] = [];
  for (let i = 0; i < K; i++) {
    const ti = new Int16Array(N);  // zeroed
    polyvecDotProduct(ti, A[i], s);
    polyToMont(ti);
    polyAdd(ti, ti, e[i]);
    polyReduce(ti);
    t[i] = ti;
  }

  const pk = new Uint8Array(PK_BYTES);
  pk.set(polyvecToBytes(t), 0);
  pk.set(rho, K * 384);

  const skCpa = polyvecToBytes(s);

  return { pk, skCpa };
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 16: K-PKE.Encrypt
// ---------------------------------------------------------------------------

function cpaPKEEncrypt(pk: Uint8Array, msg: Uint8Array, coins: Uint8Array): Uint8Array {
  const tHat = polyvecFromBytes(pk.subarray(0, SK_CPA_BYTES));
  const rho = pk.subarray(SK_CPA_BYTES, SK_CPA_BYTES + 32);
  const At = generateMatrix(rho, K, true, shake128_two);

  let nonce = 0;
  const r: Int16Array[] = [];
  const e1: Int16Array[] = [];

  for (let i = 0; i < K; i++) {
    r[i] = sampleNoiseFromPRF(shake256_two(coins, new Uint8Array([nonce++]), ETA1 * N / 4), ETA1);
  }
  for (let i = 0; i < K; i++) {
    e1[i] = sampleNoiseFromPRF(shake256_two(coins, new Uint8Array([nonce++]), ETA2 * N / 4), ETA2);
  }
  const e2 = sampleNoiseFromPRF(shake256_two(coins, new Uint8Array([nonce++]), ETA2 * N / 4), ETA2);

  for (let i = 0; i < K; i++) { ntt(r[i]); polyReduce(r[i]); }

  // u = NTT^-1(At * r) + e1
  const u: Int16Array[] = [];
  for (let i = 0; i < K; i++) {
    const temp = new Int16Array(N);  // zeroed
    polyvecDotProduct(temp, At[i], r);
    nttInverse(temp);
    polyAdd(temp, temp, e1[i]);
    polyReduce(temp);
    u[i] = temp;
  }

  // v = NTT^-1(tHat^T * r) + e2 + polyFromMsg(msg)
  const v = new Int16Array(N);  // zeroed
  polyvecDotProduct(v, tHat, r);
  nttInverse(v);
  const mPoly = polyFromMsg(msg);
  polyAdd(v, v, e2);
  polyAdd(v, v, mPoly);
  polyReduce(v);

  const c1 = compressU(u);
  const c2 = compressV(v);
  const ct = new Uint8Array(c1.length + c2.length);
  ct.set(c1, 0);
  ct.set(c2, c1.length);
  return ct;
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 17: K-PKE.Decrypt
// ---------------------------------------------------------------------------

function cpaPKEDecrypt(skCpa: Uint8Array, ct: Uint8Array): Uint8Array {
  const u = decompressU(ct.subarray(0, C1_BYTES));
  const v = decompressV(ct.subarray(C1_BYTES));
  const s = polyvecFromBytes(skCpa);

  for (let i = 0; i < K; i++) ntt(u[i]);

  // w = v - NTT^-1(s^T * u)
  const temp = new Int16Array(N);  // zeroed
  polyvecDotProduct(temp, s, u);
  nttInverse(temp);
  polyReduce(temp);

  const w = new Int16Array(N);
  polySub(w, v, temp);
  polyReduce(w);

  return polyToMsg(w);
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 19: ML-KEM.KeyGen_internal
// ---------------------------------------------------------------------------

function mlKemKeyGenInternal(d: Uint8Array, z: Uint8Array): { ek: Uint8Array; dk: Uint8Array } {
  const { pk, skCpa } = cpaPKEKeyGen(d);
  const hPk = sha3_256(pk);

  const dk = new Uint8Array(SK_BYTES);  // 3168
  dk.set(skCpa, 0);           // [0:1536]   SK_CPA_BYTES
  dk.set(pk, SK_CPA_BYTES);   // [1536:3104] PK_BYTES
  dk.set(hPk, SK_CPA_BYTES + PK_BYTES);          // [3104:3136]
  dk.set(z, SK_CPA_BYTES + PK_BYTES + 32);        // [3136:3168]

  return { ek: pk, dk };
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 20: ML-KEM.Encaps_internal
// ---------------------------------------------------------------------------

function mlKemEncapsInternal(ek: Uint8Array, m: Uint8Array): { ct: Uint8Array; ss: Uint8Array } {
  const hEk = sha3_256(ek);
  // G(m || H(ek)) — m is NOT pre-hashed (FIPS 203 change)
  const G = sha3_512_two(m, hEk);
  const ss = G.slice(0, 32);
  const r = G.slice(32, 64);
  const ct = cpaPKEEncrypt(ek, m, r);
  return { ct, ss };
}

// ---------------------------------------------------------------------------
// FIPS 203 Algorithm 21: ML-KEM.Decaps
// ---------------------------------------------------------------------------

function mlKemDecaps(ct: Uint8Array, dk: Uint8Array): Uint8Array {
  const skCpa = dk.subarray(0, SK_CPA_BYTES);                    // [0:1536]
  const ek    = dk.subarray(SK_CPA_BYTES, SK_CPA_BYTES + PK_BYTES);   // [1536:3104]
  const hEk   = dk.subarray(SK_CPA_BYTES + PK_BYTES, SK_CPA_BYTES + PK_BYTES + 32);  // [3104:3136]
  const z     = dk.subarray(SK_CPA_BYTES + PK_BYTES + 32);        // [3136:3168]

  const mPrime = cpaPKEDecrypt(skCpa, ct);
  const G = sha3_512_two(mPrime, hEk);
  const kPrime = G.slice(0, 32);
  const rPrime = G.slice(32, 64);

  // J(z || ct) — full ciphertext, NOT sha3_256(ct) (FIPS 203 change)
  const kRej = shake256_two(z, ct, 32);

  const ctPrime = cpaPKEEncrypt(ek, mPrime, rPrime);

  const match = ctEqual(ct, ctPrime);
  return ctSelect(match, kPrime, kRej);
}

export { mlKemKeyGenInternal, mlKemEncapsInternal, mlKemDecaps };
