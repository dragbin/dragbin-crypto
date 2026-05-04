/**
 * Ported from antontutoveanu/crystals-kyber-javascript
 * (https://github.com/antontutoveanu/crystals-kyber-javascript, MIT © Anton Tutoveanu)
 * and adapted to NIST FIPS 203 (ML-KEM).
 */
export const N = 256;
export const Q = 3329;
export const K = 4;
export const ETA1 = 2;
export const ETA2 = 2;
export const DU = 11;
export const DV = 5;
export const SK_CPA_BYTES = K * 384;   // 1536
export const PK_BYTES = K * 384 + 32;  // 1568
export const SK_BYTES = SK_CPA_BYTES + PK_BYTES + 32 + 32;  // 3168
export const CT_BYTES = K * DU * 32 + DV * 32;  // 1568
export const C1_BYTES = K * DU * 32;   // 1408
export const C2_BYTES = DV * 32;       // 160
