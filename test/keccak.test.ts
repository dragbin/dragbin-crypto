import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  sha3_256,
  sha3_512,
  sha3_512_two,
  shake128,
  shake128_two,
  shake256,
  shake256_two,
  shake256_three,
} from '../src/mlkem/keccak.js';

// OpenSSL via Node is an independent oracle for our TypeScript Keccak code.
// Include padding boundaries at each sponge rate and multiple absorption blocks.
const INPUT_LENGTHS = [0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 336, 1024];

describe('SHA3 and SHAKE interoperability with OpenSSL', () => {
  it.each(INPUT_LENGTHS)('matches independent digests for %i input bytes', (length) => {
    const input = Uint8Array.from({ length }, (_, i) => (i * 73 + 19) & 0xff);
    const digest = (name: string, outputLength?: number) => new Uint8Array(
      createHash(name, outputLength === undefined ? undefined : { outputLength })
        .update(input).digest(),
    );
    expect(sha3_256(input)).toEqual(digest('sha3-256'));
    expect(sha3_512(input)).toEqual(digest('sha3-512'));

    for (const outputLength of [0, 1, 32, 135, 136, 137, 167, 168, 169, 512]) {
      expect(shake128(input, outputLength)).toEqual(digest('shake128', outputLength));
      expect(shake256(input, outputLength)).toEqual(digest('shake256', outputLength));
    }

    // An input boundary between buffers must behave like ordinary concatenation,
    // including empty buffers and a split exactly at an absorption boundary.
    for (const split of new Set([0, Math.min(length, 72), Math.min(length, 136), length])) {
      const a = input.subarray(0, split);
      const b = input.subarray(split);
      expect(sha3_512_two(a, b)).toEqual(digest('sha3-512'));
      expect(shake128_two(a, b, 512)).toEqual(digest('shake128', 512));
      expect(shake256_two(a, b, 512)).toEqual(digest('shake256', 512));
      expect(shake256_three(a, new Uint8Array(), b, 512)).toEqual(digest('shake256', 512));
      const middle = Math.floor(b.length / 2);
      expect(shake256_three(a, b.subarray(0, middle), b.subarray(middle), 512))
        .toEqual(digest('shake256', 512));
    }
  });
});
