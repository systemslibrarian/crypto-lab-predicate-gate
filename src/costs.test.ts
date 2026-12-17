import { describe, expect, it } from 'vitest';
import { familySize, measureCosts } from './costs';
import { seededRandom } from './crypto/rand';

/*
 * Expected sizes are written from the scheme and the encodings, not imported:
 * Wee17 §5.1 with k = 1 puts 2 + n elements in G1 and 3 in G2; the unary
 * comparison encoding over HVE is 2 coordinates per position, and the range
 * encoding carries two unary blocks.
 */
describe('measured costs follow the scheme', () => {
  for (const n of [4, 8]) {
    it(`comparison over 1..${n}: dimension ${2 * n}, ${2 + 2 * n} G1 elements, 3 G2, 3 pairings`, () => {
      const r = measureCosts('comparison', n, seededRandom(`costs-c${n}`));
      expect(r.dimension).toBe(2 * n);
      expect(r.ciphertextG1).toBe(2 + 2 * n);
      expect(r.ciphertextBytes).toBe((2 + 2 * n) * 48);
      expect(r.keyG2).toBe(3);
      expect(r.keyBytes).toBe(3 * 96);
      expect(r.pairingsPerDecrypt).toBe(3);
    });
    it(`range over 1..${n}: dimension ${4 * n}`, () => {
      const r = measureCosts('range', n, seededRandom(`costs-r${n}`));
      expect(r.dimension).toBe(4 * n);
      expect(r.ciphertextG1).toBe(2 + 4 * n);
    });
  }
  it('BW07 §3 baseline: n comparisons, n(n+1)/2 ranges', () => {
    expect(familySize('comparison', 16)).toBe(16);
    expect(familySize('range', 16)).toBe(136);
    expect(familySize('range', 1)).toBe(1);
  });
});
