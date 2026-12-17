import { describe, expect, it } from 'vitest';
import { seededRandom } from '../crypto/rand';
import { encrypt, keygen, setup } from '../crypto/wee17';
import { atMostKey, atMostRecord } from '../encodings/encodings';
import { binarySearch, comparisonOracle, recoverThreshold, searchBudget } from './leak';

describe('binary search over authorised comparison tokens', () => {
  it('pins every x in 1..16 within ceil(log2 16) = 4 plain-oracle answers', () => {
    for (let x = 1; x <= 16; x++) {
      const { value, steps } = binarySearch(16, (a) => x <= a);
      expect(value).toBe(x);
      expect(steps.length).toBeLessThanOrEqual(4);
    }
  });

  it('recovers the encrypted value from real decapsulations (n = 8)', () => {
    const rng = seededRandom('leak');
    const n = 8;
    const { mpk, msk } = setup(2 * n, rng);
    for (const hidden of [1, 4, 8]) {
      const { ct, kem } = encrypt(mpk, atMostRecord(hidden, n, rng), rng);
      const { value, steps } = binarySearch(n, comparisonOracle(msk, ct, kem, n, rng));
      expect(value).toBe(hidden);
      expect(steps.length).toBeLessThanOrEqual(searchBudget(n));
      // Each answer agrees with the definition of the token, x <= a.
      for (const step of steps) expect(step.answer).toBe(hidden <= step.threshold);
    }
  });
});

describe('a public-key token does not hide its own query', () => {
  it('encrypting chosen records reveals the threshold a', () => {
    const rng = seededRandom('query');
    const n = 8;
    const { mpk, msk } = setup(2 * n, rng);
    for (const a of [1, 5, 8]) {
      const { key } = keygen(msk, atMostKey(a, n), rng);
      const { threshold, opened } = recoverThreshold(mpk, key, n, rng);
      expect(threshold).toBe(a);
      expect(opened).toEqual(Array.from({ length: n }, (_, i) => i + 1 <= a));
    }
  });
});
