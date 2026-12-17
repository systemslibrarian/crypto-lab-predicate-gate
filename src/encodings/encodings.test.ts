/**
 * Every expected outcome in this file is written by hand from the predicate's
 * DEFINITION (identity equality, pattern match, membership, overlap count,
 * comparison), never from running the encoding and recording what it said.
 * Each row is then run through the real scheme.
 */
import { describe, expect, it } from 'vitest';
import { gtEq, mod } from '../crypto/group';
import { seededRandom } from '../crypto/rand';
import { decrypt, encrypt, keygen, setup, type MasterPublicKey, type MasterSecretKey } from '../crypto/wee17';
import {
  WILDCARD,
  andFalsePair,
  andKey,
  andRecord,
  anonIbeKey,
  anonIbeRecord,
  atMostKey,
  atMostRecord,
  dot,
  hveKey,
  hveRecord,
  polyFromRoots,
  powerRecord,
  rangeKey,
  rangeRecord,
  thresholdKey,
  thresholdRecord,
  type PatternEntry,
  type Vec,
} from './encodings';

const rng = seededRandom('encodings');
const systems = new Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>();
function system(n: number) {
  let s = systems.get(n);
  if (!s) {
    s = setup(n, rng);
    systems.set(n, s);
  }
  return s;
}

/** Run the real scheme: encrypt the record vector, issue the key, decapsulate. */
function realMatch(key: Vec, record: Vec): boolean {
  expect(key.length).toBe(record.length);
  const { mpk, msk } = system(key.length);
  const { ct, kem } = encrypt(mpk, record, rng);
  const { key: k } = keygen(msk, key, rng);
  return gtEq(decrypt(ct, k), kem);
}

describe('anonymous IBE (KSW08 §5.1)', () => {
  it('<(1, I), (-J, 1)> = I - J, sign pinned', () => {
    expect(dot(anonIbeKey(7n), anonIbeRecord(5n))).toBe(2n);
    expect(dot(anonIbeKey(5n), anonIbeRecord(7n))).toBe(mod(-2n));
  });
  const rows: [bigint, bigint, boolean][] = [
    [42n, 42n, true],
    [42n, 43n, false],
    [0n, 0n, true],
    [1n, 1000n, false],
  ];
  for (const [i, j, expected] of rows) {
    it(`key for ${i}, record for ${j}: ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(anonIbeKey(i), anonIbeRecord(j))).toBe(expected);
    });
  }
});

describe('hidden-vector encryption with wildcards (KSW08 §5.2)', () => {
  const rows: [PatternEntry[], bigint[], boolean][] = [
    [[3n, WILDCARD, 7n], [3n, 9n, 7n], true],
    [[3n, WILDCARD, 7n], [3n, 9n, 8n], false],
    [[1n, 2n, 3n], [1n, 2n, 3n], true],
    [[1n, 2n, 3n], [3n, 2n, 1n], false],
    [[1n, 3n], [2n, 2n], false], // the cancellation fixture, with randomisers
  ];
  for (const [pattern, x, expected] of rows) {
    it(`pattern (${pattern.join(', ')}) vs record (${x.join(', ')}): ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(hveKey(pattern), hveRecord(x, rng))).toBe(expected);
    });
  }

  it('BROKEN MODE: without randomisers, a = (1, 3) and x = (2, 2) falsely match', () => {
    const key = hveKey([1n, 3n]);
    const broken = hveRecord([2n, 2n], rng, { noRandomisers: true });
    expect(dot(key, broken)).toBe(0n); // (1-2) + (3-2) = 0
    expect(realMatch(key, broken)).toBe(true);
    const real = hveRecord([2n, 2n], rng);
    expect(dot(key, real)).not.toBe(0n);
    expect(realMatch(key, real)).toBe(false);
  });

  it('an all-wildcard pattern is the zero key vector, which KeyGen refuses', () => {
    const key = hveKey([WILDCARD, WILDCARD, WILDCARD]);
    expect(key.every((v) => v === 0n)).toBe(true);
    expect(() => realMatch(key, hveRecord([1n, 2n, 3n], rng))).toThrow(/zero key vector/);
  });

  it('the randomisers are fresh per record', () => {
    const a = hveRecord([5n, 6n], rng);
    const b = hveRecord([5n, 6n], rng);
    expect(a).not.toEqual(b);
  });
});

describe('OR of equalities by polynomial roots (KSW08 §5.3-5.4)', () => {
  it('builds (x - 2)(x - 5) = x^2 - 7x + 10 as (1, -7, 10)', () => {
    expect(polyFromRoots([2n, 5n], 2)).toEqual([1n, mod(-7n), 10n]);
  });
  it('pads to the declared degree with leading zeros', () => {
    expect(polyFromRoots([4n], 3)).toEqual([0n, 0n, 1n, mod(-4n)]);
  });
  const roots = [2n, 5n, 11n];
  for (const w of [2n, 5n, 11n, 3n, 0n, 12n]) {
    const expected = w === 2n || w === 5n || w === 11n;
    it(`value ${w} against {2, 5, 11}: ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(polyFromRoots(roots, 3), powerRecord(w, 3))).toBe(expected);
    });
  }
});

describe('AND with a random weight (KSW08 §5.4)', () => {
  const rho = rng.nonzero();
  const rows: [bigint, bigint, boolean][] = [
    [4n, 9n, true],
    [4n, 8n, false],
    [5n, 9n, false],
    [9n, 4n, false],
  ];
  for (const [x1, x2, expected] of rows) {
    it(`(x1, x2) = (${x1}, ${x2}) against (4, 9): ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(andKey(4n, 9n, rho), andRecord(x1, x2))).toBe(expected);
    });
  }
  it('footnote 2: knowing rho yields a non-matching pair that satisfies p', () => {
    const [x1, x2] = andFalsePair(4n, 9n, rho);
    expect(x1 === 4n && x2 === 9n).toBe(false);
    expect(realMatch(andKey(4n, 9n, rho), andRecord(x1, x2))).toBe(true);
  });
});

describe('exact threshold (KSW08 §5.5)', () => {
  const S = new Set([1, 2, 3, 4]);
  const cases: [number[], number, boolean][] = [
    [[1, 2, 6], 2, true], // overlap {1,2} = 2
    [[1, 2, 3, 6], 2, false], // overlap 3, not exactly 2
    [[1, 6, 7], 2, false], // overlap 1
    [[5, 6, 7], 0, true], // overlap 0 = t
    [[1, 2, 3, 4], 4, true],
  ];
  for (const [rec, t, expected] of cases) {
    it(`S = {1,2,3,4}, S' = {${rec.join(',')}}, t = ${t}: ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(thresholdKey(8, S), thresholdRecord(8, new Set(rec), t))).toBe(expected);
    });
  }
  it('boundaries t - 1, t, t + 1 around an overlap of 2', () => {
    const rec = new Set([1, 2, 7]);
    expect(realMatch(thresholdKey(8, S), thresholdRecord(8, rec, 1))).toBe(false);
    expect(realMatch(thresholdKey(8, S), thresholdRecord(8, rec, 2))).toBe(true);
    expect(realMatch(thresholdKey(8, S), thresholdRecord(8, rec, 3))).toBe(false);
  });
});

describe('comparison over HVE (BW07 §6): the token tests x <= a', () => {
  const n = 8;
  for (const [x, a] of [[3, 5], [5, 5], [6, 5], [1, 1], [8, 1], [1, 8]] as [number, number][]) {
    const expected = x <= a;
    it(`x = ${x}, a = ${a}: ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(atMostKey(a, n), atMostRecord(x, n, rng))).toBe(expected);
    });
  }
});

describe('range over HVE (BW07 §6): x >= a AND x <= b', () => {
  const n = 8;
  const [a, b] = [3, 6];
  for (const x of [2, 3, 4, 6, 7]) {
    const expected = x >= a && x <= b;
    it(`x = ${x} in [3, 6]: ${expected ? 'match' : 'no match'}`, () => {
      expect(realMatch(rangeKey(a, b, n), rangeRecord(x, n, rng))).toBe(expected);
    });
  }
  it('a single-point range [5, 5] matches only 5', () => {
    for (let x = 1; x <= n; x++) {
      expect(dot(rangeKey(5, 5, n), rangeRecord(x, n, seededRandom(`pt${x}`))) === 0n).toBe(x === 5);
    }
  });
  it('refuses an empty range', () => {
    expect(() => rangeKey(6, 3, n)).toThrow(/empty range/);
  });
  it('refuses a value outside 1..n', () => {
    expect(() => atMostRecord(0, n, rng)).toThrow(/outside/);
    expect(() => atMostKey(9, n)).toThrow(/outside/);
  });
});
