/**
 * Pinned cross-language fixtures.
 *
 * Each row records a query, a record, the key and record vectors this lab
 * compiles them to, and the match bit the REAL scheme produced. The Python
 * tests (python/tests/test_model.py) re-derive the expected bit from the
 * predicate's definition with their own code and check <z, y> = 0 mod q with
 * their own arithmetic, so the two languages share no code path.
 *
 * `npm run fixtures:update` rewrites the file; the normal run regenerates the
 * rows from the same seed and requires byte-equality with what is committed.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { gtEq } from './crypto/group';
import { seededRandom } from './crypto/rand';
import { decrypt, encrypt, keygen, setup } from './crypto/wee17';
import {
  WILDCARD,
  anonIbeKey,
  anonIbeRecord,
  atMostKey,
  atMostRecord,
  hveKey,
  hveRecord,
  polyFromRoots,
  powerRecord,
  rangeKey,
  rangeRecord,
  thresholdKey,
  thresholdRecord,
  type Vec,
} from './encodings/encodings';

const FILE = new URL('../python/fixtures/encodings.json', import.meta.url);

interface Row {
  kind: string;
  query: unknown;
  record: unknown;
  key_vector: string[];
  record_vector: string[];
  matched: boolean;
}

function build(): Row[] {
  const rng = seededRandom('fixtures-v1');
  const cache = new Map<number, ReturnType<typeof setup>>();
  const run = (y: Vec, z: Vec): boolean => {
    let sys = cache.get(y.length);
    if (!sys) {
      sys = setup(y.length, rng);
      cache.set(y.length, sys);
    }
    const { ct, kem } = encrypt(sys.mpk, z, rng);
    return gtEq(decrypt(ct, keygen(sys.msk, y, rng).key), kem);
  };
  const rows: Row[] = [];
  const push = (kind: string, query: unknown, record: unknown, y: Vec, z: Vec) =>
    rows.push({ kind, query, record, key_vector: y.map(String), record_vector: z.map(String), matched: run(y, z) });

  for (const [i, j] of [[7, 7], [7, 8]]) push('identity', { identity: i }, { identity: j }, anonIbeKey(BigInt(i!)), anonIbeRecord(BigInt(j!)));
  const patterns: [(number | '*')[], number[]][] = [
    [[3, '*', 7], [3, 9, 7]],
    [[3, '*', 7], [3, 9, 8]],
    [[1, 3], [2, 2]],
  ];
  for (const [p, x] of patterns) {
    push(
      'hve',
      { pattern: p },
      { attributes: x },
      hveKey(p.map((v) => (v === '*' ? WILDCARD : BigInt(v)))),
      hveRecord(x.map(BigInt), rng),
    );
  }
  for (const w of [5, 6]) push('or', { values: [2, 5, 11], degree: 3 }, { value: w }, polyFromRoots([2n, 5n, 11n], 3), powerRecord(BigInt(w), 3));
  const S = [1, 2, 3, 4];
  for (const [rec, t] of [[[1, 2, 6], 2], [[1, 2, 3, 6], 2]] as [number[], number][]) {
    push('threshold', { universe: 8, set: S }, { set: rec, t }, thresholdKey(8, new Set(S)), thresholdRecord(8, new Set(rec), t));
  }
  for (const [x, a] of [[3, 5], [6, 5]]) push('at_most', { a, n: 8 }, { x, n: 8 }, atMostKey(a!, 8), atMostRecord(x!, 8, rng));
  for (const x of [2, 4]) push('range', { a: 3, b: 6, n: 8 }, { x, n: 8 }, rangeKey(3, 6, 8), rangeRecord(x, 8, rng));
  return rows;
}

describe('cross-language fixtures', () => {
  it('match what is committed in python/fixtures/encodings.json', () => {
    const rows = build();
    const text = JSON.stringify({ generator: 'src/fixtures.test.ts', seed: 'fixtures-v1', rows }, null, 2) + '\n';
    if (process.env.UPDATE_FIXTURES) writeFileSync(FILE, text);
    expect(readFileSync(FILE, 'utf8')).toBe(text);
  });
});
