/**
 * Costs, measured and computed.
 *
 * The page never prints a size or a pairing count it did not take from an
 * actual object or an actual counter. The one exception is Boneh-Waters'
 * "trivial construction" baseline (BW07 §3): one ordinary public-key
 * ciphertext per predicate in the family. That is computed from its formula
 * and labelled as such; nothing implements it.
 */
import { G1_BYTES, G2_BYTES, readCounts, resetCounts } from './crypto/group';
import { secureRandom, type RandomSource } from './crypto/rand';
import { decrypt, encrypt, keygen, setup } from './crypto/wee17';
import { atMostKey, atMostRecord, rangeKey, rangeRecord } from './encodings/encodings';

export type CostFamily = 'comparison' | 'range';

export interface CostReport {
  readonly family: CostFamily;
  readonly n: number;
  readonly dimension: number;
  readonly ciphertextG1: number;
  readonly ciphertextBytes: number;
  readonly keyG2: number;
  readonly keyBytes: number;
  readonly pairingsPerDecrypt: number;
  readonly encryptMs: number;
  readonly decryptMs: number;
  /** BW07 §3 trivial construction: number of predicates in the family. */
  readonly trivialPredicates: number;
}

/** Predicates in the family over values 1..n: n thresholds, or n(n+1)/2 ranges. */
export function familySize(family: CostFamily, n: number): number {
  return family === 'comparison' ? n : (n * (n + 1)) / 2;
}

export function measureCosts(family: CostFamily, n: number, rng: RandomSource = secureRandom): CostReport {
  const record = family === 'comparison' ? atMostRecord(Math.ceil(n / 2), n, rng) : rangeRecord(Math.ceil(n / 2), n, rng);
  const keyVec = family === 'comparison' ? atMostKey(n, n) : rangeKey(1, n, n);
  // Read from the compiled vector, not from a formula.
  const dimension = record.length;
  const { mpk, msk } = setup(dimension, rng);
  let t = performance.now();
  const { ct } = encrypt(mpk, record, rng);
  const encryptMs = performance.now() - t;
  const { key } = keygen(msk, keyVec, rng);
  resetCounts();
  t = performance.now();
  decrypt(ct, key);
  const decryptMs = performance.now() - t;
  const pairingsPerDecrypt = readCounts().pairings;
  const ciphertextG1 = ct.c0.length + ct.c.length;
  const keyG2 = key.k0.length + 1;
  return {
    family,
    n,
    dimension,
    ciphertextG1,
    ciphertextBytes: ciphertextG1 * G1_BYTES,
    keyG2,
    keyBytes: keyG2 * G2_BYTES,
    pairingsPerDecrypt,
    encryptMs,
    decryptMs,
    trivialPredicates: familySize(family, n),
  };
}
