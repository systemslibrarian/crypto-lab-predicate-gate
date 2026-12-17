/**
 * What one bit at a time still gives away.
 *
 * 1. Collected answers. Each comparison token answers "is x <= a?" for one a.
 *    A holder of tokens for chosen thresholds runs binary search and pins the
 *    hidden value in at most ceil(log2 n) answers. Every token was issued by the
 *    authority, so this is AUTHORISED disclosure, not a break of the scheme.
 *
 * 2. The token's own query. Encryption is public, so a token holder can encrypt
 *    records of its own choosing and watch which ones its token opens. That
 *    reveals what the token tests. Shen, Shi and Waters (TCC 2009) state that
 *    predicate privacy is inherently impossible in the public-key setting for
 *    exactly this reason, and build their predicate-private scheme in the
 *    symmetric-key setting instead.
 *
 * Every answer below comes from a real decapsulation and a real AES-GCM tag
 * check; nothing reads the hidden value to produce an answer.
 */
import { gtEq } from '../crypto/group';
import type { RandomSource } from '../crypto/rand';
import { decrypt, encrypt, keygen, type Ciphertext, type MasterPublicKey, type MasterSecretKey } from '../crypto/wee17';
import { atMostKey, atMostRecord } from '../encodings/encodings';
import type { GTElement } from '../crypto/group';

export interface AskStep {
  readonly threshold: number;
  readonly answer: boolean;
}

/** Binary search for x in 1..n with an oracle that answers "x <= a". */
export function binarySearch(n: number, ask: (a: number) => boolean): { value: number; steps: AskStep[] } {
  let lo = 1;
  let hi = n;
  const steps: AskStep[] = [];
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    const answer = ask(mid);
    steps.push({ threshold: mid, answer });
    if (answer) hi = mid;
    else lo = mid + 1;
  }
  return { value: lo, steps };
}

export function searchBudget(n: number): number {
  return Math.ceil(Math.log2(n));
}

/** A real "x <= a" oracle over ONE ciphertext of the hidden value. */
export function comparisonOracle(
  msk: MasterSecretKey,
  ct: Ciphertext,
  kem: GTElement,
  n: number,
  rng: RandomSource,
): (a: number) => boolean {
  return (a: number) => {
    const { key } = keygen(msk, atMostKey(a, n), rng);
    return gtEq(decrypt(ct, key), kem);
  };
}

/**
 * Recover the threshold hidden in a token using only the public key: encrypt
 * x = 1..n and record which records the token opens. Matches are exactly
 * x <= a, so the largest match is a.
 */
export function recoverThreshold(
  mpk: MasterPublicKey,
  token: ReturnType<typeof keygen>['key'],
  n: number,
  rng: RandomSource,
): { threshold: number | null; opened: boolean[] } {
  const opened: boolean[] = [];
  for (let x = 1; x <= n; x++) {
    const { ct, kem } = encrypt(mpk, atMostRecord(x, n, rng), rng);
    opened.push(gtEq(decrypt(ct, token), kem));
  }
  let threshold: number | null = null;
  opened.forEach((ok, i) => {
    if (ok) threshold = i + 1;
  });
  return { threshold, opened };
}
