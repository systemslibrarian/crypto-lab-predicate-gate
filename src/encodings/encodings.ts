/**
 * Every query on this page is an inner product in disguise.
 *
 * Each encoding below compiles a query into a KEY vector y and a record into a
 * CIPHERTEXT vector z, so that the record satisfies the query exactly when
 * <z, y> = 0 mod q. Sources:
 *
 *   Anonymous IBE ............ Katz-Sahai-Waters (EUROCRYPT 2008) §5.1
 *   Hidden-vector encryption . KSW08 §5.2 (the Boneh-Waters 2007 functionality)
 *   Polynomial / OR .......... KSW08 §5.3-5.4
 *   AND with a random weight . KSW08 §5.4, including its footnote 2
 *   Exact threshold .......... KSW08 §5.5
 *   Comparison and range ..... Boneh-Waters (TCC 2007) §6, unary encoding over HVE
 *
 * All arithmetic is in Z_q, the BLS12-381 scalar field. Small signed integers
 * are reduced mod q on the way in.
 */
import { invMod, mod } from '../crypto/group';
import type { RandomSource } from '../crypto/rand';

export type Vec = readonly bigint[];
export const WILDCARD = '*' as const;
export type PatternEntry = bigint | typeof WILDCARD;

/* ------------------------------------------------------------------ */
/* Anonymous IBE (dimension 2)                                         */
/* ------------------------------------------------------------------ */

/** Key for identity I: (1, I). */
export function anonIbeKey(identity: bigint): Vec {
  return [1n, mod(identity)];
}

/** Record for identity J: (-J, 1). <(1, I), (-J, 1)> = I - J. */
export function anonIbeRecord(identity: bigint): Vec {
  return [mod(-identity), 1n];
}

/* ------------------------------------------------------------------ */
/* Hidden-vector encryption (dimension 2 * width)                      */
/* ------------------------------------------------------------------ */

/** Key for a pattern: (1, a_i) at a fixed position, (0, 0) at a wildcard. */
export function hveKey(pattern: readonly PatternEntry[]): Vec {
  if (pattern.length === 0) throw new RangeError('an HVE pattern needs at least one position');
  const out: bigint[] = [];
  for (const a of pattern) {
    if (a === WILDCARD) out.push(0n, 0n);
    else out.push(1n, mod(a));
  }
  return out;
}

export interface HveRecordOptions {
  /**
   * DELIBERATELY BROKEN when true: every per-position randomiser r_i is set
   * to 1. KSW08's encoding multiplies position i by a fresh random r_i so
   * that mismatches at different positions cancel only with negligible
   * probability. Without it,
   * a = (1, 3) and x = (2, 2) give (1-2) + (3-2) = 0, a false match.
   */
  readonly noRandomisers?: boolean;
}

/** Record for attributes x: (-r_i x_i, r_i) with fresh nonzero r_i per position. */
export function hveRecord(x: readonly bigint[], rng: RandomSource, opts: HveRecordOptions = {}): Vec {
  const out: bigint[] = [];
  for (const xi of x) {
    const r = opts.noRandomisers ? 1n : rng.nonzero();
    out.push(mod(-r * xi), r);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Polynomial evaluation and OR of equalities (dimension d + 1)        */
/* ------------------------------------------------------------------ */

/** Coefficients (a_d, ..., a_0) of prod_j (x - root_j), padded to degree d. */
export function polyFromRoots(roots: readonly bigint[], degree: number): Vec {
  if (roots.length === 0) throw new RangeError('an OR query needs at least one value');
  if (roots.length > degree) throw new RangeError(`${roots.length} values need degree at least ${roots.length}`);
  // Ascending coefficients c_0..c_m of the product.
  let c: bigint[] = [1n];
  for (const root of roots) {
    const next = new Array<bigint>(c.length + 1).fill(0n);
    for (let i = 0; i < c.length; i++) {
      next[i + 1] = mod(next[i + 1]! + c[i]!); // * x
      next[i] = mod(next[i]! - root * c[i]!); // * (-root)
    }
    c = next;
  }
  const padded = [...c, ...new Array<bigint>(degree + 1 - c.length).fill(0n)];
  return padded.reverse(); // (a_d, ..., a_0)
}

/** Record for a value w: (w^d, ..., w^0). */
export function powerRecord(w: bigint, degree: number): Vec {
  const out: bigint[] = [];
  for (let e = degree; e >= 0; e--) {
    let p = 1n;
    for (let k = 0; k < e; k++) p = mod(p * w);
    out.push(p);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* AND of two equalities with a random weight (dimension 3)            */
/* ------------------------------------------------------------------ */

/**
 * KSW08 §5.4: p(x1, x2) = rho (x1 - I1) + (x2 - I2), over the monomials
 * (x1, x2, 1). The key vector is (rho, 1, -(rho I1 + I2)).
 */
export function andKey(i1: bigint, i2: bigint, rho: bigint): Vec {
  return [mod(rho), 1n, mod(-(rho * i1 + i2))];
}

export function andRecord(x1: bigint, x2: bigint): Vec {
  return [mod(x1), mod(x2), 1n];
}

/**
 * KSW08 footnote 2: whoever learns rho can find a pair that is NOT (I1, I2)
 * yet satisfies p. Take x1 = I1 + 1 and x2 = I2 - rho.
 */
export function andFalsePair(i1: bigint, i2: bigint, rho: bigint): readonly [bigint, bigint] {
  return [mod(i1 + 1n), mod(i2 - rho)];
}

/* ------------------------------------------------------------------ */
/* Exact threshold (dimension l + 1)                                    */
/* ------------------------------------------------------------------ */

/** Key for a set S over {1..l}: indicator of S, then 1. */
export function thresholdKey(universe: number, set: ReadonlySet<number>): Vec {
  const out: bigint[] = [];
  for (let i = 1; i <= universe; i++) out.push(set.has(i) ? 1n : 0n);
  out.push(1n);
  return out;
}

/** Record for a set S' with the system threshold t: indicator of S', then -t. */
export function thresholdRecord(universe: number, set: ReadonlySet<number>, t: number): Vec {
  if (t < 0 || t > universe) throw new RangeError(`threshold ${t} is outside 0..${universe}`);
  const out: bigint[] = [];
  for (let i = 1; i <= universe; i++) out.push(set.has(i) ? 1n : 0n);
  out.push(mod(BigInt(-t)));
  return out;
}

/* ------------------------------------------------------------------ */
/* Comparison and range (Boneh-Waters 2007 §6), over HVE               */
/* ------------------------------------------------------------------ */

/**
 * BW07 §6 eq. (4), as it reads in the saved ePrint copy (catalog EP2006-0287):
 * sigma(x)_j = 1 if j >= x, else 0, for j = 1..n. With the token of eq. (5)
 * (a 1 at the token's position, wildcards elsewhere; the copy writes the
 * condition with x_i where the token's a_i is meant) the record matches
 * exactly when sigma(x)_a = 1, i.e. when a >= x: the test is x <= a. Section
 * 3.1 introduces the family with x >= a, so equations (4) and (5) as written
 * compute the mirror image. This lab implements what the equations compute,
 * names it "x <= a", and builds the other direction with the mirrored encoding
 * below. Recorded in docs/accuracy-findings.md; the conference version was not
 * checked.
 */
export function unaryAtMost(x: number, n: number): bigint[] {
  checkValue(x, n);
  return Array.from({ length: n }, (_, k) => (k + 1 >= x ? 1n : 0n));
}

/** Mirror of the above: 1 if j <= x. With the same token it tests x >= a. */
export function unaryAtLeast(x: number, n: number): bigint[] {
  checkValue(x, n);
  return Array.from({ length: n }, (_, k) => (k + 1 <= x ? 1n : 0n));
}

/** Token pattern with a 1 at position a (1-based) and wildcards elsewhere. */
export function onePosition(a: number, n: number): PatternEntry[] {
  checkValue(a, n);
  return Array.from({ length: n }, (_, k) => (k + 1 === a ? 1n : WILDCARD));
}

export function checkValue(v: number, n: number): void {
  if (!Number.isInteger(v) || v < 1 || v > n) throw new RangeError(`value ${v} is outside 1..${n}`);
}

/** Key for "x <= a" over values 1..n. */
export function atMostKey(a: number, n: number): Vec {
  return hveKey(onePosition(a, n));
}

export function atMostRecord(x: number, n: number, rng: RandomSource, opts: HveRecordOptions = {}): Vec {
  return hveRecord(unaryAtMost(x, n), rng, opts);
}

/**
 * Range [a, b]: BW07 §6 encrypts the pair (x, x) and tests x >= a AND x <= b.
 * Block 1 carries unaryAtLeast(x), block 2 unaryAtMost(x); the token fixes
 * position a in block 1 and position b in block 2.
 */
export function rangeKey(a: number, b: number, n: number): Vec {
  if (a > b) throw new RangeError(`empty range: ${a} > ${b}`);
  return hveKey([...onePosition(a, n), ...onePosition(b, n)]);
}

export function rangeRecord(x: number, n: number, rng: RandomSource, opts: HveRecordOptions = {}): Vec {
  return hveRecord([...unaryAtLeast(x, n), ...unaryAtMost(x, n)], rng, opts);
}

/* ------------------------------------------------------------------ */
/* Helpers                                                              */
/* ------------------------------------------------------------------ */

export function dot(a: Vec, b: Vec): bigint {
  if (a.length !== b.length) throw new RangeError(`length ${a.length} versus ${b.length}`);
  let s = 0n;
  for (let i = 0; i < a.length; i++) s += a[i]! * b[i]!;
  return mod(s);
}

/** Solve for a last coordinate that makes <z, y> = 0 (used by the inner-product exhibit). */
export function orthogonalLast(z: Vec, yHead: Vec): bigint {
  const head = dot(z.slice(0, yHead.length), yHead);
  return mod(-head * invMod(z[z.length - 1]!));
}
