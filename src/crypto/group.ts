/**
 * BLS12-381 plumbing for the inner-product predicate scheme.
 *
 * Wee (TCC 2017) writes the scheme for an asymmetric pairing
 * e : G1 x G2 -> GT of prime order q, with implicit notation [a]_1 = g1^a,
 * [b]_2 = g2^b and [c]_T = e(g1, g2)^c. BLS12-381 as exposed by @noble/curves
 * is exactly that setting, so nothing is translated. Only field and curve
 * arithmetic come from the library; the scheme in wee17.ts is written by hand
 * from the paper so it stays inspectable.
 *
 * Every group operation the scheme performs goes through this file and is
 * counted, because the page reports measured costs rather than asserting them.
 */
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';

export type G1Point = InstanceType<typeof bls.G1.Point>;
export type G2Point = InstanceType<typeof bls.G2.Point>;
export type GTElement = ReturnType<typeof bls.pairing>;

const Fp12 = bls.fields.Fp12;

/** The prime order q of G1, G2 and GT (noble calls the scalar field Fr). */
export const Q: bigint = bls.fields.Fr.ORDER;

export const G1 = bls.G1.Point.BASE;
export const G2 = bls.G2.Point.BASE;
export const G1_ZERO = bls.G1.Point.ZERO;
export const G2_ZERO = bls.G2.Point.ZERO;
export const GT_ONE: GTElement = Fp12.ONE;

/** Compressed sizes in bytes; the page multiplies these by measured counts. */
export const G1_BYTES = 48;
export const G2_BYTES = 96;

/* ------------------------------------------------------------------ */
/* Z_q                                                                 */
/* ------------------------------------------------------------------ */

export function mod(x: bigint): bigint {
  const r = x % Q;
  return r < 0n ? r + Q : r;
}

export function invMod(a: bigint): bigint {
  const x = mod(a);
  if (x === 0n) throw new RangeError('invMod: 0 has no inverse modulo q');
  let [r0, r1] = [x, Q];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const t = r0 / r1;
    [r0, r1] = [r1, r0 - t * r1];
    [s0, s1] = [s1, s0 - t * s1];
  }
  return mod(s0);
}

/** <a, b> mod q. Throws on a length mismatch rather than truncating. */
export function innerMod(a: readonly bigint[], b: readonly bigint[]): bigint {
  if (a.length !== b.length) {
    throw new RangeError(`inner product of a length-${a.length} and a length-${b.length} vector`);
  }
  let acc = 0n;
  for (let i = 0; i < a.length; i++) acc += a[i]! * b[i]!;
  return mod(acc);
}

/** Show a residue as the small signed integer it stands for, when it is one. */
export function signed(x: bigint, window = 1n << 64n): string {
  const v = mod(x);
  if (v <= window) return v.toString();
  if (Q - v <= window) return `-${(Q - v).toString()}`;
  return `${v.toString(16).slice(0, 10)}…(mod q)`;
}

/* ------------------------------------------------------------------ */
/* Counted group operations                                             */
/* ------------------------------------------------------------------ */

export interface OpCounts {
  g1Mul: number;
  g2Mul: number;
  pairings: number;
  gtPow: number;
}

const counts: OpCounts = { g1Mul: 0, g2Mul: 0, pairings: 0, gtPow: 0 };

export function resetCounts(): void {
  counts.g1Mul = 0;
  counts.g2Mul = 0;
  counts.pairings = 0;
  counts.gtPow = 0;
}

export function readCounts(): OpCounts {
  return { ...counts };
}

/** [a]_1 = P^a. multiply() rejects 0, and the identity is the right answer for 0. */
export function g1Mul(p: G1Point, a: bigint): G1Point {
  const e = mod(a);
  counts.g1Mul += 1;
  return e === 0n ? G1_ZERO : p.multiply(e);
}

export function g2Mul(p: G2Point, a: bigint): G2Point {
  const e = mod(a);
  counts.g2Mul += 1;
  return e === 0n ? G2_ZERO : p.multiply(e);
}

export function g1Add(a: G1Point, b: G1Point): G1Point {
  return a.add(b);
}

export function g2Add(a: G2Point, b: G2Point): G2Point {
  return a.add(b);
}

/** e(a, b). A factor with an identity input contributes 1 and is not counted. */
export function pair(a: G1Point, b: G2Point): GTElement {
  if (a.is0() || b.is0()) return Fp12.ONE;
  counts.pairings += 1;
  return bls.pairing(a, b);
}

export function gtMul(a: GTElement, b: GTElement): GTElement {
  return Fp12.mul(a, b);
}

export function gtPow(a: GTElement, x: bigint): GTElement {
  const e = mod(x);
  counts.gtPow += 1;
  return e === 0n ? Fp12.ONE : Fp12.pow(a, e);
}

export function gtEq(a: GTElement, b: GTElement): boolean {
  return Fp12.eql(a, b);
}

export function gtToBytes(x: GTElement): Uint8Array {
  return Fp12.toBytes(x);
}

export function gtIsOne(x: GTElement): boolean {
  return Fp12.eql(x, Fp12.ONE);
}

/** e(g1, g2), computed once and cached: the base of every [c]_T. */
let gtBase: GTElement | null = null;
export function gtGenerator(): GTElement {
  if (!gtBase) gtBase = bls.pairing(G1, G2);
  return gtBase;
}

/** [c]_T = e(g1, g2)^c, the witness route used only by checks and the page's second derivation. */
export function gtFromExponent(c: bigint): GTElement {
  return gtPow(gtGenerator(), c);
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function g1Hex(p: G1Point): string {
  return p.toHex(true);
}

export function g2Hex(p: G2Point): string {
  return p.toHex(true);
}
