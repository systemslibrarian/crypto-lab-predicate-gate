/**
 * Inner-product predicate encryption: Wee, "Attribute-Hiding Predicate
 * Encryption in Bilinear Groups, Revisited", TCC 2017, Section 5.1
 * ("Warm-Up I: Inner Product Predicate, i.e. n' = 0").
 *
 * The paper writes the scheme for any k under the k-Lin (MDDH_k) assumption,
 * with A drawn from D_k, a (k+1) x k matrix. This lab fixes k = 1, where D_1
 * gives A = (1, a)^T for a <- Z_q^*, and MDDH_1 is DDH in each source group
 * (SXDH). For k = 1 every matrix in the paper collapses to a pair of scalars:
 *
 *   U, W_i, kappa in Z_q^2      A^T U, A^T W_i, A^T kappa in Z_q
 *
 *   mpk   = ( [A^T]_1, [A^T U]_1, { [A^T W_i]_1 }_i, [A^T kappa]_T )
 *   Enc(z): s <- Z_q
 *           ct  = ( [s A^T]_1, { [s A^T (z_i U + W_i)]_1 }_i )
 *           kem = [s A^T kappa]_T
 *   KeyGen(y): r <- Z_q
 *           sk  = ( [kappa - sum_i y_i W_i r]_2, [r]_2 )
 *   Dec:    e(ct_0, sk_0) * e( sum_i y_i ct_i , [r]_2 )
 *         = [ s A^T kappa + <z, y> * s * r * A^T U ]_T
 *
 * which equals kem exactly when <z, y> = 0. Ciphertexts live in G1, keys in G2,
 * the encapsulated value in GT. Encryption uses only mpk.
 *
 * WHAT THE PAPER PROVES, AND WHAT THIS FILE CLAIMS. Wee proves semi-adaptive,
 * simulation-based security (with an unbounded simulator) under k-Lin for the
 * general partially hiding scheme of Section 5.3, analysed in 5.4-5.5. For
 * this inner-product case, Section 5.1 gives a proof SKETCH as a warm-up. This
 * file implements 5.1 and re-proves nothing.
 */
import {
  G1,
  G2,
  type G1Point,
  type G2Point,
  type GTElement,
  g1Add,
  g1Mul,
  g2Mul,
  G1_ZERO,
  gtFromExponent,
  gtMul,
  gtPow,
  mod,
  pair,
} from './group';
import type { RandomSource } from './rand';

export type Pair<T> = readonly [T, T];

export interface MasterPublicKey {
  readonly n: number;
  /** [A^T]_1 = ([1]_1, [a]_1). */
  readonly A: Pair<G1Point>;
  /** [A^T U]_1. */
  readonly AU: G1Point;
  /** [A^T W_i]_1 for i = 1..n. */
  readonly AW: readonly G1Point[];
  /** [A^T kappa]_T. */
  readonly AkT: GTElement;
}

export interface MasterSecretKey {
  readonly n: number;
  readonly a: bigint;
  readonly U: Pair<bigint>;
  readonly W: readonly Pair<bigint>[];
  readonly kappa: Pair<bigint>;
}

export interface Ciphertext {
  readonly n: number;
  /** [s A^T]_1. */
  readonly c0: Pair<G1Point>;
  /** [s A^T (z_i U + W_i)]_1. The attribute vector z itself is NOT stored. */
  readonly c: readonly G1Point[];
}

export interface FunctionalKey {
  /** The key's vector is public: public-key predicate encryption cannot hide it. */
  readonly y: readonly bigint[];
  /** [kappa - sum_i y_i W_i r]_2. */
  readonly k0: Pair<G2Point>;
  /** [r]_2. */
  readonly k1: G2Point;
}

/** Randomness retained ONLY for the page's second derivation and the tests. */
export interface EncWitness {
  readonly s: bigint;
}
export interface KeyWitness {
  readonly r: bigint;
}

export class DimensionError extends RangeError {}

/** A^T v for k = 1: v_1 + a v_2. */
function aT(a: bigint, v: Pair<bigint>): bigint {
  return mod(v[0] + a * v[1]);
}

export function setup(n: number, rng: RandomSource): { mpk: MasterPublicKey; msk: MasterSecretKey } {
  if (!Number.isInteger(n) || n < 1) throw new DimensionError(`dimension must be a positive integer, got ${n}`);
  const a = rng.nonzero();
  const U: Pair<bigint> = [rng.scalar(), rng.scalar()];
  const W: Pair<bigint>[] = Array.from({ length: n }, () => [rng.scalar(), rng.scalar()] as const);
  const kappa: Pair<bigint> = [rng.scalar(), rng.scalar()];
  const mpk: MasterPublicKey = {
    n,
    A: [g1Mul(G1, 1n), g1Mul(G1, a)],
    AU: g1Mul(G1, aT(a, U)),
    AW: W.map((w) => g1Mul(G1, aT(a, w))),
    AkT: gtFromExponent(aT(a, kappa)),
  };
  return { mpk, msk: { n, a, U, W, kappa } };
}

export function encrypt(
  mpk: MasterPublicKey,
  z: readonly bigint[],
  rng: RandomSource,
): { ct: Ciphertext; kem: GTElement; witness: EncWitness } {
  if (z.length !== mpk.n) throw new DimensionError(`attribute vector has length ${z.length}, the key expects ${mpk.n}`);
  const s = rng.nonzero();
  const c0: Pair<G1Point> = [g1Mul(mpk.A[0], s), g1Mul(mpk.A[1], s)];
  const c = z.map((zi, i) => g1Add(g1Mul(mpk.AU, mod(s * zi)), g1Mul(mpk.AW[i]!, s)));
  return { ct: { n: mpk.n, c0, c }, kem: gtPow(mpk.AkT, s), witness: { s } };
}

export function keygen(
  msk: MasterSecretKey,
  y: readonly bigint[],
  rng: RandomSource,
): { key: FunctionalKey; witness: KeyWitness } {
  if (y.length !== msk.n) throw new DimensionError(`key vector has length ${y.length}, the scheme has dimension ${msk.n}`);
  if (y.every((v) => mod(v) === 0n)) {
    throw new RangeError('the zero key vector is refused: <z, 0> = 0 for every z, so it would match every record');
  }
  const r = rng.nonzero();
  let sum0 = 0n;
  let sum1 = 0n;
  for (let i = 0; i < y.length; i++) {
    sum0 += y[i]! * msk.W[i]![0];
    sum1 += y[i]! * msk.W[i]![1];
  }
  const k0: Pair<G2Point> = [
    g2Mul(G2, mod(msk.kappa[0] - r * sum0)),
    g2Mul(G2, mod(msk.kappa[1] - r * sum1)),
  ];
  return { key: { y: y.map(mod), k0, k1: g2Mul(G2, r) }, witness: { r } };
}

/**
 * Dec. Three pairings for k = 1: two for e(ct_0, sk_0) and one for the
 * aggregated term, after a multi-scalar multiplication in G1 that skips the
 * zero coordinates of y (HVE wildcards make many of them zero).
 */
export function decrypt(ct: Ciphertext, key: FunctionalKey): GTElement {
  if (key.y.length !== ct.n) throw new DimensionError(`key of length ${key.y.length} applied to a length-${ct.n} ciphertext`);
  let agg: G1Point = G1_ZERO;
  for (let i = 0; i < ct.n; i++) {
    const yi = mod(key.y[i]!);
    if (yi !== 0n) agg = g1Add(agg, g1Mul(ct.c[i]!, yi));
  }
  return gtMul(gtMul(pair(ct.c0[0], key.k0[0]), pair(ct.c0[1], key.k0[1])), pair(agg, key.k1));
}

/**
 * The second route to the same number, used by the page and the tests:
 * the residual Dec / kem must equal [<z, y> * s * r * A^T U]_T. This is computed
 * from the secret exponents directly, never from the ciphertext.
 */
export function predictedResidualExponent(
  msk: MasterSecretKey,
  z: readonly bigint[],
  y: readonly bigint[],
  enc: EncWitness,
  key: KeyWitness,
): bigint {
  let ip = 0n;
  for (let i = 0; i < z.length; i++) ip += z[i]! * y[i]!;
  return mod(mod(ip) * enc.s * key.r * aT(msk.a, msk.U));
}

/** Byte sizes the page reports, from the actual object shapes. */
export function sizes(n: number): { ciphertextG1: number; keyG2: number; mpkG1: number } {
  return { ciphertextG1: 2 + n, keyG2: 3, mpkG1: 3 + n };
}
