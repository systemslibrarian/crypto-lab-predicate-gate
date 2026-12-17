import { describe, expect, it } from 'vitest';
import {
  gtEq,
  gtFromExponent,
  gtMul,
  gtPow,
  invMod,
  mod,
  Q,
  readCounts,
  resetCounts,
} from './group';
import { seededRandom } from './rand';
import { decrypt, encrypt, keygen, predictedResidualExponent, setup, sizes } from './wee17';

/** Plain modular inner product, written here rather than imported. */
function dotQ(a: readonly bigint[], b: readonly bigint[]): bigint {
  let s = 0n;
  for (let i = 0; i < a.length; i++) s += a[i]! * b[i]!;
  return ((s % Q) + Q) % Q;
}

describe('Wee 2017 §5.1, k = 1: match iff <z, y> = 0', () => {
  const rng = seededRandom('core');
  const { mpk, msk } = setup(4, rng);

  it('decapsulates to kem when <z, y> = 0 (hand-picked orthogonal pair)', () => {
    const z = [1n, 2n, 3n, 4n];
    const y = [2n, -1n, 0n, 0n].map(mod); // 1*2 + 2*(-1) = 0
    expect(dotQ(z, y)).toBe(0n);
    const { ct, kem } = encrypt(mpk, z, rng);
    const { key } = keygen(msk, y, rng);
    expect(gtEq(decrypt(ct, key), kem)).toBe(true);
  });

  it('does not decapsulate to kem when <z, y> != 0', () => {
    const z = [1n, 2n, 3n, 4n];
    const y = [1n, 0n, 0n, 0n];
    expect(dotQ(z, y)).toBe(1n);
    const { ct, kem } = encrypt(mpk, z, rng);
    const { key } = keygen(msk, y, rng);
    expect(gtEq(decrypt(ct, key), kem)).toBe(false);
  });

  it('agrees with the plain inner product on 12 random pairs, half forced orthogonal', () => {
    for (let t = 0; t < 12; t++) {
      const z = Array.from({ length: 4 }, () => rng.scalar());
      const y = Array.from({ length: 4 }, () => rng.scalar());
      if (t % 2 === 0) {
        // Force <z, y> = 0 by solving for the last coordinate of y.
        const head = dotQ(z.slice(0, 3), y.slice(0, 3));
        y[3] = mod(-head * invMod(z[3]!));
      }
      const { ct, kem } = encrypt(mpk, z, rng);
      const { key } = keygen(msk, y, rng);
      expect(gtEq(decrypt(ct, key), kem)).toBe(dotQ(z, y) === 0n);
    }
  });

  it('the residual Dec/kem equals [<z,y> s r A^T U]_T, recomputed from exponents', () => {
    const z = [5n, 0n, 7n, 1n];
    const y = [1n, 1n, 1n, 1n];
    const { ct, kem, witness: ew } = encrypt(mpk, z, rng);
    const { key, witness: kw } = keygen(msk, y, rng);
    const dec = decrypt(ct, key);
    const exp = predictedResidualExponent(msk, z, y, ew, kw);
    expect(exp).not.toBe(0n);
    // dec = kem * residual
    expect(gtEq(dec, gtMul(kem, gtFromExponent(exp)))).toBe(true);
  });

  it('kem is [s A^T kappa]_T, recomputed from exponents', () => {
    const { kem, witness } = encrypt(mpk, [1n, 1n, 1n, 1n], rng);
    const aTkappa = mod(msk.kappa[0] + msk.a * msk.kappa[1]);
    expect(gtEq(kem, gtFromExponent(mod(witness.s * aTkappa)))).toBe(true);
    expect(gtEq(kem, gtPow(mpk.AkT, witness.s))).toBe(true);
  });

  it('encryption is randomised: two encryptions of one z differ in every G1 component', () => {
    const z = [3n, 1n, 4n, 1n];
    const a = encrypt(mpk, z, rng).ct;
    const b = encrypt(mpk, z, rng).ct;
    expect(a.c0[0].equals(b.c0[0])).toBe(false);
    expect(a.c0[1].equals(b.c0[1])).toBe(false);
    for (let i = 0; i < 4; i++) expect(a.c[i]!.equals(b.c[i]!)).toBe(false);
  });

  it('a ciphertext stores no attribute vector and has 2 + n G1 elements', () => {
    const { ct } = encrypt(mpk, [9n, 9n, 9n, 9n], rng);
    expect(Object.keys(ct).sort()).toEqual(['c', 'c0', 'n']);
    expect(ct.c0.length + ct.c.length).toBe(sizes(4).ciphertextG1);
  });

  it('decryption costs exactly three pairings for k = 1', () => {
    const { ct } = encrypt(mpk, [1n, 2n, 3n, 4n], rng);
    const { key } = keygen(msk, [1n, 1n, 1n, 1n], rng);
    resetCounts();
    decrypt(ct, key);
    expect(readCounts().pairings).toBe(3);
  });

  it('refuses the zero key vector and dimension mismatches', () => {
    expect(() => keygen(msk, [0n, 0n, 0n, 0n], rng)).toThrow(/zero key vector/);
    expect(() => keygen(msk, [1n, 0n, 0n], rng)).toThrow(/length 3/);
    expect(() => encrypt(mpk, [1n, 0n], rng)).toThrow(/length 2/);
    const { ct } = encrypt(mpk, [1n, 2n, 3n, 4n], rng);
    const other = setup(3, rng);
    const { key } = keygen(other.msk, [1n, 0n, 0n], rng);
    expect(() => decrypt(ct, key)).toThrow(/length-4/);
  });

  it('a key from a different master key does not match even an orthogonal record', () => {
    const z = [1n, 2n, 0n, 0n];
    const y = [2n, mod(-1n), 0n, 0n];
    const other = setup(4, rng);
    const { ct, kem } = encrypt(mpk, z, rng);
    const { key } = keygen(other.msk, y, rng);
    expect(gtEq(decrypt(ct, key), kem)).toBe(false);
  });
});
