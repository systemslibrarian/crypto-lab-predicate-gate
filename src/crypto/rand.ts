/**
 * Randomness sources.
 *
 * `secureRandom` draws from crypto.getRandomValues and is what the page uses.
 * `seededRandom` is a deterministic SHA-256 counter stream used only by tests
 * and pinned fixtures, so a transcript can be reproduced. It is labelled as
 * such wherever it appears and is never the default.
 *
 * Scalars are reduced from 512 random bits, so the bias against uniform Z_q is
 * below 2^-256.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { Q, mod } from './group';

export interface RandomSource {
  /** Uniform in Z_q. */
  scalar(): bigint;
  /** Uniform in Z_q \ {0}. */
  nonzero(): bigint;
  /** `n` uniform bytes. */
  bytes(n: number): Uint8Array;
  readonly label: string;
}

function toBig(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

function build(next: (n: number) => Uint8Array, label: string): RandomSource {
  const scalar = (): bigint => mod(toBig(next(64)));
  return {
    label,
    bytes: next,
    scalar,
    nonzero(): bigint {
      for (;;) {
        const s = scalar();
        if (s !== 0n && s < Q) return s;
      }
    },
  };
}

export const secureRandom: RandomSource = build(
  (n) => crypto.getRandomValues(new Uint8Array(n)),
  'crypto.getRandomValues',
);

/** Deterministic stream: block_i = SHA-256(seed || i). For fixtures only. */
export function seededRandom(seed: string): RandomSource {
  const enc = new TextEncoder().encode(`crypto-lab-predicate-gate/seeded/${seed}`);
  let counter = 0;
  let pool = new Uint8Array(0);
  const next = (n: number): Uint8Array => {
    while (pool.length < n) {
      const block = new Uint8Array(enc.length + 4);
      block.set(enc);
      new DataView(block.buffer).setUint32(enc.length, counter++);
      const out = sha256(block);
      const merged = new Uint8Array(pool.length + out.length);
      merged.set(pool);
      merged.set(out, pool.length);
      pool = merged;
    }
    const head = pool.slice(0, n);
    pool = pool.slice(n);
    return head;
  };
  return build(next, `seeded (${seed}) — reproducible, NOT secure`);
}
