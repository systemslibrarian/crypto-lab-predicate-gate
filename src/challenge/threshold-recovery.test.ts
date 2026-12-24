import { describe, expect, it, vi } from 'vitest';
import decisions from '../../python/fixtures/decisions.json';
import words from '../../python/fixtures/messages.json';
import { readCounts, resetCounts } from '../crypto/group';
import { seededRandom } from '../crypto/rand';
import {
  CHALLENGE_BUDGET,
  CHALLENGE_INFO_LIMIT,
  CHALLENGE_VALUES,
  buildThresholdInstance,
  createThresholdChallenge,
  evaluateRecovery,
  explainRecovery,
} from './threshold-recovery';

describe('Challenge oracle: answers come from real decapsulations', () => {
  it('ask(a) answers "x <= a" for every a, on one fresh instance', () => {
    const rng = seededRandom('challenge-1');
    const inst = buildThresholdInstance(rng, 13);
    for (let a = 1; a <= CHALLENGE_VALUES; a++) {
      resetCounts();
      expect(inst.ask(a)).toBe(13 <= a);
      // The answer came from a real decapsulation: exactly three pairings.
      expect(readCounts().pairings).toBe(3);
    }
    expect(inst.issued.length).toBe(CHALLENGE_VALUES);
  });

  it('ask(a) is right for every a when the value is the smallest or the largest', () => {
    for (const hidden of [1, CHALLENGE_VALUES]) {
      const inst = buildThresholdInstance(seededRandom(`challenge-edge-${hidden}`), hidden);
      for (let a = 1; a <= CHALLENGE_VALUES; a++) expect(inst.ask(a), `x = ${hidden}, a = ${a}`).toBe(hidden <= a);
    }
  });

  it('binary search within the budget recovers the value', () => {
    for (const hidden of [1, 17, 32]) {
      const inst = buildThresholdInstance(seededRandom(`challenge-${hidden}`), hidden);
      let lo = 1;
      let hi = CHALLENGE_VALUES;
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2);
        if (inst.ask(mid)) hi = mid;
        else lo = mid + 1;
      }
      expect(inst.issued.length).toBeLessThanOrEqual(CHALLENGE_BUDGET);
      expect(evaluateRecovery(lo, inst.hidden, inst.issued).won).toBe(true);
    }
  });

  it('rejects malformed thresholds', () => {
    const inst = buildThresholdInstance(seededRandom('challenge-bad'), 5);
    expect(() => inst.ask(0)).toThrow(RangeError);
    expect(() => inst.ask(33)).toThrow(RangeError);
    expect(() => inst.ask(2.5)).toThrow(TypeError);
    expect(() => inst.ask('3')).toThrow(TypeError);
  });
});

describe('Challenge checker: each condition can fail on its own', () => {
  const issued = [
    { threshold: 16, answer: true },
    { threshold: 8, answer: false },
  ];
  it('accepts the exact, consistent, in-range value', () => {
    expect(evaluateRecovery(12, 12, issued)).toEqual({ inRange: true, exact: true, consistent: true, won: true });
  });
  it('out of range', () => {
    expect(evaluateRecovery(0, 0, []).inRange).toBe(false);
    expect(evaluateRecovery(33, 33, []).won).toBe(false);
  });
  it('wrong value', () => {
    expect(evaluateRecovery(11, 12, issued).exact).toBe(false);
    expect(evaluateRecovery(11, 12, issued).won).toBe(false);
  });
  it('inconsistent with an answer (synthetic transcript)', () => {
    const bad = [{ threshold: 16, answer: false }];
    const r = evaluateRecovery(12, 12, bad);
    expect(r.exact).toBe(true);
    expect(r.consistent).toBe(false);
    expect(r.won).toBe(false);
  });
});

describe('Challenge explanations: the first failed condition, in order', () => {
  const answered = [
    { threshold: 16, answer: true },
    { threshold: 8, answer: false },
  ];
  const explain = (value: number, hidden: number, issued = answered): string =>
    explainRecovery(evaluateRecovery(value, hidden, issued), issued.length);

  it('names the win, the range, a contradicted answer and an unfinished search', () => {
    expect(explain(12, 12)).toBe('Your byte is the hidden value x. Your program used 2 of its 5 asks.');
    expect(explain(0, 12)).toBe(words.details.range);
    expect(explain(33, 12)).toBe(words.details.range);
    expect(explain(8, 12)).toBe(words.details.contradiction);
    expect(explain(11, 12)).toBe(words.details.unfinished);
  });

  it('says "more than one value was still possible" only when that is true', () => {
    for (let hidden = 1; hidden <= CHALLENGE_VALUES; hidden++) {
      const issued = [20, 10, 15].map((threshold) => ({ threshold, answer: hidden <= threshold }));
      const possible = Array.from({ length: CHALLENGE_VALUES }, (_, i) => i + 1)
        .filter((v) => evaluateRecovery(v, hidden, issued).consistent);
      for (let value = 1; value <= CHALLENGE_VALUES; value++) {
        if (explain(value, hidden, issued) !== words.details.unfinished) continue;
        expect(possible).toContain(value);
        expect(possible).toContain(hidden);
        expect(possible.length).toBeGreaterThan(1);
      }
    }
  });
});

describe('Challenge fresh randomness', () => {
  it('draws the hidden value and the keys from crypto.getRandomValues, never Math.random', () => {
    const secure = vi.spyOn(globalThis.crypto, 'getRandomValues');
    const weak = vi.spyOn(Math, 'random');
    try {
      const hidden = new Set<number>();
      for (let game = 0; game < 8; game += 1) {
        secure.mockClear();
        hidden.add(buildThresholdInstance().hidden);
        // One draw for the value; two per key coordinate and one per position's randomiser after that.
        expect(secure.mock.calls[0]![0]).toHaveLength(1);
        expect(secure.mock.calls.length).toBeGreaterThan(3 * CHALLENGE_VALUES);
      }
      expect(weak).not.toHaveBeenCalled();
      // Eight equal values happen with probability 32^-7.
      expect(hidden.size).toBeGreaterThan(1);
    } finally {
      secure.mockRestore();
      weak.mockRestore();
    }
  });
});

/** Fixture values as the page receives them from Python: bytes travel as hex. */
function fromFixture(value: unknown): unknown {
  if (value && typeof value === 'object' && '__bytes__' in value) {
    const hex = (value as { __bytes__: string }).__bytes__;
    return Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
  }
  return value;
}

interface Decision {
  readonly name: string;
  readonly hidden: number;
  readonly calls: readonly (readonly [string, unknown])[];
  readonly answers: readonly boolean[];
  readonly returns?: unknown;
  readonly won?: boolean;
  readonly detail?: keyof typeof words.details;
  readonly used?: number;
  readonly error?: keyof typeof words.errors;
  readonly count?: number;
}

describe('Challenge decisions shared with the Python kit (python/fixtures/decisions.json)', () => {
  for (const c of decisions.cases as unknown as readonly Decision[]) {
    it(`decision: ${c.name}`, async () => {
      const game = createThresholdChallenge(seededRandom(`decision-${c.name}`), c.hidden);
      const seen: unknown[] = [];
      const played = (async () => {
        for (const [method, argument] of c.calls) {
          const reply = await game.oracles[method]!(fromFixture(argument));
          if (method === 'ask') seen.push(reply);
        }
        return game.finish(game.parseResult(fromFixture(c.returns)));
      })();
      if (c.error) {
        await expect(played).rejects.toMatchObject({ message: words.errors[c.error].replace('{count}', String(c.count)) });
      } else {
        const outcome = await played;
        expect(outcome.won).toBe(c.won);
        expect(outcome.title).toBe(c.won ? words.titles.won : words.titles.lost);
        expect(outcome.detail).toBe(words.details[c.detail!].replace('{used}', String(c.used)));
        expect(outcome.record).toMatchObject({ tokens_used: c.answers.length, exact_value: c.won });
      }
      expect(seen).toEqual(c.answers);
    });
  }
});

describe('Challenge contract and game', () => {
  it('pins the value range, the token budget and the info limit', () => {
    expect(CHALLENGE_VALUES).toBe(32);
    expect(CHALLENGE_BUDGET).toBe(Math.ceil(Math.log2(32)));
    expect(CHALLENGE_INFO_LIMIT).toBe(1);
    // The words both sides show state the same numbers.
    expect(words.info).toMatchObject({ values_min: 1, values_max: CHALLENGE_VALUES, query_limit: CHALLENGE_BUDGET });
    expect(words.info_limit).toBe(CHALLENGE_INFO_LIMIT);
    expect(words.errors.ask_range).toContain(`from 1 through ${CHALLENGE_VALUES}`);
    expect(words.details.range).toContain(`from 1 through ${CHALLENGE_VALUES}`);
    expect(words.details.won).toContain(`of its ${CHALLENGE_BUDGET} asks`);
  });

  it('info tells the public rules and nothing about the value', async () => {
    for (const hidden of [1, 23]) {
      const game = createThresholdChallenge(seededRandom('game-public'), hidden);
      expect(await game.oracles.info!([])).toEqual(words.info);
    }
  });

  it('enforces both budgets and charges a malformed ask before validation', async () => {
    const over = createThresholdChallenge(seededRandom('game-over'));
    for (let call = 0; call < 5; call += 1) await over.oracles.ask!(16);
    await expect(over.oracles.ask!(16)).rejects.toThrow(/Over budget/);

    const info = createThresholdChallenge(seededRandom('game-info'));
    await info.oracles.info!(undefined);
    await expect(info.oracles.info!(null)).rejects.toThrow(/at most 1/);

    const bad = createThresholdChallenge(seededRandom('game-bad'));
    await expect(bad.oracles.ask!(0)).rejects.toThrow(/1 through 32/);
    await expect(bad.oracles.ask!(16)).rejects.toThrow(/ended/);
  });

  it('rejects malformed results and info arguments', async () => {
    const game = createThresholdChallenge(seededRandom('game-shape'));
    await expect(game.oracles.info!([0])).rejects.toThrow(/no argument/);
    const fresh = createThresholdChallenge(seededRandom('game-shape-2'));
    expect(() => fresh.parseResult(new Uint8Array(2))).toThrow();
    expect(() => fresh.parseResult([5])).toThrow(/must return bytes/);
  });

  it('a binary search through the real game wins; a wrong value loses', async () => {
    for (const label of ['game-win-1', 'game-win-2', 'game-win-3']) {
      const game = createThresholdChallenge(seededRandom(label));
      let lo = 1;
      let hi = 32;
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2);
        if (await game.oracles.ask!(mid)) hi = mid;
        else lo = mid + 1;
      }
      const won = await game.finish(game.parseResult(new Uint8Array([lo])));
      expect(won.won, label).toBe(true);
      const again = createThresholdChallenge(seededRandom(label));
      const lost = await again.finish(again.parseResult(new Uint8Array([lo === 32 ? 1 : lo + 1])));
      expect(lost.won, label).toBe(false);
    }
  });
});
