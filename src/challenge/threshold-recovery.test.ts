import { describe, expect, it } from 'vitest';
import { readCounts, resetCounts } from '../crypto/group';
import { seededRandom } from '../crypto/rand';
import {
  CHALLENGE_BUDGET,
  CHALLENGE_INFO_LIMIT,
  CHALLENGE_VALUES,
  buildThresholdInstance,
  createThresholdChallenge,
  evaluateRecovery,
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

describe('Challenge contract and game', () => {
  it('pins the value range, the token budget and the info limit', () => {
    expect(CHALLENGE_VALUES).toBe(32);
    expect(CHALLENGE_BUDGET).toBe(Math.ceil(Math.log2(32)));
    expect(CHALLENGE_INFO_LIMIT).toBe(1);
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
