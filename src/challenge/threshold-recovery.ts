/**
 * Challenge: recover a hidden value from authorised comparison tokens.
 *
 * Each trial encrypts a fresh x in 1..32 under a fresh Wee 2017 master key
 * (dimension 64: the BW07 unary encoding of 32 values, through KSW08's HVE).
 * Every ask(a) issues a real comparison key for "x <= a", decapsulates the
 * trial's ciphertext with it and reports whether the result equals the
 * encapsulated value. The oracle never reads x to answer; only the checker
 * reads it, after the student's program has returned. The words the student
 * sees are kept in python/fixtures/messages.json, which the Python kit reads too.
 */
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';
import words from '../../python/fixtures/messages.json';
import { gtEq } from '../crypto/group';
import { secureRandom, type RandomSource } from '../crypto/rand';
import { decrypt, encrypt, keygen, setup } from '../crypto/wee17';
import { atMostKey, atMostRecord } from '../encodings/encodings';

export const CHALLENGE_VALUES = 32;
export const CHALLENGE_BUDGET = 5; // ceil(log2 32)
export const CHALLENGE_INFO_LIMIT = 1;

export interface ThresholdInfo {
  readonly values_min: number;
  readonly values_max: number;
  readonly query_limit: number;
  readonly question: string;
  readonly result_encoding: string;
}

export interface AskRecord {
  readonly threshold: number;
  readonly answer: boolean;
}

export interface ThresholdInstance {
  readonly hidden: number;
  readonly info: ThresholdInfo;
  readonly ask: (raw: unknown) => boolean;
  readonly issued: readonly AskRecord[];
}

function uniformValue(rng: RandomSource): number {
  for (;;) {
    const b = rng.bytes(1)[0]!;
    if (b < 256 - (256 % CHALLENGE_VALUES)) return 1 + (b % CHALLENGE_VALUES);
  }
}

function parseThreshold(raw: unknown): number {
  if (typeof raw !== 'number' || !Number.isInteger(raw)) {
    throw new TypeError(words.errors.ask_type);
  }
  if (raw < 1 || raw > CHALLENGE_VALUES) {
    throw new RangeError(words.errors.ask_range);
  }
  return raw;
}

export function buildThresholdInstance(rng: RandomSource = secureRandom, fixedHidden?: number): ThresholdInstance {
  const hidden = fixedHidden ?? uniformValue(rng);
  if (!Number.isInteger(hidden) || hidden < 1 || hidden > CHALLENGE_VALUES) {
    throw new RangeError('challenge value outside the documented range');
  }
  const { mpk, msk } = setup(2 * CHALLENGE_VALUES, rng);
  const { ct, kem } = encrypt(mpk, atMostRecord(hidden, CHALLENGE_VALUES, rng), rng);
  const issued: AskRecord[] = [];
  return {
    hidden,
    info: {
      values_min: 1,
      values_max: CHALLENGE_VALUES,
      query_limit: CHALLENGE_BUDGET,
      question: words.info.question,
      result_encoding: words.info.result_encoding,
    },
    ask(raw: unknown): boolean {
      const threshold = parseThreshold(raw);
      const { key } = keygen(msk, atMostKey(threshold, CHALLENGE_VALUES), rng);
      const answer = gtEq(decrypt(ct, key), kem);
      issued.push({ threshold, answer });
      return answer;
    },
    issued,
  };
}

export interface ThresholdEvaluation {
  readonly inRange: boolean;
  readonly exact: boolean;
  readonly consistent: boolean;
  readonly won: boolean;
}

/**
 * Three separate conditions, each with its own mutation owner. "Consistent"
 * means the returned value agrees with every answer the oracle gave, i.e.
 * (value <= a) == answer for each issued token.
 */
export function evaluateRecovery(value: number, hidden: number, issued: readonly AskRecord[]): ThresholdEvaluation {
  const inRange = value >= 1 && value <= CHALLENGE_VALUES;
  const exact = value === hidden;
  const consistent = issued.every(({ threshold, answer }) => (value <= threshold) === answer);
  return { inRange, exact, consistent, won: inRange && exact && consistent };
}

/** The sentence for the first condition that failed, or the win sentence. */
export function explainRecovery(result: ThresholdEvaluation, used: number): string {
  if (result.won) return words.details.won.replace('{used}', String(used));
  if (!result.inRange) return words.details.range;
  if (!result.consistent) return words.details.contradiction;
  return words.details.unfinished;
}

/** One byte, copied. Any other type or length ends the game as an error. */
export function parseRecoveryAnswer(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) throw new TypeError(words.errors.answer_type);
  if (raw.length !== 1) throw new TypeError(words.errors.answer_length.replace('{count}', String(raw.length)));
  return raw.slice();
}

/** One fresh game. Tests may fix the hidden value; the page never does. */
export function createThresholdChallenge(rng: RandomSource = secureRandom, fixedHidden?: number): StudentGame<Uint8Array> {
  const instance = buildThresholdInstance(rng, fixedHidden);
  return createBudgetedGame<Uint8Array>({
    budget: CHALLENGE_BUDGET,
    publicLimit: CHALLENGE_INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const none = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!none) throw new TypeError(words.errors.info_argument);
          return instance.info as unknown as WireValue;
        },
      },
      ask: {
        counted: true,
        run: (argument: unknown) => instance.ask(argument),
      },
    },
    parseResult: parseRecoveryAnswer,
    judge(answer): KitJudgement {
      const value = answer[0]!;
      const result = evaluateRecovery(value, instance.hidden, instance.issued);
      const { inRange, exact, consistent, won } = result;
      return {
        won,
        title: won ? words.titles.won : words.titles.lost,
        detail: explainRecovery(result, instance.issued.length),
        record: {
          values: CHALLENGE_VALUES,
          tokens_used: instance.issued.length,
          token_limit: CHALLENGE_BUDGET,
          value_in_range: inRange,
          exact_value: exact,
          consistent_with_answers: consistent,
        },
      };
    },
  });
}
