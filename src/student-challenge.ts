import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/binary_search.py?raw';
import { CHALLENGE_BUDGET, CHALLENGE_VALUES, createThresholdChallenge } from './challenge/threshold-recovery';

export const PYTHON_STARTER = starter;
export const PYTHON_SOLUTION = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'predicate-gate-threshold-recovery',
  label: 'Recover the hidden value',
  description: `Use at most ${CHALLENGE_BUDGET} authorised comparison tokens to recover a value from 1 to ${CHALLENGE_VALUES} that only exists as a ciphertext.`,
  inputHint: 'Return exactly one byte holding the recovered value.',
  apiHint:
    'def recover(oracle) calls info() once; ask(a) takes an integer threshold from 1 through 32 and returns True exactly when the hidden value x satisfies x <= a.',
  metric: {
    kind: 'recovery',
    explanation:
      `Recovery success is the fraction of fresh trials in which the returned value equals the encrypted one and agrees with every token answer. Returning a fixed value without asking succeeds with probability 1/${CHALLENGE_VALUES}.`,
  },
  card: {
    construction:
      `A fresh value x from 1 to ${CHALLENGE_VALUES}, encoded in unary (Boneh–Waters §6), compiled to a 64-dimensional inner-product vector (KSW08 §5.2) and encrypted under a fresh Wee 2017 master key on BLS12-381.`,
    game:
      'Ask for comparison tokens. Each ask issues a real key for “x ≤ a” and decapsulates the trial’s ciphertext with it; the answer is whether the result equals the encapsulated value.',
    budget: `${CHALLENGE_BUDGET} counted asks and one free info call. Malformed asks are charged before validation and end the game.`,
    predict: `Binary search should win every trial within ${CHALLENGE_BUDGET} asks; a fixed guess should win about one trial in ${CHALLENGE_VALUES}.`,
    // The card's reading notes and links, as the shared withReadingNotes helper wrote them
    // before the Further reading list moved to src/reading.json (both papers are listed
    // there for the Challenge).
    notes: [
      'Read: Dan Boneh and Brent Waters, “Conjunctive, Subset, and Range Queries on Encrypted Data,” Lecture Notes in Computer Science, 2007, pp. 535–554. Section 6’s comparison tokens are what the oracle issues; each one answers a single authorised threshold question.',
      'Read: Dan Boneh, Amit Sahai and Brent Waters, “Functional Encryption: Definitions and Challenges,” Lecture Notes in Computer Science, 2011, pp. 253–273. The definitions scope the result: recovering the value from authorised answers is the functionality working, not a security failure.',
    ],
    links: [
      { href: 'https://doi.org/10.1007/978-3-540-70936-7_29', label: 'Boneh and Waters (2007), via its DOI' },
      { href: 'https://doi.org/10.1007/978-3-642-19571-6_16', label: 'Boneh, Sahai and Waters (2011), via its DOI' },
    ],
  },
  starter: 'async function attack(_oracle) { return new Uint8Array([1]); }',
  python: {
    starter,
    apiHint: 'def recover(oracle) -> bytes returns exactly one byte: the recovered value.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array([1]); }',
    pythonSource: solution,
    title: 'Halve the interval with every token',
    prediction: `Exact recovery on every fresh trial within ${CHALLENGE_BUDGET} asks.`,
    explanation:
      'Each authorised answer halves the set of values still possible, so ⌈log₂ 32⌉ = 5 answers leave one value. The scheme hid x from everyone without a token; the tokens were issued, and together they say exactly what x is.',
  },
  createGame: () => createThresholdChallenge(),
};

export function mountPredicateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Recover a hidden value from 1 to ${CHALLENGE_VALUES} with at most ${CHALLENGE_BUDGET} authorised comparison tokens.`,
    intro:
      'Predicate encryption tells a token holder one bit per token and nothing else. Your program chooses which thresholds to ask about. The lab encrypts a fresh value for every trial, answers each ask with a real key and a real decapsulation, and checks whether your answer is the value it encrypted.',
    rules:
      `Each trial uses a fresh master key, a fresh value and a fresh ciphertext. Call info() at most once and ask() at most ${CHALLENGE_BUDGET} times with an integer from 1 through ${CHALLENGE_VALUES}, then return one byte. The checker requires the exact value and agreement with every answer you were given. Malformed calls, wrong return types, exceptions and timeouts fail closed.`,
    runtimeHint:
      'Every trial receives a fresh Python namespace and fresh scheme state. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript lists only the thresholds you asked about and the answers. It never prints the hidden value before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Ask about the middle of the range and note what one answer rules out.',
        'Repeat on the half that is still possible.',
        'Return the single value left after five answers.',
        'Explain why recovering the value is authorised disclosure and not a break of the scheme.',
      ],
      handIn:
        'Submit your Python program, the run identifier and the success count, plus one sentence on why five yes/no answers determine a value from 1 to 32.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'predicate-gate-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'predicate-gate-threshold-recovery.json',
  });
}
