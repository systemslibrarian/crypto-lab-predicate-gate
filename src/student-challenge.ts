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

export const predicateExercise: StudentExercise<Uint8Array> = {
  id: 'predicate-gate-threshold-recovery',
  label: 'Recover the hidden value',
  description: `The lab encrypts a hidden value x, a whole number from 1 to ${CHALLENGE_VALUES}. You may ask at most ${CHALLENGE_BUDGET} questions of the form “is x ≤ a?”. Find x.`,
  inputHint: 'Return one byte that holds x, for example bytes([7]) if x is 7.',
  apiHint:
    `oracle.ask(a) takes a whole number a from 1 to ${CHALLENGE_VALUES} and returns True if x ≤ a, or False if x > a. oracle.info() is optional (once) and returns the rules as a dict.`,
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate: the share of games in which your program returned x. Every game has a new x, and each value from 1 to ${CHALLENGE_VALUES} is equally likely. A program that ignores the answers wins with probability 1/${CHALLENGE_VALUES}, about 3 games in 100.`,
  },
  card: {
    construction:
      `The value x is written as ${CHALLENGE_VALUES} bits: bit number a is 1 if x ≤ a, and 0 if not. As in Exhibit 3, these bits become a vector of ${2 * CHALLENGE_VALUES} numbers, and the vector is encrypted with this lab’s real Wee 2017 scheme on the curve BLS12-381. Every game makes a new master key.`,
    game:
      'For each oracle.ask(a), the lab makes a real key for the question “is x ≤ a?” (a comparison token) and tries it on the ciphertext. The key works only if x ≤ a, so you get True or False. You never get x, the ciphertext or a key.',
    budget: `${CHALLENGE_BUDGET} calls to oracle.ask. One call too many, or a wrong argument, ends the game as an error. oracle.info() is free, once per game.`,
    predict: 'How many different results can five yes/no answers have? Is that enough to tell 32 values apart? What would happen with only four answers?',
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
    apiHint: `recover(oracle) calls oracle.ask(a) at most ${CHALLENGE_BUDGET} times (a from 1 to ${CHALLENGE_VALUES}; True means x ≤ a) and returns x as one byte, bytes([x]).`,
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array([1]); }',
    pythonSource: solution,
    title: 'Halve the possible values with every ask',
    prediction: `Wins every game, with ${CHALLENGE_BUDGET} asks.`,
    explanation:
      'Each ask is at the middle of the values that are still possible, so either answer removes half of them: 32, 16, 8, 4, 2, 1. After five answers one value is left, and it is x. This does not break the scheme. The scheme hides x from everyone who has no key, but each key that the lab issues tells one yes/no answer about x, and five well-chosen answers together tell all of it.',
  },
  createGame: () => createThresholdChallenge(),
};

export function mountPredicateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [predicateExercise],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Find a hidden value x from 1 to ${CHALLENGE_VALUES} with at most ${CHALLENGE_BUDGET} questions of the form “is x ≤ a?”.`,
    intro:
      `In this game x is encrypted, and the only help you get is yes or no: does a key for the question “is x ≤ a?” work on the ciphertext? One answer says little about x. Exhibit 5 showed what several answers say together. There the page chose the questions, for a value from 1 to 16. Here your program chooses them, for a value from 1 to ${CHALLENGE_VALUES}.`,
    rules:
      `Every game has a new master key, a new value x and a new ciphertext. Your program may call oracle.ask(a) at most ${CHALLENGE_BUDGET} times, with a whole number a from 1 to ${CHALLENGE_VALUES}, and oracle.info() at most once. It must return one byte. You win when that byte is x. A wrong argument, one call too many, a wrong return type, an error or a game longer than 4 seconds stops the batch, and it never counts as a win.`,
    runtimeHint:
      'Every game runs your program again from the start, with a new key and a new x. Python runs in a separate worker on this page; a game that takes longer than 4 seconds is stopped, and the next Run starts clean.',
    traceHint:
      'Your calls in the last game and the answers they returned. The hidden value itself is not shown.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        `On paper, choose one question “is x ≤ a?” for a value x from 1 to ${CHALLENGE_VALUES}. How many values are left after a yes, and how many after a no?`,
        'Run the starter and read what it prints. How many values are still possible after its one ask?',
        'Write your own program and run 20 games. Then allow it one ask less and run it again. What changes?',
        'Explain why finding x in this game does not break the encryption scheme.',
      ],
      handIn:
        `Your program, your wins out of 20 games, and two or three sentences that explain how many yes/no answers are needed to find a value from 1 to ${CHALLENGE_VALUES}.`,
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
