import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { predicateExercise, PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import { CHALLENGE_BUDGET } from './threshold-recovery';

const read = (path: string): string => readFileSync(resolve(path), 'utf8');

describe('Challenge panel text and kit files', () => {
  it('shows the kit starter and the worked solution', () => {
    expect(PYTHON_STARTER).toBe(read('python/starters/recover.py'));
    expect(PYTHON_SOLUTION).toBe(read('python/solutions/binary_search.py'));
    expect(predicateExercise.python?.starter).toBe(PYTHON_STARTER);
    expect(predicateExercise.worked?.pythonSource).toBe(PYTHON_SOLUTION);
  });

  it('gives no answer away before the solution is opened', () => {
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER).not.toMatch(/while|for |\/\/|middle|half/);
    const shown = JSON.stringify([
      predicateExercise.description, predicateExercise.inputHint, predicateExercise.apiHint,
      predicateExercise.metric, predicateExercise.card, predicateExercise.python?.apiHint,
    ]);
    expect(shown).not.toMatch(/binary search|halv|middle/i);
    expect(predicateExercise.card?.predict.trim().endsWith('?')).toBe(true);
  });

  it('states the numbers that the game uses', () => {
    expect(predicateExercise.card?.budget.startsWith(`${CHALLENGE_BUDGET} calls to oracle.ask`)).toBe(true);
    expect(predicateExercise.metric.explanation).toContain('probability 1/32');
  });

  it('ships the byte helpers that the page loads', () => {
    expect(read('python/labkit/helpers.py')).toBe(read('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'));
    expect(read('python/run_game.py')).toContain('TIME_LIMIT = 4.0 ');
  });
});
