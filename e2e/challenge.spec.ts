import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(new URL('../python/solutions/binary_search.py', import.meta.url), 'utf8');
// Out of range by construction: 0 is never a value, so this loses every trial.
const NEGATIVE = `def recover(oracle) -> bytes:
    oracle.info()
    return bytes([0])
`;

const WORDS = JSON.parse(readFileSync(new URL('../python/fixtures/messages.json', import.meta.url), 'utf8')) as {
  errors: Record<string, string>;
  details: Record<string, string>;
};
// The worked attack without its idea: five questions fixed in advance. They split the
// 32 values into six groups, so this wins 6 times in 32 on average.
const FIXED_QUESTIONS = `def recover(oracle) -> bytes:
    lo = 1
    for a in (5, 10, 16, 21, 26):
        if not oracle.ask(a):
            lo = a + 1
    return bytes([lo])
`;

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Predicate Gate threshold-recovery Challenge', () => {
  test.setTimeout(400_000);

  test('uses the shared panel with the exact entry callout and loads Python lazily', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (r) => {
      if (r.url().includes('/pyodide/')) pyodideRequests.push(r.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((n) => (n as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'predicate-gate-python-kit.zip');
    expect(pyodideRequests).toEqual([]);
  });

  test('the worked solution wins every trial, an out-of-range answer wins none, and edits retire results', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');

    // Events that change nothing do not retire the result.
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', firstId!);

    expect(await runBatch(page, NEGATIVE, 10)).toBe(0);
    const secondId = await page.locator('#student-state').getAttribute('data-run-id');
    expect(secondId).not.toBe(firstId);

    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return 5\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
    await expect(page.locator('#student-state')).toContainText('must return bytes');
  });

  test('five questions fixed in advance do not win every game', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    // Binomial(20, 6/32): 16 or more wins happen with probability below 10^-8.
    expect(await runBatch(page, FIXED_QUESTIONS, 20)).toBeLessThan(16);
  });

  test('misuse ends the batch with the words the student sees, and the starter prints its answer', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-card')).toContainText('How many different results can five yes/no answers have?');
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 240_000 });
    await expect(page.locator('#student-output')).toContainText('Is x <= 10?');
    const recover = (body: string): string => `def recover(oracle) -> bytes:\n${body.split('\n').map((line) => `    ${line}\n`).join('')}`;
    const cases: [string, string][] = [
      [recover('oracle.ask(0)\nreturn bytes([1])'), WORDS.errors.ask_range!],
      [recover('oracle.ask(True)\nreturn bytes([1])'), WORDS.errors.ask_type!],
      [recover('for a in range(1, 7):\n    oracle.ask(a)\nreturn bytes([1])'), WORDS.errors.shared_over_budget!.replace('{count}', '6')],
      [recover('try:\n    oracle.ask(0)\nexcept Exception:\n    pass\nreturn bytes([1])'), WORDS.errors.ask_range!],
      [recover('return bytes([1, 2])'), WORDS.errors.answer_length!.replace('{count}', '2')],
      [recover('return bytes([oracle._hidden])'), "The oracle has no method '_hidden'"],
    ];
    for (const [source, words] of cases) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
      await expect(page.locator('#student-state')).toContainText(words);
      await expect(page.locator('#student-wins')).toHaveText('0');
    }
  });

  test('Challenge and Further reading have zero axe violations', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations).toEqual([]);
  });
});
