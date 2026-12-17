import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(new URL('../python/solutions/binary_search.py', import.meta.url), 'utf8');
// Out of range by construction: 0 is never a value, so this loses every trial.
const NEGATIVE = `def recover(oracle) -> bytes:
    oracle.info()
    return bytes([0])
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

  test('Challenge and Further reading have zero axe violations', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations).toEqual([]);
  });
});
