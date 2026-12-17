import { expect, test, type Page } from '@playwright/test';
import { assertThisLab } from './identity';

/**
 * The claims suite: does the page tell the truth?
 *
 * Every expected value here is computed in this file from the definition of
 * the query, never imported from the lab. The page is asked to run the real
 * scheme; the test reads the inputs back off the page, works out what the
 * answer must be, and compares.
 */

async function open(page: Page): Promise<void> {
  page.setDefaultTimeout(30_000);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await assertThisLab(page, '.');
}

async function vector(page: Page, name: 'z' | 'y'): Promise<number[]> {
  const out: number[] = [];
  for (const i of [0, 1, 2, 3]) out.push(Number(await page.locator(`#inner-${name}${i}`).inputValue()));
  return out;
}

async function setVector(page: Page, name: 'z' | 'y', v: number[]): Promise<void> {
  for (const [i, x] of v.entries()) await page.locator(`#inner-${name}${i}`).fill(String(x));
}

async function runInner(page: Page): Promise<void> {
  await page.locator('#inner-run').click();
  await expect(page.locator('#inner-result [data-verdict], #inner-result .input-error').first()).toBeVisible();
}

test.describe('Exhibit 1: what the server sees', () => {
  test('two records have the same shape, no readable tags, and the routing key splits them', async ({ page }) => {
    await open(page);
    await page.locator('#server-run').click();
    const r = page.locator('#server-result');
    await expect(r.locator('[data-verdict="same-shape"]')).toContainText('Same shape and size');
    // Wee17 §5.1, k = 1: a ciphertext is c0 (2 elements) plus n = 4 more.
    const counts = await r.locator('td[data-field="elements"]').allTextContents();
    expect(counts).toEqual(['6', '6']);
    await expect(r.locator('tbody tr').nth(0)).toContainText('288');
    await expect(r.locator('[data-verdict="route-a"]')).toContainText('Record A: routed');
    await expect(r.locator('[data-verdict="route-b"]')).toContainText('Record B: not routed');
    // Negative claim: structure only, no indistinguishability demonstration.
    await expect(r).toContainText('It does not demonstrate indistinguishability.');
  });
});

test.describe('Exhibit 2: the headline, recomputed from on-screen values', () => {
  test('the default vectors are orthogonal: match, zero leftover, three pairings, record opened', async ({ page }) => {
    await open(page);
    const z = await vector(page, 'z');
    const y = await vector(page, 'y');
    const ip = z.reduce((a, v, i) => a + v * y[i]!, 0);
    expect(ip).toBe(0);
    await runInner(page);
    const r = page.locator('#inner-result');
    await expect(r.locator('[data-field="ip"]')).toHaveText(String(ip));
    await expect(r.locator('[data-verdict="match"]')).toContainText('Match');
    await expect(r.locator('[data-verdict="ip-agrees"]')).toHaveAttribute('data-tone', 'ok');
    await expect(r.locator('[data-verdict="residual-route"]')).toHaveAttribute('data-tone', 'ok');
    await expect(r.locator('[data-field="residual"]')).toHaveText('0');
    await expect(r.locator('[data-field="pairings"]')).toHaveText('3');
    await expect(r.locator('[data-field="opened"]')).toHaveText('Route to: on-call cardiology');
  });

  test('random vector pairs: the scheme agrees with <z, y> computed here, both ways', async ({ page }) => {
    await open(page);
    // Deterministic so a failure reproduces; half the pairs forced orthogonal.
    let seed = 20261217;
    const next = (): number => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return (seed % 41) - 20;
    };
    for (let trial = 0; trial < 8; trial++) {
      const z = [next(), next(), next(), next()];
      let y = [next(), next(), next(), next()];
      if (trial % 2 === 0) y = [z[1]!, -z[0]!, z[3]!, -z[2]!];
      if (y.every((v) => v === 0)) y = [1, 0, 0, 0];
      await setVector(page, 'z', z);
      await setVector(page, 'y', y);
      await runInner(page);
      const ip = z.reduce((a, v, i) => a + v * y[i]!, 0);
      const r = page.locator('#inner-result');
      await expect(r.locator('[data-field="ip"]')).toHaveText(String(ip));
      await expect(r.locator('[data-verdict="match"]')).toContainText(ip === 0 ? 'Match' : 'No match');
      await expect(r.locator('[data-verdict="ip-agrees"]')).toHaveAttribute('data-tone', 'ok');
      await expect(r.locator('[data-verdict="residual-route"]')).toHaveAttribute('data-tone', 'ok');
      if (ip === 0) {
        await expect(r.locator('[data-field="residual"]')).toHaveText('0');
        await expect(r.locator('[data-field="opened"]')).toHaveText('Route to: on-call cardiology');
      } else {
        await expect(r.locator('[data-field="residual"]')).not.toHaveText('0');
        await expect(r.locator('[data-field="opened"]')).toContainText('refused: the AES-GCM tag did not verify');
      }
    }
  });

  test('fail-closed inputs: zero key, a fraction, out of range', async ({ page }) => {
    await open(page);
    const r = page.locator('#inner-result');
    await setVector(page, 'y', [0, 0, 0, 0]);
    await runInner(page);
    await expect(r.locator('.input-error')).toContainText('zero key vector is refused');
    await expect(r.locator('[data-verdict="match"]')).toHaveCount(0);
    await page.locator('#inner-y0').fill('1.5');
    await runInner(page);
    await expect(r.locator('.input-error')).toContainText('y1 must be a whole number from -99 to 99');
    await page.locator('#inner-y0').fill('100');
    await runInner(page);
    await expect(r.locator('.input-error')).toContainText('y1 must be a whole number from -99 to 99');
    await page.locator('#inner-z3').fill('');
    await page.locator('#inner-y0').fill('1');
    await runInner(page);
    await expect(r.locator('.input-error')).toContainText('z4 must be a whole number');
  });

  test('retirement, and the no-op guard', async ({ page }) => {
    await open(page);
    await runInner(page);
    const r = page.locator('#inner-result');
    await expect(r.locator('[data-verdict="match"]')).toBeVisible();
    // Re-entering the same value changes nothing the result depended on.
    await page.locator('#inner-y0').fill('2');
    await expect(r.locator('[data-verdict="match"]')).toBeVisible();
    await expect(r.locator('.retired')).toHaveCount(0);
    // A real change withdraws it.
    await page.locator('#inner-y0').fill('3');
    await expect(r.locator('[data-verdict="match"]')).toHaveCount(0);
    await expect(r.locator('.retired')).toContainText('A vector entry changed');
    await expect(r.locator('.retired')).toContainText('Press Run');
  });
});

/* ---------------------------------------------------------------------- */
/* Exhibit 3: every kind of question, against its definition here         */
/* ---------------------------------------------------------------------- */

type Case = { kind: string; set: (page: Page) => Promise<void>; expected: boolean; label: string };

async function fill(page: Page, values: Record<string, string>): Promise<void> {
  for (const [id, v] of Object.entries(values)) await page.locator(`#${id}`).fill(v);
}
async function pick(page: Page, values: Record<string, string>): Promise<void> {
  for (const [id, v] of Object.entries(values)) await page.locator(`#${id}`).selectOption(v);
}
async function checks(page: Page, prefix: string, on: number[]): Promise<void> {
  for (let i = 1; i <= 8; i++) await page.locator(`#${prefix}${i}`).setChecked(on.includes(i));
}

const hve = (p: (number | '*')[], x: number[]): boolean => p.every((v, i) => v === '*' || v === x[i]);

const CASES: Case[] = [
  { kind: 'identity', label: '4021 vs 4021', expected: true, set: (p) => fill(p, { 'cq-i': '4021', 'cq-j': '4021' }) },
  { kind: 'identity', label: '4021 vs 4022', expected: false, set: (p) => fill(p, { 'cq-i': '4021', 'cq-j': '4022' }) },
  ...([
    [[3, '*', 7], [3, 9, 7]],
    [[3, '*', 7], [3, 9, 8]],
    [['*', '*', 5], [1, 2, 5]],
    [[1, 2, 3], [1, 2, 3]],
    [[1, 2, 3], [1, 3, 2]],
  ] as [(number | '*')[], number[]][]).map(([pat, x]) => ({
    kind: 'hve',
    label: `(${pat.join(',')}) vs (${x.join(',')})`,
    expected: hve(pat, x),
    set: (p: Page) =>
      fill(p, {
        'cq-p0': String(pat[0]),
        'cq-p1': String(pat[1]),
        'cq-p2': String(pat[2]),
        'cq-x0': String(x[0]),
        'cq-x1': String(x[1]),
        'cq-x2': String(x[2]),
      }),
  })),
  ...[2, 5, 11, 3, 0].map((w) => ({
    kind: 'or',
    label: `${w} in {2,5,11}`,
    expected: [2, 5, 11].includes(w),
    set: (p: Page) => fill(p, { 'cq-values': '2, 5, 11', 'cq-w': String(w) }),
  })),
  ...([
    [4, 9],
    [4, 8],
    [9, 4],
  ] as const).map(([a1, a2]) => ({
    kind: 'and',
    label: `(${a1},${a2}) vs (4,9)`,
    expected: a1 === 4 && a2 === 9,
    set: (p: Page) => fill(p, { 'cq-i1': '4', 'cq-i2': '9', 'cq-a1': String(a1), 'cq-a2': String(a2) }),
  })),
  // Exact threshold: S = {1,2,3,4}, S' overlapping it in 1, 2 and 3 places, t = 2.
  ...([
    [[1, 6, 7], 2],
    [[1, 2, 6], 2],
    [[1, 2, 3], 2],
    [[1, 2, 6], 1],
    [[1, 2, 6], 3],
  ] as [number[], number][]).map(([sp, t]) => ({
    kind: 'threshold',
    label: `S' = {${sp.join(',')}}, t = ${t}`,
    expected: sp.filter((i) => [1, 2, 3, 4].includes(i)).length === t,
    set: async (p: Page) => {
      await checks(p, 'cq-s', [1, 2, 3, 4]);
      await checks(p, 'cq-sp', sp);
      await pick(p, { 'cq-t': String(t) });
    },
  })),
  // Comparison: x <= a, at a - 1, a, a + 1 (the BW07 eq. (4)/(5) direction).
  ...[4, 5, 6, 1, 8].map((x) => ({
    kind: 'atmost',
    label: `x = ${x}, a = 5`,
    expected: x <= 5,
    set: (p: Page) => pick(p, { 'cq-a': '5', 'cq-x': String(x) }),
  })),
  // Range [3, 6] at a - 1, a, b, b + 1, and inside.
  ...[2, 3, 4, 6, 7].map((x) => ({
    kind: 'range',
    label: `x = ${x} in [3, 6]`,
    expected: x >= 3 && x <= 6,
    set: (p: Page) => pick(p, { 'cq-ra': '3', 'cq-rb': '6', 'cq-rx': String(x) }),
  })),
];

test.describe('Exhibit 3: compiled queries agree with their definitions', () => {
  test('every kind, matches and non-matches, at the boundaries', async ({ page }) => {
    test.setTimeout(400_000);
    await open(page);
    let current = '';
    for (const c of CASES) {
      if (c.kind !== current) {
        await page.locator('#cq-kind').selectOption(c.kind);
        current = c.kind;
      }
      await c.set(page);
      await page.locator('#compiler-run').click();
      const r = page.locator('#compiler-result');
      const label = `${c.kind}: ${c.label}`;
      await expect(r.locator('[data-verdict="compiled-match"]'), label).toContainText(
        c.expected ? 'Scheme: match' : 'Scheme: no match',
      );
      await expect(r.locator('[data-verdict="definition-agrees"]'), label).toHaveAttribute('data-tone', 'ok');
      // The inner product on screen is zero exactly when the query matches.
      const ip = (await r.locator('[data-field="cq-ip"]').textContent())!.trim();
      expect(ip === '0', label).toBe(c.expected);
    }
  });

  test('the identity key and record vectors are (1, I) and (-J, 1)', async ({ page }) => {
    await open(page);
    await page.locator('#cq-kind').selectOption('identity');
    await fill(page, { 'cq-i': '17', 'cq-j': '20' });
    await page.locator('#compiler-run').click();
    await expect(page.locator('#compiler-result [data-field="key-vector"]')).toHaveText('(1, 17)');
    await expect(page.locator('#compiler-result [data-field="record-vector"]')).toHaveText('(-20, 1)');
    // <(1, 17), (-20, 1)> = -20 + 17 = -3
    await expect(page.locator('#compiler-result [data-field="cq-ip"]')).toHaveText('-3');
  });

  test('fail-closed: empty range, all-wildcard pattern, bad pattern, too many OR values', async ({ page }) => {
    await open(page);
    const r = page.locator('#compiler-result');
    await page.locator('#cq-kind').selectOption('range');
    await pick(page, { 'cq-ra': '7', 'cq-rb': '2' });
    await page.locator('#compiler-run').click();
    await expect(r.locator('.input-error')).toContainText('The range is empty: a = 7 is greater than b = 2.');
    await page.locator('#cq-kind').selectOption('hve');
    await fill(page, { 'cq-p0': '*', 'cq-p1': '*', 'cq-p2': '*' });
    await page.locator('#compiler-run').click();
    await expect(r.locator('.input-error')).toContainText('zero key vector');
    await fill(page, { 'cq-p0': 'x' });
    await page.locator('#compiler-run').click();
    await expect(r.locator('.input-error')).toContainText('Pattern position 1 must be *');
    await page.locator('#cq-kind').selectOption('or');
    await fill(page, { 'cq-values': '1, 2, 3, 4' });
    await page.locator('#compiler-run').click();
    await expect(r.locator('.input-error')).toContainText('Give one to three key values');
    await page.locator('#cq-kind').selectOption('threshold');
    await checks(page, 'cq-s', []);
    await page.locator('#compiler-run').click();
    await expect(r.locator('.input-error')).toContainText('needs at least one attribute');
  });

  test('AND footnote: a leaked weight lets a non-matching record open', async ({ page }) => {
    await open(page);
    await page.locator('#cq-kind').selectOption('and');
    await page.locator('#compiler-run').click();
    await page.locator('#compiler-result details.disclose > summary').click();
    await expect(page.locator('#compiler-result [data-verdict="and-footnote"]')).toContainText(
      'That non-matching record opened with this key',
    );
  });

  test('retirement on a kind change and on an input edit; no-op guard on the same value', async ({ page }) => {
    await open(page);
    const r = page.locator('#compiler-result');
    await page.locator('#compiler-run').click();
    await expect(r.locator('[data-verdict="compiled-match"]')).toBeVisible();
    await page.locator('#cq-x1').fill('9');
    await expect(r.locator('[data-verdict="compiled-match"]')).toBeVisible();
    await page.locator('#cq-x1').fill('10');
    await expect(r.locator('.retired')).toContainText('Press Compile and run');
    await page.locator('#compiler-run').click();
    await expect(r.locator('[data-verdict="compiled-match"]')).toBeVisible();
    await page.locator('#cq-kind').selectOption('or');
    await expect(r.locator('.retired')).toBeVisible();
  });
});

test.describe('Exhibit 4: the randomisers are necessary', () => {
  test('without them the fixture falsely matches (ALARM); with them it is correctly refused', async ({ page }) => {
    await open(page);
    const r = page.locator('#randomisers-result');
    // Defaults: a = (1, 3), x = (2, 2); differences -1 and +1.
    await page.locator('#randomisers-run').click();
    await expect(r.locator('[data-verdict="broken-mode"]')).toContainText('Randomisers on');
    await expect(r.locator('[data-field="br-scheme"]')).toHaveText('no match');
    await expect(r.locator('[data-verdict="false-match"]')).toHaveCount(0);
    await page.locator('#br-broken').check();
    await expect(r.locator('.retired')).toBeVisible();
    await page.locator('#randomisers-run').click();
    await expect(r.locator('.alarm-box [data-verdict="false-match"]')).toContainText('FALSE MATCH');
    await expect(r.locator('[data-field="br-ip"]')).toHaveText('0');
    await expect(r.locator('[data-verdict="definition-agrees"]')).toHaveAttribute('data-tone', 'alarm');
  });

  test('broken mode on a matching record is a true match, not an alarm', async ({ page }) => {
    await open(page);
    await page.locator('#br-broken').check();
    await fill(page, { 'br-x0': '1', 'br-x1': '3' });
    await page.locator('#randomisers-run').click();
    const r = page.locator('#randomisers-result');
    await expect(r.locator('[data-field="br-scheme"]')).toHaveText('match');
    await expect(r.locator('[data-verdict="false-match"]')).toHaveCount(0);
  });

  test('the broken mode is never the default', async ({ page }) => {
    await open(page);
    await expect(page.locator('#br-broken')).not.toBeChecked();
  });
});

test.describe('Exhibit 5: collected answers leak, and the token does not hide its question', () => {
  test('binary search recovers the encrypted value within ceil(log2 16) = 4 tokens; transcript consistent', async ({ page }) => {
    await open(page);
    await page.locator('#leak-encrypt').click();
    await expect(page.locator('#leak-search-result')).toContainText('34 G1 elements'); // 2 + 2·16
    await page.locator('#leak-search').click();
    const recovered = Number(await page.locator('[data-field="recovered"]').textContent());
    const used = Number(await page.locator('[data-field="tokens-used"]').textContent());
    expect(used).toBeLessThanOrEqual(4);
    await page.locator('#leak-reveal').click();
    const hidden = Number(await page.locator('[data-field="hidden"]').textContent());
    expect(recovered).toBe(hidden);
    await expect(page.locator('[data-verdict="search-recovered"]')).toHaveAttribute('data-tone', 'info');
    // Every answer in the transcript is the true "x <= a" for the revealed x.
    const rows = page.locator('#leak-search-result tbody tr');
    const n = await rows.count();
    expect(n).toBe(used);
    for (let i = 0; i < n; i++) {
      const a = Number((await rows.nth(i).locator('td').nth(1).textContent())!.replace('a = ', ''));
      const ans = (await rows.nth(i).locator('td').nth(2).textContent())!.trim();
      expect(ans).toBe(hidden <= a ? 'yes' : 'no');
    }
    // Framed as authorised disclosure, not an attack.
    await expect(page.locator('#leak-search-result')).toContainText('not an attack');
  });

  test('probing a token with self-made encryptions recovers its threshold', async ({ page }) => {
    await open(page);
    await page.locator('#token-issue').click();
    await page.locator('#token-probe').click();
    const r = page.locator('#leak-result');
    const probed = Number(await r.locator('[data-field="probed"]').textContent());
    const secret = Number(await r.locator('[data-field="secret"]').textContent());
    expect(probed).toBe(secret);
    const opened = (await r.locator('[data-field="opened"]').textContent())!.split(',').map((s) => Number(s.trim()));
    expect(opened).toEqual(Array.from({ length: secret }, (_, i) => i + 1));
    await expect(page.locator('#ex-leak')).toContainText('no public-key scheme could hide the question anyway');
  });
});

test.describe('Exhibit 6: costs come from the run', () => {
  for (const [family, n] of [
    ['comparison', 8],
    ['range', 16],
  ] as const) {
    test(`${family} over 1..${n}`, async ({ page }) => {
      await open(page);
      await page.locator('#cost-family').selectOption(family);
      await page.locator('#cost-n').selectOption(String(n));
      await page.locator('#costs-run').click();
      const r = page.locator('#costs-result');
      const dim = family === 'comparison' ? 2 * n : 4 * n;
      await expect(r.locator('[data-field="dimension"]')).toHaveText(String(dim));
      await expect(r.locator('[data-field="ct-elements"]')).toHaveText(`${2 + dim} G1 elements (${(2 + dim) * 48} bytes)`);
      await expect(r.locator('[data-field="key-elements"]')).toHaveText('3 G2 elements (288 bytes)');
      await expect(r.locator('[data-field="cost-pairings"]')).toHaveText('3');
      const trivial = family === 'comparison' ? n : (n * (n + 1)) / 2;
      await expect(r.locator('[data-field="trivial"]')).toHaveText(`${trivial} public-key ciphertexts, one per predicate`);
      await expect(r.locator('[data-verdict="size-law"]')).toHaveAttribute('data-tone', 'ok');
      await page.locator('#cost-n').selectOption('4');
      await expect(r.locator('.retired')).toContainText('Press Measure');
    });
  }
});

test.describe('Negative claims (§4.1d)', () => {
  test('the honesty panel states what is not claimed', async ({ page }) => {
    await open(page);
    const h = page.locator('#ex-honesty');
    await expect(h).toContainText('Not production cryptography.');
    await expect(h).toContainText('there is no CCA claim');
    await expect(h).toContainText('no theorem covers them');
    await expect(h).toContainText('Keys are not predicate-private');
    await expect(h).toContainText('Answers leak');
    await expect(h).toContainText('This lab re-proves neither.');
  });

  test('no number is shown before its exhibit runs', async ({ page }) => {
    await open(page);
    for (const id of ['server', 'inner', 'compiler', 'randomisers', 'leak', 'costs']) {
      await expect(page.locator(`#${id}-result`)).toBeEmpty();
    }
  });
});
