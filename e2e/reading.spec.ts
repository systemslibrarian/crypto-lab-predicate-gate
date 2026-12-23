import { expect, test } from '@playwright/test';

// Order of first citation down the page (src/reading.json): Exhibit 1 cites Boneh–Waters first.
const EXPECTED = [
  'https://doi.org/10.1007/978-3-540-70936-7_29',
  'https://doi.org/10.1007/978-3-319-70500-2_8',
  'https://doi.org/10.1007/978-3-540-78967-3_9',
  'https://doi.org/10.1007/978-3-642-00457-5_27',
  'https://doi.org/10.1007/978-3-642-40084-1_26',
  'https://doi.org/10.1007/978-3-642-19571-6_16',
  'https://doi.org/10.1145/2976749.2978386',
  'https://doi.org/10.1007/978-3-642-25385-0_2',
] as const;

test('Further reading is visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(8);
  expect(
    await section.locator('li > a').evaluateAll((links) => links.map((l) => (l as HTMLAnchorElement).href)),
  ).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }
});
