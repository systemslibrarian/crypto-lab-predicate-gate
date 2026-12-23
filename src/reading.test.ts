import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs writes it into the static
 * section in index.html and into the README; `npm run reading:write` rewrites both from the data.
 *
 * Each label names the exhibits that draw on the source, separated by ", ", optionally followed by
 * " — " and the source's role. The six sources from the earlier exhibit-mapped list keep their
 * per-exhibit notes ("Exhibit: why").
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

const read = (path: string): string => readFileSync(new URL(path, import.meta.url), 'utf8');
const records = JSON.parse(read('./reading.json')) as ReadingRecord[];
const html = read('../index.html');

const EXPECTED = [
  '10.1007/978-3-540-70936-7_29',
  '10.1007/978-3-319-70500-2_8',
  '10.1007/978-3-540-78967-3_9',
  '10.1007/978-3-642-00457-5_27',
  '10.1007/978-3-642-40084-1_26',
  '10.1007/978-3-642-19571-6_16',
  '10.1145/2976749.2978386',
  '10.1007/978-3-642-25385-0_2',
] as const;

/** Each exhibit's own title on the page, and the anchor the page links it by, in page order. */
const EXHIBITS: ReadonlyArray<readonly [string, string]> = [
  ['What the server sees', '#ex-server'],
  ['The inner-product test', '#ex-inner'],
  ['Every query is an inner product', '#ex-compiler'],
  ['Break the randomisers', '#ex-randomisers'],
  ['One bit at a time', '#ex-leak'],
  ['Costs', '#ex-costs'],
  ['What this is not', '#ex-honesty'],
  ['Challenge', '#challenge'],
];

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const exhibitsOf = (record: ReadingRecord): string[] => record.label.split(' — ')[0]!.split(', ');

describe('Further reading data', () => {
  it('lists eight works, each with a DOI, a catalog ID and a check date', () => {
    expect(records.map((record) => record.doi)).toEqual(EXPECTED);
    for (const record of records) {
      expect(record.doi).toMatch(/^10\.\d{4,9}\/\S+$/);
      expect(record.catalogId).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
    }
    // The six sources reviewed earlier keep their 17 December 2026 Crossref check; the two attack
    // papers added on 23 December 2026 were checked against OpenAlex that day.
    expect(records.map((record) => record.checkedUtc)).toEqual([
      '2026-12-17',
      '2026-12-17',
      '2026-12-17',
      '2026-12-17',
      '2026-12-23',
      '2026-12-17',
      '2026-12-23',
      '2026-12-17',
    ]);
  });

  it('every label names real page exhibits, every exhibit is cited, and the list follows the page', () => {
    const names = EXHIBITS.map(([name]) => name);
    const cited = new Set<string>();
    const firstUse: number[] = [];
    for (const record of records) {
      const parts = exhibitsOf(record);
      for (const part of parts) {
        expect(names, `${record.label} names a page exhibit`).toContain(part);
        cited.add(part);
      }
      firstUse.push(names.indexOf(parts[0]!));
    }
    expect([...cited].sort()).toEqual([...names].sort());
    expect(firstUse).toEqual([...firstUse].sort((a, b) => a - b));
    // The names are the page's own: each is the text of the page's link to that exhibit.
    for (const [name, anchor] of EXHIBITS) {
      expect(html).toMatch(new RegExp(`href="${anchor}"[^>]*>(?:<span[^>]*>\\d+</span> )?${name}</a>`));
    }
  });

  it('renders visible DOI text in data order in the page and the README, and both copies are current', () => {
    expect(() =>
      execFileSync('node', [new URL('../scripts/reading-sync.mjs', import.meta.url).pathname, 'check'], { stdio: 'pipe' }),
    ).not.toThrow();
    expect(between(html)).toContain('<h2 id="further-reading-title">Further reading</h2>');
    for (const block of [between(html), between(read('../README.md'))]) {
      let previous = -1;
      for (const doi of EXPECTED) {
        const index = block.indexOf(`doi:${doi}`);
        expect(index, doi).toBeGreaterThan(previous);
        previous = index;
      }
    }
  });

  it('keeps the Challenge card notes on the listed sources the Challenge draws on', () => {
    const challenge = read('./student-challenge.ts');
    const notes = [...challenge.matchAll(/'(Read: [^']+)'/g)].map((match) => match[1]!);
    const forChallenge = records.filter((record) => exhibitsOf(record).includes('Challenge'));
    const carded = forChallenge.filter((record) => notes.some((note) => note.startsWith(`Read: ${record.citation}`)));
    expect(carded.map((record) => record.doi)).toEqual(['10.1007/978-3-540-70936-7_29', '10.1007/978-3-642-19571-6_16']);
    expect(notes).toHaveLength(carded.length);
    for (const record of carded) {
      expect(challenge).toContain(`href: 'https://doi.org/${record.doi}'`);
    }
  });
});
