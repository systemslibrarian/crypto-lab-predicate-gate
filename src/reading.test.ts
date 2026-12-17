import { describe, expect, it } from 'vitest';
import { READING_DATA, READING_ORDER } from './reading';

describe('Further reading data', () => {
  const papers = Object.entries(READING_DATA.papers);
  it('lists six works, each with a DOI, a catalog ID and a check date', () => {
    expect(papers).toHaveLength(6);
    for (const [, p] of papers) {
      expect(p.doi).toMatch(/^10\.\d{4,9}\/\S+$/);
      expect(p.library).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
      expect(p.checkedUtc).toBe('2026-12-17');
    }
  });
  it('every exhibit note cites a listed work, and every listed work is cited', () => {
    const cited = new Set<string>();
    for (const id of READING_ORDER) {
      const notes = READING_DATA.exhibits[id];
      expect(notes.length).toBeGreaterThan(0);
      for (const n of notes) {
        expect(Object.keys(READING_DATA.papers)).toContain(n.paper);
        cited.add(n.paper);
      }
    }
    expect([...cited].sort()).toEqual(Object.keys(READING_DATA.papers).sort());
  });
});
