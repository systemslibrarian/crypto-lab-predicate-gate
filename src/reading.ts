import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the Master Catalog copies before these
 * notes were written. DOI metadata (title, ordered authors, venue, pages,
 * year) was checked against Crossref on 17 December 2026. */
export const READING_DATA = {
  papers: {
    wee17: {
      doi: '10.1007/978-3-319-70500-2_8',
      cite: 'Hoeteck Wee, “Attribute-Hiding Predicate Encryption in Bilinear Groups, Revisited,” Lecture Notes in Computer Science, 2017, pp. 206–233',
      short: 'Wee (2017)',
      library: 'CL14930',
      checkedUtc: '2026-12-17',
    },
    ksw08: {
      doi: '10.1007/978-3-540-78967-3_9',
      cite: 'Jonathan Katz, Amit Sahai and Brent Waters, “Predicate Encryption Supporting Disjunctions, Polynomial Equations, and Inner Products,” Lecture Notes in Computer Science, 2008, pp. 146–162',
      short: 'Katz, Sahai and Waters (2008)',
      library: 'EP2007-0404',
      checkedUtc: '2026-12-17',
    },
    bw07: {
      doi: '10.1007/978-3-540-70936-7_29',
      cite: 'Dan Boneh and Brent Waters, “Conjunctive, Subset, and Range Queries on Encrypted Data,” Lecture Notes in Computer Science, 2007, pp. 535–554',
      short: 'Boneh and Waters (2007)',
      library: 'EP2006-0287',
      checkedUtc: '2026-12-17',
    },
    ssw09: {
      doi: '10.1007/978-3-642-00457-5_27',
      cite: 'Emily Shen, Elaine Shi and Brent Waters, “Predicate Privacy in Encryption Systems,” Lecture Notes in Computer Science, 2009, pp. 457–473',
      short: 'Shen, Shi and Waters (2009)',
      library: 'EP2008-0536',
      checkedUtc: '2026-12-17',
    },
    bsw11: {
      doi: '10.1007/978-3-642-19571-6_16',
      cite: 'Dan Boneh, Amit Sahai and Brent Waters, “Functional Encryption: Definitions and Challenges,” Lecture Notes in Computer Science, 2011, pp. 253–273',
      short: 'Boneh, Sahai and Waters (2011)',
      library: 'EP2010-0543',
      checkedUtc: '2026-12-17',
    },
    afv11: {
      doi: '10.1007/978-3-642-25385-0_2',
      cite: 'Shweta Agrawal, David Mandell Freeman and Vinod Vaikuntanathan, “Functional Encryption for Inner Product Predicates from Learning with Errors,” Lecture Notes in Computer Science, 2011, pp. 21–40',
      short: 'Agrawal, Freeman and Vaikuntanathan (2011)',
      library: 'EP2011-0410',
      checkedUtc: '2026-12-17',
    },
  },
  exhibits: {
    server: [
      { paper: 'bw07', why: 'The introduction’s mail-gateway and payment-gateway examples are the setting: a server tests a predicate on encrypted data without the full key.' },
    ],
    inner: [
      { paper: 'wee17', why: 'Section 5.1 gives the inner-product scheme run here and the decryption identity whose leftover term vanishes exactly when the inner product is zero.' },
    ],
    compiler: [
      { paper: 'ksw08', why: 'Section 5 compiles anonymous IBE, hidden-vector encryption, polynomials, disjunctions, conjunctions and exact thresholds into inner-product tests.' },
      { paper: 'bw07', why: 'Section 6 builds comparison and range queries from hidden-vector encryption with a unary encoding; compare equations (4) and (5) with Section 3.1.' },
    ],
    randomisers: [
      { paper: 'ksw08', why: 'Section 5.2 multiplies each position by a fresh random value and states the correctness condition that makes cancellation negligible.' },
    ],
    leak: [
      { paper: 'ssw09', why: 'The introduction explains why a public-key token cannot hide its own predicate: anyone can encrypt chosen plaintexts and test them.' },
      { paper: 'bsw11', why: 'The definitions make the released function the measure of what is authorised, which is why collected answers are disclosure rather than a break.' },
    ],
    costs: [
      { paper: 'bw07', why: 'Section 3 gives the brute-force construction with one ciphertext per predicate; Section 6 gives the hidden-vector cost the page measures against it.' },
    ],
    honesty: [
      { paper: 'wee17', why: 'Sections 5.3 to 5.5 hold the formal theorem for the general scheme; Section 5.1 is the warm-up sketch for the inner-product case.' },
      { paper: 'afv11', why: 'A lattice-based inner-product predicate scheme, the post-quantum route this pairing-based lab does not take.' },
    ],
    challenge: [
      { paper: 'bw07', why: 'Section 6’s comparison tokens are what the oracle issues; each one answers a single authorised threshold question.' },
      { paper: 'bsw11', why: 'The definitions scope the result: recovering the value from authorised answers is the functionality working, not a security failure.' },
    ],
  },
  labels: {
    server: 'What the server sees',
    inner: 'The inner-product test',
    compiler: 'Every query is an inner product',
    randomisers: 'Break the randomisers',
    leak: 'One bit at a time',
    costs: 'Costs',
    honesty: 'What this is not',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export const READING_ORDER = ['server', 'inner', 'compiler', 'randomisers', 'leak', 'costs', 'honesty', 'challenge'] as const;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, { exhibitOrder: [...READING_ORDER] });
}
