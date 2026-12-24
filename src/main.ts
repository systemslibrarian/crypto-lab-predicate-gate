/**
 * Predicate Gate — page wiring.
 *
 * Every exhibit owns its inputs and one result region. Three rules hold
 * throughout, and the claims suite tests each of them:
 *
 *  1. EVERY NUMBER IS FROM THIS RUN. Sizes, pairing counts, inner products and
 *     verdicts come from real objects and real counters, never constants.
 *  2. A RESULT RETIRES WHEN ITS INPUTS CHANGE. Editing an input withdraws the
 *     result and says so. Re-entering the value that produced it does not
 *     (the no-op guard), because nothing it depended on changed.
 *  3. THE DEFINITION AND THE SCHEME ARE COMPUTED SEPARATELY. The expected
 *     outcome of a query comes from definitionHolds() below, written from the
 *     predicate's meaning; the actual outcome comes from a real decapsulation.
 *     The page compares the two rather than printing either as the answer.
 */
import './styles.css';
import { G1_BYTES, gtEq, gtFromExponent, gtMul, mod, readCounts, resetCounts, signed } from './crypto/group';
import { secureRandom } from './crypto/rand';
import { openRecord, sealRecord } from './crypto/record';
import {
  decrypt,
  encrypt,
  keygen,
  predictedResidualExponent,
  setup,
  type MasterPublicKey,
  type MasterSecretKey,
} from './crypto/wee17';
import {
  WILDCARD,
  andFalsePair,
  andKey,
  andRecord,
  anonIbeKey,
  anonIbeRecord,
  atMostKey,
  atMostRecord,
  dot,
  hveKey,
  hveRecord,
  polyFromRoots,
  powerRecord,
  rangeKey,
  rangeRecord,
  thresholdKey,
  thresholdRecord,
  type PatternEntry,
  type Vec,
} from './encodings/encodings';
import { binarySearch, comparisonOracle, recoverThreshold, searchBudget } from './leak/leak';
import { familySize, measureCosts, type CostFamily } from './costs';
import { byId, errorNote, esc, kv, ms, parseInt10, retiredNote, verdict } from './ui/dom';
import { mountPredicateChallenge } from './student-challenge';
import { mountExhibitStrip } from './ui/exhibit-strip';

const rng = secureRandom;

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */
/* ------------------------------------------------------------------ */

function fmtVec(v: Vec): string {
  return `(${v.map((x) => signed(x)).join(', ')})`;
}

function systemFor(n: number, cache: Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>) {
  let s = cache.get(n);
  if (!s) {
    s = setup(n, rng);
    cache.set(n, s);
  }
  return s;
}

/** One real run: fresh encryption of `z` and a fresh key for `y` under one master key. */
function realRun(y: Vec, z: Vec, cache: Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>) {
  const { mpk, msk } = systemFor(y.length, cache);
  const enc = encrypt(mpk, z, rng);
  const kg = keygen(msk, y, rng);
  resetCounts();
  const dec = decrypt(enc.ct, kg.key);
  const pairings = readCounts().pairings;
  return { matched: gtEq(dec, enc.kem), dec, enc, kg, msk, pairings };
}

interface ExhibitState {
  snapshot: string | null;
  shown: boolean;
  generation: number;
}

const states: Record<string, ExhibitState> = {};

function state(id: string): ExhibitState {
  states[id] ??= { snapshot: null, shown: false, generation: 0 };
  return states[id]!;
}

/** Collect every control value in an exhibit, in document order. */
function snapshotOf(section: HTMLElement): string {
  const parts: string[] = [];
  section.querySelectorAll<HTMLInputElement | HTMLSelectElement>('input, select').forEach((el) => {
    if (el.closest('[data-no-snapshot]')) return;
    parts.push(el.type === 'checkbox' ? `${el.id}=${(el as HTMLInputElement).checked}` : `${el.id}=${el.value}`);
  });
  return parts.join('|');
}

function showResult(id: string, html: string): void {
  const st = state(id);
  const section = byId(`ex-${id}`);
  st.snapshot = snapshotOf(section);
  st.shown = true;
  byId(`${id}-result`).innerHTML = html;
}

function wireRetirement(id: string, what: string, button = 'Run'): void {
  const section = byId(`ex-${id}`);
  const onChange = (): void => {
    const st = state(id);
    if (!st.shown) return;
    if (snapshotOf(section) === st.snapshot) return; // no-op guard
    st.shown = false;
    st.generation += 1;
    byId(`${id}-result`).innerHTML = retiredNote(what, button);
  };
  section.addEventListener('input', onChange);
  section.addEventListener('change', onChange);
}

function section(id: string, kicker: string, title: string, lede: string, controls: string): string {
  return (
    `<section class="exhibit" id="ex-${id}" aria-labelledby="${id}-h">` +
    `<p class="exhibit-kicker">${esc(kicker)}</p>` +
    `<h2 id="${id}-h">${esc(title)}</h2>` +
    `<p class="lede">${lede}</p>` +
    controls +
    `<div class="result" id="${id}-result" role="status" aria-live="polite"></div>` +
    `</section>`
  );
}

function intField(id: string, label: string, value: number): string {
  return (
    `<div class="field"><label for="${id}">${esc(label)}</label>` +
    `<input type="text" inputmode="numeric" id="${id}" value="${value}" size="6" autocomplete="off"></div>`
  );
}

function selectField(id: string, label: string, options: readonly (readonly [string, string])[], value: string): string {
  return (
    `<div class="field"><label for="${id}">${esc(label)}</label><select id="${id}">` +
    options.map(([v, t]) => `<option value="${esc(v)}"${v === value ? ' selected' : ''}>${esc(t)}</option>`).join('') +
    `</select></div>`
  );
}

function rangeOptions(n: number): [string, string][] {
  return Array.from({ length: n }, (_, i) => [String(i + 1), String(i + 1)] as [string, string]);
}

function readInt(id: string, min: number, max: number, label: string): number {
  const v = parseInt10(byId<HTMLInputElement>(id).value, min, max);
  if (v === null) throw new RangeError(`${label} must be a whole number from ${min} to ${max}.`);
  return v;
}

/* ------------------------------------------------------------------ */
/* Definitions, written from each predicate's meaning                  */
/* ------------------------------------------------------------------ */

type Query =
  | { kind: 'identity'; key: number; record: number }
  | { kind: 'hve'; pattern: (number | '*')[]; record: number[] }
  | { kind: 'or'; values: number[]; record: number }
  | { kind: 'and'; i1: number; i2: number; x1: number; x2: number }
  | { kind: 'threshold'; s: number[]; sPrime: number[]; t: number }
  | { kind: 'atmost'; a: number; x: number }
  | { kind: 'range'; a: number; b: number; x: number };

export function definitionHolds(q: Query): boolean {
  switch (q.kind) {
    case 'identity':
      return q.key === q.record;
    case 'hve':
      return q.pattern.every((p, i) => p === '*' || p === q.record[i]);
    case 'or':
      return q.values.includes(q.record);
    case 'and':
      return q.x1 === q.i1 && q.x2 === q.i2;
    case 'threshold':
      return q.s.filter((i) => q.sPrime.includes(i)).length === q.t;
    case 'atmost':
      return q.x <= q.a;
    case 'range':
      return q.a <= q.x && q.x <= q.b;
  }
}

/* ------------------------------------------------------------------ */
/* Exhibit 1 — what the server sees                                    */
/* ------------------------------------------------------------------ */

const serverCache = new Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>();

function renderServer(): string {
  return section(
    'server',
    'EXHIBIT 1',
    'What the server sees',
    'Two records, each tagged with a department and a clearance level. Attribute-based encryption ' +
      '(<a href="https://systemslibrarian.github.io/crypto-lab-attribute-gate/">Attribute Gate</a>) would ship those tags ' +
      'beside the ciphertext so that keys know what to try. Here the tags are folded into the encryption itself. ' +
      'The server gets group elements and nothing else, then uses one routing key that asks a single question: ' +
      '“department 7, any clearance?”',
    `<div class="controls"><button class="btn btn-primary" type="button" id="server-run">Encrypt both records and route them</button></div>`,
  );
}

function runServer(): void {
  const records = [
    { name: 'Record A', dept: 7n, level: 3n },
    { name: 'Record B', dept: 2n, level: 9n },
  ];
  const { mpk, msk } = systemFor(4, serverCache);
  const route = keygen(msk, hveKey([7n, WILDCARD]), rng).key;
  const rows = records.map((r) => {
    const { ct, kem } = encrypt(mpk, hveRecord([r.dept, r.level], rng), rng);
    const elements = ct.c0.length + ct.c.length;
    const fields = Object.keys(ct).sort().join(', ');
    return { ...r, elements, bytes: elements * G1_BYTES, fields, head: ct.c0[0].toHex(true).slice(0, 16), routed: gtEq(decrypt(ct, route), kem) };
  });
  const sameShape = rows[0]!.elements === rows[1]!.elements && rows[0]!.fields === rows[1]!.fields;
  const expectA = true;
  const expectB = false;
  showResult(
    'server',
    `<div class="verdict-row">` +
      verdict('same-shape', sameShape ? 'ok' : 'fail', sameShape ? 'Same shape and size' : 'Shapes differ') +
      verdict('route-a', rows[0]!.routed === expectA ? 'ok' : 'fail', rows[0]!.routed ? 'Record A: routed' : 'Record A: not routed') +
      verdict('route-b', rows[1]!.routed === expectB ? 'ok' : 'fail', rows[1]!.routed ? 'Record B: routed' : 'Record B: not routed') +
      `</div>` +
      `<div class="table-scroll" tabindex="0" role="region" aria-label="What each ciphertext carries"><table>` +
      `<caption>What leaves the encryptor, measured from the objects this run produced</caption>` +
      `<thead><tr><th scope="col">Record</th><th scope="col">An ABE header would carry</th><th scope="col">Tags readable here</th><th scope="col">G1 elements</th><th scope="col">Bytes</th><th scope="col">Object fields</th><th scope="col">First element (prefix)</th><th scope="col">Routing key opens it?</th></tr></thead><tbody>` +
      rows
        .map(
          (r) =>
            `<tr><th scope="row">${r.name}</th><td class="mono">dept:${r.dept} clearance:${r.level}</td><td>none</td><td data-field="elements">${r.elements}</td><td>${r.bytes}</td>` +
            `<td class="mono">${esc(r.fields)}</td><td class="mono">${r.head}…</td><td>${r.routed ? 'yes' : 'no'}</td></tr>`,
        )
        .join('') +
      `</tbody></table></div>` +
      `<p>The middle column is what key-policy ABE ships beside its ciphertext so that a key knows ` +
      `what to try (ciphertext-policy ABE ships the access policy there instead); it is written out here for comparison, not computed. In this scheme the same tags appear nowhere in the ciphertext object: its only fields are ` +
      `<code>c0</code>, <code>c</code> and the dimension <code>n</code>, and both records produce the same number of group elements. ` +
      `The routing key answered one yes-or-no question per record: A is in department 7, B is not. The scheme is designed so that ` +
      `this answer is all the key reveals; Wee 2017 §5.1 sketches the proof under k-Lin, which is SXDH when k = 1. What the page shows is the structure: equal shapes and ` +
      `no readable tags. It does not demonstrate indistinguishability.</p>`,
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 2 — the inner-product test                                  */
/* ------------------------------------------------------------------ */

const innerCache = new Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>();
const DEFAULT_Z = [1, 2, 3, 4];
const DEFAULT_Y = [2, -1, 0, 0];

function renderInner(): string {
  const vecInputs = (name: string, values: number[]) =>
    `<fieldset class="field"><legend>${name === 'z' ? 'Record vector z (hidden inside the ciphertext)' : 'Key vector y (held by the key)'}</legend><div class="vec-inputs">` +
    values
      .map(
        (v, i) =>
          `<input type="text" inputmode="numeric" id="inner-${name}${i}" value="${v}" aria-label="${name} coordinate ${i + 1}" autocomplete="off">`,
      )
      .join('') +
    `</div></fieldset>`;
  return section(
    'inner',
    'EXHIBIT 2',
    'The inner-product test',
    'Encryption hides a vector z. A key carries a vector y. Decryption combines them with three pairings and lands on the ' +
      'encapsulated value exactly when <code>&lt;z, y&gt; = 0</code>; otherwise a leftover term ' +
      '<code>[&lt;z, y&gt;·s·r·AᵀU]</code> survives. The page computes that leftover a second way, from the secret exponents, ' +
      'and checks the two agree. Integers from −99 to 99.',
    `<div class="controls">${vecInputs('z', DEFAULT_Z)}${vecInputs('y', DEFAULT_Y)}</div>` +
      `<div class="controls"><button class="btn btn-primary" type="button" id="inner-run">Run</button>` +
      `<button class="btn" type="button" id="inner-orth">Set y to (z₂, −z₁, 0, 0)</button></div>`,
  );
}

function readVector(name: string): number[] {
  return [0, 1, 2, 3].map((i) => readInt(`inner-${name}${i}`, -99, 99, `${name}${i + 1}`));
}

async function runInner(): Promise<void> {
  const st = state('inner');
  let z: number[];
  let y: number[];
  try {
    z = readVector('z');
    y = readVector('y');
    if (y.every((v) => v === 0)) throw new RangeError('The zero key vector is refused: it would match every record.');
  } catch (e) {
    showResult('inner', errorNote('inner-input', (e as Error).message));
    return;
  }
  const zq = z.map((v) => mod(BigInt(v)));
  const yq = y.map((v) => mod(BigInt(v)));
  const ip = z.reduce((acc, v, i) => acc + v * y[i]!, 0); // plain integers
  const run = realRun(yq, zq, innerCache);
  const residualExp = predictedResidualExponent(run.msk, zq, yq, run.enc.witness, run.kg.witness);
  const secondRoute = gtEq(run.dec, gtMul(run.enc.kem, gtFromExponent(residualExp)));
  const agrees = run.matched === (ip === 0);
  const gen = ++st.generation;
  const nonce = rng.bytes(12);
  const sealed = await sealRecord(run.enc.kem, 'Route to: on-call cardiology', 'predicate-gate/inner', nonce);
  const opened = await openRecord(run.dec, sealed);
  if (gen !== st.generation) return; // retired while sealing
  showResult(
    'inner',
    `<div class="verdict-row">` +
      verdict('match', run.matched ? 'ok' : 'neutral', run.matched ? 'Match: decapsulates to the encapsulated value' : 'No match: a leftover term remains') +
      verdict('ip-agrees', agrees ? 'ok' : 'fail', agrees ? 'Agrees with <z, y> computed in plain integers' : 'Disagrees with <z, y>') +
      verdict('residual-route', secondRoute ? 'ok' : 'fail', secondRoute ? 'Leftover term recomputed from exponents: equal' : 'Leftover term: routes disagree') +
      `</div>` +
      kv([
        ['<z, y> (plain integers)', `<span data-field="ip">${ip}</span>`],
        ['leftover exponent <z,y>·s·r·AᵀU mod q', `<span data-field="residual">${residualExp === 0n ? '0' : esc(signed(residualExp))}</span>`],
        ['pairings in this decryption', `<span data-field="pairings">${run.pairings}</span>`],
        ['sealed record, opened with this key', opened === null ? '<span data-field="opened">refused: the AES-GCM tag did not verify</span>' : `<span data-field="opened">${esc(opened)}</span>`],
      ]),
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 3 — every query is an inner product                         */
/* ------------------------------------------------------------------ */

const compilerCache = new Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>();
type Kind = Query['kind'];
const KIND_OPTIONS: [Kind, string][] = [
  ['identity', 'Identity match (anonymous IBE)'],
  ['hve', 'Pattern with wildcards (HVE)'],
  ['or', 'Any of several values (OR)'],
  ['and', 'Two exact values (AND)'],
  ['threshold', 'Exactly t shared attributes'],
  ['atmost', 'Comparison: x ≤ a'],
  ['range', 'Range: a ≤ x ≤ b'],
];

function setChecks(prefix: string, legend: string, on: number[]): string {
  return (
    `<fieldset class="field"><legend>${esc(legend)}</legend><div class="check-row">` +
    Array.from({ length: 8 }, (_, k) => {
      const i = k + 1;
      return `<label><input type="checkbox" id="${prefix}${i}"${on.includes(i) ? ' checked' : ''}> ${i}</label>`;
    }).join('') +
    `</div></fieldset>`
  );
}

function kindFields(kind: Kind): string {
  switch (kind) {
    case 'identity':
      return intField('cq-i', 'Key identity I (0 to 999999)', 4021) + intField('cq-j', 'Record identity J', 4021);
    case 'hve':
      return (
        ['cq-p0', 'cq-p1', 'cq-p2']
          .map((id, i) => `<div class="field"><label for="${id}">Pattern position ${i + 1} (number or *)</label><input type="text" id="${id}" value="${['3', '*', '7'][i]}" size="5" autocomplete="off"></div>`)
          .join('') +
        intField('cq-x0', 'Record position 1', 3) + intField('cq-x1', 'Record position 2', 9) + intField('cq-x2', 'Record position 3', 7)
      );
    case 'or':
      return (
        `<div class="field"><label for="cq-values">Key values (one to three, comma-separated)</label><input type="text" id="cq-values" value="2, 5, 11" size="12" autocomplete="off"></div>` +
        intField('cq-w', 'Record value', 5)
      );
    case 'and':
      return intField('cq-i1', 'Key value 1', 4) + intField('cq-i2', 'Key value 2', 9) + intField('cq-a1', 'Record value 1', 4) + intField('cq-a2', 'Record value 2', 9);
    case 'threshold':
      return (
        setChecks('cq-s', 'Key set S', [1, 2, 3, 4]) +
        setChecks('cq-sp', "Record set S'", [1, 2, 6]) +
        selectField('cq-t', 'System threshold t', Array.from({ length: 9 }, (_, i) => [String(i), String(i)] as [string, string]), '2')
      );
    case 'atmost':
      return selectField('cq-a', 'Token threshold a', rangeOptions(8), '5') + selectField('cq-x', 'Record value x', rangeOptions(8), '3');
    case 'range':
      return selectField('cq-ra', 'Range start a', rangeOptions(8), '3') + selectField('cq-rb', 'Range end b', rangeOptions(8), '6') + selectField('cq-rx', 'Record value x', rangeOptions(8), '4');
  }
}

function renderCompiler(): string {
  return section(
    'compiler',
    'EXHIBIT 3',
    'Every query is an inner product',
    'Pick a kind of question. The page compiles the question into a key vector y and the record into a vector z ' +
      '(Katz–Sahai–Waters §5; Boneh–Waters §6), encrypts and decrypts for real, and compares the scheme’s answer with ' +
      'the answer the definition gives. The comparison token here tests <code>x ≤ a</code>: that is what Boneh–Waters’ ' +
      'equations (4) and (5) compute, although their §3.1 introduces the family as <code>x ≥ a</code>.',
    `<div class="controls">${selectField('cq-kind', 'Kind of question', KIND_OPTIONS, 'hve')}</div>` +
      `<div class="controls" id="cq-fields">${kindFields('hve')}</div>` +
      `<div class="controls"><button class="btn btn-primary" type="button" id="compiler-run">Compile and run</button></div>`,
  );
}

function readSet(prefix: string): number[] {
  return Array.from({ length: 8 }, (_, k) => k + 1).filter((i) => byId<HTMLInputElement>(`${prefix}${i}`).checked);
}

function readSelect(id: string): number {
  return Number(byId<HTMLSelectElement>(id).value);
}

function compileQuery(kind: Kind): { q: Query; y: Vec; z: Vec; note?: string; rho?: bigint } {
  switch (kind) {
    case 'identity': {
      const key = readInt('cq-i', 0, 999_999, 'The key identity');
      const record = readInt('cq-j', 0, 999_999, 'The record identity');
      return { q: { kind, key, record }, y: anonIbeKey(BigInt(key)), z: anonIbeRecord(BigInt(record)) };
    }
    case 'hve': {
      const pattern = ['cq-p0', 'cq-p1', 'cq-p2'].map((id, i) => {
        const raw = byId<HTMLInputElement>(id).value.trim();
        if (raw === '*') return '*' as const;
        const v = parseInt10(raw, 0, 999_999);
        if (v === null) throw new RangeError(`Pattern position ${i + 1} must be * or a whole number from 0 to 999999.`);
        return v;
      });
      if (pattern.every((p) => p === '*')) {
        throw new RangeError('An all-wildcard pattern compiles to the zero key vector, which the scheme refuses: it would match every record.');
      }
      const record = ['cq-x0', 'cq-x1', 'cq-x2'].map((id, i) => readInt(id, 0, 999_999, `Record position ${i + 1}`));
      const entries: PatternEntry[] = pattern.map((p) => (p === '*' ? WILDCARD : BigInt(p)));
      return { q: { kind, pattern, record }, y: hveKey(entries), z: hveRecord(record.map(BigInt), rng) };
    }
    case 'or': {
      const raw = byId<HTMLInputElement>('cq-values').value.split(',').map((s) => s.trim()).filter((s) => s !== '');
      if (raw.length < 1 || raw.length > 3) throw new RangeError('Give one to three key values, separated by commas.');
      const values = raw.map((s, i) => {
        const v = parseInt10(s, 0, 999_999);
        if (v === null) throw new RangeError(`Key value ${i + 1} must be a whole number from 0 to 999999.`);
        return v;
      });
      const record = readInt('cq-w', 0, 999_999, 'The record value');
      return { q: { kind, values, record }, y: polyFromRoots(values.map(BigInt), 3), z: powerRecord(BigInt(record), 3) };
    }
    case 'and': {
      const i1 = readInt('cq-i1', 0, 999_999, 'Key value 1');
      const i2 = readInt('cq-i2', 0, 999_999, 'Key value 2');
      const x1 = readInt('cq-a1', 0, 999_999, 'Record value 1');
      const x2 = readInt('cq-a2', 0, 999_999, 'Record value 2');
      const rho = rng.nonzero();
      return { q: { kind, i1, i2, x1, x2 }, y: andKey(BigInt(i1), BigInt(i2), rho), z: andRecord(BigInt(x1), BigInt(x2)), rho };
    }
    case 'threshold': {
      const s = readSet('cq-s');
      const sPrime = readSet('cq-sp');
      const t = readSelect('cq-t');
      if (s.length === 0) throw new RangeError('The key set S needs at least one attribute.');
      return { q: { kind, s, sPrime, t }, y: thresholdKey(8, new Set(s)), z: thresholdRecord(8, new Set(sPrime), t) };
    }
    case 'atmost': {
      const a = readSelect('cq-a');
      const x = readSelect('cq-x');
      return { q: { kind, a, x }, y: atMostKey(a, 8), z: atMostRecord(x, 8, rng) };
    }
    case 'range': {
      const a = readSelect('cq-ra');
      const b = readSelect('cq-rb');
      const x = readSelect('cq-rx');
      if (a > b) throw new RangeError(`The range is empty: a = ${a} is greater than b = ${b}.`);
      return { q: { kind, a, b, x }, y: rangeKey(a, b, 8), z: rangeRecord(x, 8, rng) };
    }
  }
}

function runCompiler(): void {
  const kind = byId<HTMLSelectElement>('cq-kind').value as Kind;
  let compiled: ReturnType<typeof compileQuery>;
  try {
    compiled = compileQuery(kind);
  } catch (e) {
    showResult('compiler', errorNote('compiler-input', (e as Error).message));
    return;
  }
  const { q, y, z, rho } = compiled;
  const expected = definitionHolds(q);
  const run = realRun(y, z, compilerCache);
  const agree = run.matched === expected;
  let footnote = '';
  if (q.kind === 'and' && rho !== undefined) {
    const [f1, f2] = andFalsePair(BigInt(q.i1), BigInt(q.i2), rho);
    const leak = realRun(y, andRecord(f1, f2), compilerCache);
    footnote =
      `<details class="disclose"><summary>KSW08 footnote 2: what happens if the weight ρ leaks</summary>` +
      `<p>The key multiplies the first difference by a random weight ρ = <code>${esc(signed(rho))}</code>. Anyone who learns ρ, and in this lab every holder of the key can read it, can ` +
      `pick the record (I₁ + 1, I₂ − ρ), which is not (I₁, I₂), yet satisfies the polynomial.</p>` +
      verdict('and-footnote', leak.matched ? 'alarm' : 'ok', leak.matched ? 'That non-matching record opened with this key' : 'The leaked-weight record did not open') +
      `<p>The paper notes this does not matter in the selective security model, where the adversary commits to its records first. ` +
      `It is shown here because it is a real limit of the encoding, not of the scheme.</p></details>`;
  }
  const exp = expected ? 'satisfied' : 'not satisfied';
  showResult(
    'compiler',
    `<div class="verdict-row">` +
      verdict('compiled-match', run.matched ? 'ok' : 'neutral', run.matched ? 'Scheme: match' : 'Scheme: no match') +
      verdict('definition-agrees', agree ? 'ok' : 'alarm', agree ? `Agrees with the definition (${exp})` : `CONTRADICTS the definition (${exp})`) +
      `</div>` +
      kv([
        ['key vector y', `<span class="vector" data-field="key-vector">${esc(fmtVec(y))}</span>`],
        ['record vector z', `<span class="vector" data-field="record-vector">${esc(fmtVec(z))}</span>`],
        ['<z, y> mod q', `<span data-field="cq-ip">${esc(signed(dot(y, z)))}</span>`],
        ['dimension', String(y.length)],
      ]) +
      (q.kind === 'hve' || q.kind === 'atmost' || q.kind === 'range'
        ? `<p>The record vector looks random because each position is multiplied by a fresh random r_i; that is the next exhibit.</p>`
        : '') +
      footnote,
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 4 — break the randomisers                                   */
/* ------------------------------------------------------------------ */

const brokenCache = new Map<number, { mpk: MasterPublicKey; msk: MasterSecretKey }>();

function renderRandomisers(): string {
  return section(
    'randomisers',
    'EXHIBIT 4',
    'Break the randomisers',
    'The wildcard encoding multiplies each position by a fresh random number r_i, so that mismatches at different positions ' +
      'cancel only with negligible probability. Turn the randomisers off and try the default: pattern (1, 3) against record (2, 2). ' +
      'The two differences are −1 and +1.',
    `<div class="controls">` +
      intField('br-a0', 'Pattern position 1', 1) +
      intField('br-a1', 'Pattern position 2', 3) +
      intField('br-x0', 'Record position 1', 2) +
      intField('br-x1', 'Record position 2', 2) +
      `</div><div class="controls"><label class="toggle-broken"><input type="checkbox" id="br-broken"> Remove the randomisers (deliberately broken, never the default)</label>` +
      `<button class="btn btn-primary" type="button" id="randomisers-run">Run</button></div>`,
  );
}

function runRandomisers(): void {
  let a: number[];
  let x: number[];
  try {
    a = [readInt('br-a0', 0, 999, 'Pattern position 1'), readInt('br-a1', 0, 999, 'Pattern position 2')];
    x = [readInt('br-x0', 0, 999, 'Record position 1'), readInt('br-x1', 0, 999, 'Record position 2')];
  } catch (e) {
    showResult('randomisers', errorNote('randomisers-input', (e as Error).message));
    return;
  }
  const broken = byId<HTMLInputElement>('br-broken').checked;
  const y = hveKey(a.map(BigInt));
  const z = hveRecord(x.map(BigInt), rng, { noRandomisers: broken });
  const run = realRun(y, z, brokenCache);
  const expected = a[0] === x[0] && a[1] === x[1];
  const agree = run.matched === expected;
  const rows = [0, 1]
    .map((i) => {
      const r = z[2 * i + 1]!;
      const term = mod(r * BigInt(a[i]! - x[i]!));
      return `<tr><td>${i + 1}</td><td>${a[i]}</td><td>${x[i]}</td><td>${a[i]! - x[i]!}</td><td class="mono">${esc(signed(r))}</td><td class="mono">${esc(signed(term))}</td></tr>`;
    })
    .join('');
  const falseMatch = run.matched && !expected;
  showResult(
    'randomisers',
    (falseMatch
      ? `<div class="alarm-box"><h3>${verdict('false-match', 'alarm', 'FALSE MATCH')}</h3><p>A record that does not satisfy the pattern opened. ` +
        `The per-position differences cancelled because every r_i was 1. This is the encoding broken on purpose; the scheme underneath ran correctly.</p></div>`
      : '') +
      `<div class="verdict-row">` +
      verdict('broken-mode', broken ? 'alarm' : 'ok', broken ? 'Randomisers removed (broken mode)' : 'Randomisers on') +
      verdict('definition-agrees', agree ? 'ok' : 'alarm', agree ? 'Scheme agrees with the pattern definition' : 'Scheme contradicts the pattern definition') +
      `</div>` +
      `<div class="table-scroll" tabindex="0" role="region" aria-label="Per-position terms"><table><caption>Each position contributes r_i·(a_i − x_i) to the inner product</caption>` +
      `<thead><tr><th scope="col">i</th><th scope="col">a_i</th><th scope="col">x_i</th><th scope="col">a_i − x_i</th><th scope="col">r_i</th><th scope="col">r_i·(a_i − x_i) mod q</th></tr></thead><tbody>${rows}</tbody></table></div>` +
      kv([
        ['<z, y> mod q', `<span data-field="br-ip">${esc(signed(dot(y, z)))}</span>`],
        ['pattern satisfied (definition)', expected ? 'yes' : 'no'],
        ['scheme says', `<span data-field="br-scheme">${run.matched ? 'match' : 'no match'}</span>`],
      ]),
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 5 — one bit at a time                                       */
/* ------------------------------------------------------------------ */

const LEAK_N = 16;
let leakState: { mpk: MasterPublicKey; msk: MasterSecretKey; hidden: number; ct: ReturnType<typeof encrypt>['ct']; kem: ReturnType<typeof encrypt>['kem']; recovered: number | null; steps: number } | null = null;
let tokenState: { secret: number; recovered: number | null; opened: boolean[] } | null = null;

function renderLeak(): string {
  return section(
    'leak',
    'EXHIBIT 5',
    'One bit at a time',
    `Each comparison token answers one question, “is x ≤ a?”, and nothing else. Hold enough of them and the answers add up. ` +
      `A value from 1 to ${LEAK_N} is encrypted below. The gateway asks with authorised tokens, halving the possibilities each time. ` +
      `This is not a break: every token was issued.`,
    `<div class="controls" data-no-snapshot>` +
      `<button class="btn btn-primary" type="button" id="leak-encrypt">Encrypt a hidden value</button>` +
      `<button class="btn" type="button" id="leak-search" disabled>Ask with binary search</button>` +
      `<button class="btn" type="button" id="leak-reveal" disabled>Reveal the value and compare</button></div>` +
      `<div class="result" id="leak-search-result" role="status" aria-live="polite"></div>` +
      `<h3>Does a token hide its own question?</h3>` +
      `<p>In this scheme the key even carries y in the clear, because decryption needs it. Shen, Shi and Waters show that ` +
      `no public-key scheme could hide the question anyway: anyone can encrypt records of their choosing and watch which ones the ` +
      `token opens. The probe below never reads y. It only asks the token to open records it encrypted itself.</p>` +
      `<div class="controls" data-no-snapshot>` +
      `<button class="btn btn-primary" type="button" id="token-issue">Issue a token for a secret threshold</button>` +
      `<button class="btn" type="button" id="token-probe" disabled>Probe it with my own encryptions</button></div>`,
  );
}

function leakEncrypt(): void {
  const { mpk, msk } = setup(2 * LEAK_N, rng);
  let hidden = 0;
  for (;;) {
    const b = rng.bytes(1)[0]!;
    if (b < 256 - (256 % LEAK_N)) {
      hidden = 1 + (b % LEAK_N);
      break;
    }
  }
  const { ct, kem } = encrypt(mpk, atMostRecord(hidden, LEAK_N, rng), rng);
  leakState = { mpk, msk, hidden, ct, kem, recovered: null, steps: 0 };
  byId<HTMLButtonElement>('leak-search').disabled = false;
  byId<HTMLButtonElement>('leak-reveal').disabled = true;
  byId('leak-search-result').innerHTML =
    `<p data-field="leak-ready">${verdict('leak-encrypted', 'info', 'Encrypted')} A value from 1 to ${LEAK_N} now exists only as a ciphertext of ` +
    `${2 + 2 * LEAK_N} G1 elements. The page does not display it.</p>`;
}

function leakSearch(): void {
  if (!leakState) return;
  const s = leakState;
  const ask = comparisonOracle(s.msk, s.ct, s.kem, LEAK_N, rng);
  const { value, steps } = binarySearch(LEAK_N, ask);
  s.recovered = value;
  s.steps = steps.length;
  byId<HTMLButtonElement>('leak-reveal').disabled = false;
  byId('leak-search-result').innerHTML =
    `<div class="table-scroll" tabindex="0" role="region" aria-label="Binary search transcript"><table><caption>Each answer is a real decapsulation with a freshly issued token</caption>` +
    `<thead><tr><th scope="col">Ask</th><th scope="col">Token: is x ≤ a?</th><th scope="col">Answer</th></tr></thead><tbody>` +
    steps.map((st, i) => `<tr><td>${i + 1}</td><td>a = ${st.threshold}</td><td>${st.answer ? 'yes' : 'no'}</td></tr>`).join('') +
    `</tbody></table></div>` +
    kv([
      ['recovered value', `<span data-field="recovered">${value}</span>`],
      ['tokens used', `<span data-field="tokens-used">${steps.length}</span> (budget ⌈log₂ ${LEAK_N}⌉ = ${searchBudget(LEAK_N)})`],
    ]);
}

function leakReveal(): void {
  if (!leakState || leakState.recovered === null) return;
  const s = leakState;
  const same = s.recovered === s.hidden;
  byId('leak-search-result').insertAdjacentHTML(
    'beforeend',
    `<p>${verdict('search-recovered', same ? 'info' : 'fail', same ? 'Recovered exactly from authorised answers' : 'Search did not recover the value')} ` +
      `The encrypted value was <span data-field="hidden">${s.hidden}</span>. ${same ? 'Every token was issued by the authority, so this is the functionality doing what it was asked, not an attack.' : ''}</p>`,
  );
  byId<HTMLButtonElement>('leak-reveal').disabled = true;
}

let tokenSystem: { mpk: MasterPublicKey; msk: MasterSecretKey } | null = null;
let tokenKey: ReturnType<typeof keygen>['key'] | null = null;

function tokenIssue(): void {
  tokenSystem = setup(2 * LEAK_N, rng);
  let secret = 0;
  for (;;) {
    const b = rng.bytes(1)[0]!;
    if (b < 256 - (256 % LEAK_N)) {
      secret = 1 + (b % LEAK_N);
      break;
    }
  }
  tokenKey = keygen(tokenSystem.msk, atMostKey(secret, LEAK_N), rng).key;
  tokenState = { secret, recovered: null, opened: [] };
  byId<HTMLButtonElement>('token-probe').disabled = false;
  showResult('leak', `<p data-field="token-ready">${verdict('token-issued', 'info', 'Token issued')} The authority chose a threshold a from 1 to ${LEAK_N} and did not say which.</p>`);
}

function tokenProbe(): void {
  if (!tokenSystem || !tokenKey || !tokenState) return;
  const { threshold, opened } = recoverThreshold(tokenSystem.mpk, tokenKey, LEAK_N, rng);
  tokenState.recovered = threshold;
  tokenState.opened = opened;
  const same = threshold === tokenState.secret;
  byId<HTMLButtonElement>('token-probe').disabled = true;
  showResult(
    'leak',
    `<p>${verdict('query-recovered', same ? 'info' : 'fail', same ? 'The token’s question was recovered' : 'Probe did not recover the threshold')}</p>` +
      kv([
        ['records the token opened', `<span data-field="opened">${opened.map((ok, i) => (ok ? String(i + 1) : null)).filter(Boolean).join(', ') || 'none'}</span>`],
        ['so the token tests x ≤', `<span data-field="probed">${threshold ?? 'unknown'}</span>`],
        ['the authority’s secret threshold', `<span data-field="secret">${tokenState.secret}</span>`],
        ['encryptions the probe made', String(LEAK_N)],
      ]),
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 6 — costs                                                   */
/* ------------------------------------------------------------------ */

function renderCosts(): string {
  return section(
    'costs',
    'EXHIBIT 6',
    'Costs',
    'Sizes and times measured from a real run in this tab. Boneh–Waters §3 also describe a “trivial” construction: one ordinary ' +
      'public-key ciphertext per predicate in the family. That column is computed from their formula, not implemented.',
    `<div class="controls">` +
      selectField('cost-family', 'Query family', [['comparison', 'Comparison (x ≤ a)'], ['range', 'Range (a ≤ x ≤ b)']], 'comparison') +
      selectField('cost-n', 'Values 1..n', [['4', '4'], ['8', '8'], ['16', '16'], ['32', '32']], '8') +
      `<button class="btn btn-primary" type="button" id="costs-run">Measure</button></div>`,
  );
}

function runCosts(): void {
  const family = byId<HTMLSelectElement>('cost-family').value as CostFamily;
  const n = Number(byId<HTMLSelectElement>('cost-n').value);
  const r = measureCosts(family, n, rng);
  const sizeLaw = r.ciphertextG1 === 2 + r.dimension && r.keyG2 === 3;
  showResult(
    'costs',
    `<div class="verdict-row">${verdict('size-law', sizeLaw ? 'ok' : 'fail', sizeLaw ? 'Ciphertext = 2 + dimension G1 elements; key = 3 G2 elements' : 'Sizes do not follow the scheme')}</div>` +
      `<div class="table-scroll" tabindex="0" role="region" aria-label="Measured costs"><table><caption>${family === 'comparison' ? 'Comparison' : 'Range'} queries over values 1..${n}</caption>` +
      `<thead><tr><th scope="col">Quantity</th><th scope="col">This scheme (measured)</th><th scope="col">Trivial construction (formula)</th></tr></thead><tbody>` +
      `<tr><th scope="row">Inner-product dimension</th><td data-field="dimension">${r.dimension}</td><td>—</td></tr>` +
      `<tr><th scope="row">Ciphertext</th><td data-field="ct-elements">${r.ciphertextG1} G1 elements (${r.ciphertextBytes} bytes)</td><td data-field="trivial">${r.trivialPredicates} public-key ciphertexts, one per predicate</td></tr>` +
      `<tr><th scope="row">Key</th><td data-field="key-elements">${r.keyG2} G2 elements (${r.keyBytes} bytes)</td><td>1 secret key</td></tr>` +
      `<tr><th scope="row">Pairings per decryption</th><td data-field="cost-pairings">${r.pairingsPerDecrypt}</td><td>—</td></tr>` +
      `<tr><th scope="row">Encrypt / decrypt time</th><td>${ms(r.encryptMs)} / ${ms(r.decryptMs)} (this machine)</td><td>—</td></tr>` +
      `</tbody></table></div>` +
      `<p>The family has ${familySize(family, n)} predicates. Times depend on this machine and are not a claim about any other.</p>`,
  );
}

/* ------------------------------------------------------------------ */
/* Exhibit 7 — what this is not                                        */
/* ------------------------------------------------------------------ */

function renderHonesty(): string {
  return (
    `<section class="exhibit" id="ex-honesty" aria-labelledby="honesty-h">` +
    `<p class="exhibit-kicker">EXHIBIT 7</p><h2 id="honesty-h">What this is not</h2>` +
    `<div class="honesty-cols"><div><h3>Real here</h3><ul>` +
    `<li>BLS12-381 groups and pairings from <code>@noble/curves</code>, checked against the standard generator encodings.</li>` +
    `<li>Wee 2017 §5.1 Setup, KeyGen, Encrypt and Decrypt, written by hand with k = 1.</li>` +
    `<li>Every encoding, every match bit and every count on this page, computed in this tab.</li>` +
    `<li>HKDF-SHA-256 and AES-256-GCM from WebCrypto, checked against RFC 5869 and Wycheproof vectors.</li>` +
    `</ul></div><div><h3>Not claimed</h3><ul>` +
    `<li><strong>Not production cryptography.</strong> A teaching demo; nothing is constant-time.</li>` +
    `<li>The paper proves its general scheme in full (§5.3–5.5) and sketches this inner-product case and its proof as a warm-up (§5.1). This lab re-proves neither.</li>` +
    `<li>The AES-GCM wrapper and its tag-as-match-oracle are this lab’s adaptation; no theorem covers them, and there is no CCA claim.</li>` +
    `<li>Keys are not predicate-private: a key carries y, and in public-key schemes the question cannot be hidden anyway (Exhibit 5).</li>` +
    `<li>Answers leak: authorised tokens together can reveal the value (Exhibit 5).</li>` +
    `<li>Not built: the composite-order constructions of Katz–Sahai–Waters and Boneh–Waters, Wee’s general partially hiding scheme, k = 2, function-hiding inner-product encryption, and lattice-based predicate encryption.</li>` +
    `</ul></div></div></section>`
  );
}

/* ------------------------------------------------------------------ */
/* Mount                                                               */
/* ------------------------------------------------------------------ */

function mount(): void {
  const main = byId('exhibits');
  main.innerHTML =
    `<section class="exhibit" id="intro" aria-labelledby="intro-h"><h2 id="intro-h">What is predicate encryption?</h2>` +
    `<p>Most encryption is all or nothing: a key reads the whole message or none of it. Predicate encryption hands out keys that ` +
    `each answer one yes-or-no question about an encrypted record, such as “is this from department 7?”. A key holder learns the ` +
    `answer and nothing else, and the record’s own details stay hidden, even from the people who can test them.</p></section>` +
    renderServer() +
    renderInner() +
    renderCompiler() +
    renderRandomisers() +
    renderLeak() +
    renderCosts() +
    renderHonesty() +
    `<section class="challenge-shell" aria-label="Challenge"><div id="challenge"></div></section>`;

  byId('server-run').addEventListener('click', runServer);
  byId('inner-run').addEventListener('click', () => void runInner());
  byId('inner-orth').addEventListener('click', () => {
    const z1 = byId<HTMLInputElement>('inner-z0').value;
    const z2 = byId<HTMLInputElement>('inner-z1').value;
    const neg = parseInt10(z1, -99, 99);
    byId<HTMLInputElement>('inner-y0').value = z2;
    byId<HTMLInputElement>('inner-y1').value = neg === null ? z1 : String(-neg);
    byId<HTMLInputElement>('inner-y2').value = '0';
    byId<HTMLInputElement>('inner-y3').value = '0';
    byId('ex-inner').dispatchEvent(new Event('input', { bubbles: true }));
  });
  byId('compiler-run').addEventListener('click', runCompiler);
  byId('cq-kind').addEventListener('change', () => {
    byId('cq-fields').innerHTML = kindFields(byId<HTMLSelectElement>('cq-kind').value as Kind);
  });
  byId('randomisers-run').addEventListener('click', runRandomisers);
  byId('leak-encrypt').addEventListener('click', leakEncrypt);
  byId('leak-search').addEventListener('click', leakSearch);
  byId('leak-reveal').addEventListener('click', leakReveal);
  byId('token-issue').addEventListener('click', tokenIssue);
  byId('token-probe').addEventListener('click', tokenProbe);
  byId('costs-run').addEventListener('click', runCosts);

  wireRetirement('inner', 'A vector entry');
  wireRetirement('compiler', 'The question or the record', 'Compile and run');
  wireRetirement('randomisers', 'The pattern, the record or the mode');
  wireRetirement('costs', 'The family or n', 'Measure');

  // The strip first: it must not depend on the Challenge runtime mounting cleanly.
  mountExhibitStrip();
  mountPredicateChallenge(byId('challenge'));
}

mount();
