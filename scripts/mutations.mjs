/**
 * Mutation check (template §4.1c).
 *
 * Every mutant changes one condition that owns a verdict, must change the
 * production build, and must be killed by its NAMED owning test. A mutant that
 * survives means a verdict on the page (or a Challenge result) could be wrong
 * with every test still green.
 *
 * Runs in an isolated copy of the repository so the working tree is never
 * touched. Unit-level owners run under Vitest. Page-level owners run the
 * claims suite against a fresh production build (CI=1 so Playwright never
 * reuses a server that is already listening).
 *
 *   node scripts/mutations.mjs            all mutants
 *   node scripts/mutations.mjs --unit     Vitest-owned mutants only
 */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const unitOnly = process.argv.includes('--unit');

/** [name, file, before, after, runner, test file, owner test name] */
const MUTANTS = [
  // ── The scheme ─────────────────────────────────────────────────────────
  ['decryption uses -y_i (inner-product sign)', 'src/crypto/wee17.ts',
    'const yi = mod(key.y[i]!);', 'const yi = mod(-key.y[i]!);',
    'unit', 'src/crypto/wee17.test.ts', 'agrees with the plain inner product on 12 random pairs'],
  ['decryption drops the last coordinate', 'src/crypto/wee17.ts',
    'for (let i = 0; i < ct.n; i++) {\n    const yi', 'for (let i = 0; i < ct.n - 1; i++) {\n    const yi',
    'unit', 'src/crypto/wee17.test.ts', 'agrees with the plain inner product on 12 random pairs'],
  ['residual second route drops r', 'src/crypto/wee17.ts',
    'mod(mod(ip) * enc.s * key.r * aT(msk.a, msk.U))', 'mod(mod(ip) * enc.s * aT(msk.a, msk.U))',
    'unit', 'src/crypto/wee17.test.ts', 'the residual Dec/kem equals'],

  // ── The encodings ──────────────────────────────────────────────────────
  ['HVE randomiser fixed at 1 in the REAL mode', 'src/encodings/encodings.ts',
    'const r = opts.noRandomisers ? 1n : rng.nonzero();', 'const r = opts.noRandomisers ? 1n : 1n;',
    'unit', 'src/encodings/encodings.test.ts', 'BROKEN MODE: without randomisers'],
  ['wildcard encodes as (1, 0) instead of (0, 0)', 'src/encodings/encodings.ts',
    'if (a === WILDCARD) out.push(0n, 0n);', 'if (a === WILDCARD) out.push(1n, 0n);',
    'unit', 'src/encodings/encodings.test.ts', 'hidden-vector encryption with wildcards'],
  ['range/comparison endpoint moved (>= to >)', 'src/encodings/encodings.ts',
    'return Array.from({ length: n }, (_, k) => (k + 1 >= x ? 1n : 0n));',
    'return Array.from({ length: n }, (_, k) => (k + 1 > x ? 1n : 0n));',
    'unit', 'src/encodings/encodings.test.ts', 'comparison over HVE'],
  ['anonymous-IBE record sign flipped', 'src/encodings/encodings.ts',
    'return [mod(-identity), 1n];', 'return [mod(identity), 1n];',
    'unit', 'src/encodings/encodings.test.ts', 'sign pinned'],

  // ── Collected answers ──────────────────────────────────────────────────
  ['binary search narrows past the answer', 'src/leak/leak.ts',
    'if (answer) hi = mid;', 'if (answer) hi = mid - 1;',
    'unit', 'src/leak/leak.test.ts', 'recovers the encrypted value from real decapsulations'],

  // ── The Challenge (Tier A: every condition that owns the verdict) ──────
  ['Challenge: range condition removed', 'src/challenge/threshold-recovery.ts',
    'won: inRange && exact && consistent', 'won: exact && consistent',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'out of range'],
  ['Challenge: exact-value condition removed', 'src/challenge/threshold-recovery.ts',
    'won: inRange && exact && consistent', 'won: inRange && consistent',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'wrong value'],
  ['Challenge: consistency condition removed', 'src/challenge/threshold-recovery.ts',
    'won: inRange && exact && consistent', 'won: inRange && exact',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'inconsistent with an answer'],
  ['Challenge: token budget enlarged', 'src/challenge/threshold-recovery.ts',
    'export const CHALLENGE_BUDGET = 5;', 'export const CHALLENGE_BUDGET = 6;',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'pins the value range, the token budget'],
  ['Challenge: plaintext comparison substituted for decapsulation', 'src/challenge/threshold-recovery.ts',
    'const answer = gtEq(decrypt(ct, key), kem);', 'void decrypt; void key; void ct; void kem; const answer = hidden <= threshold;',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'answers "x <= a" for every a'],
  ['Challenge: two-byte answers accepted', 'src/challenge/threshold-recovery.ts',
    'if (raw.length !== 1) throw', 'if (raw.length !== 1 && raw.length !== 2) throw',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'rejects malformed results'],
  ['Challenge: a list accepted as the answer', 'src/challenge/threshold-recovery.ts',
    'if (!(raw instanceof Uint8Array)) throw', 'if (!(raw instanceof Uint8Array) && !Array.isArray(raw)) throw',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'decision: returns the list'],
  ['Challenge: a threshold outside the range accepted', 'src/challenge/threshold-recovery.ts',
    'if (raw < 1 || raw > CHALLENGE_VALUES) {', 'if (raw < 0) {',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'decision: zero as the question'],
  ['Challenge: info may be called twice', 'src/challenge/threshold-recovery.ts',
    'export const CHALLENGE_INFO_LIMIT = 1;', 'export const CHALLENGE_INFO_LIMIT = 2;',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'pins the value range, the token budget'],
  ['Challenge: info gives the hidden value away', 'src/challenge/threshold-recovery.ts',
    'question: words.info.question,', 'question: `${words.info.question} (${hidden})`,',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'info tells the public rules and nothing'],
  ['Challenge: the same hidden value in every game', 'src/challenge/threshold-recovery.ts',
    'const hidden = fixedHidden ?? uniformValue(rng);', 'const hidden = fixedHidden ?? (uniformValue(rng), 7);',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'draws the hidden value and the keys'],
  ['Challenge: hidden value from Math.random', 'src/challenge/threshold-recovery.ts',
    'const b = rng.bytes(1)[0]!;', 'const b = Math.floor(Math.random() * 256);',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'draws the hidden value and the keys'],
  ['Challenge: a contradicted answer is not explained', 'src/challenge/threshold-recovery.ts',
    'if (!result.consistent) return words.details.contradiction;', '',
    'unit', 'src/challenge/threshold-recovery.test.ts', 'names the win, the range, a contradicted'],

  // ── Page verdicts, owned by the claims suite ───────────────────────────
  ['page: routing key asks about department 2', 'src/main.ts',
    'hveKey([7n, WILDCARD])', 'hveKey([2n, WILDCARD])',
    'e2e', 'e2e/claims.spec.ts', 'the routing key splits them'],
  ['page: comparison definition uses <', 'src/main.ts',
    'return q.x <= q.a;', 'return q.x < q.a;',
    'e2e', 'e2e/claims.spec.ts', 'every kind, matches and non-matches'],
  ['page: real mode removes the randomisers', 'src/main.ts',
    'hveRecord(x.map(BigInt), rng, { noRandomisers: broken })', 'hveRecord(x.map(BigInt), rng, { noRandomisers: true })',
    'e2e', 'e2e/claims.spec.ts', 'with them it is correctly refused'],
  ['page: decryption with a key from a different master key', 'src/main.ts',
    'const kg = keygen(msk, y, rng);', 'const kg = keygen(setup(y.length, rng).msk, y, rng);',
    'e2e', 'e2e/claims.spec.ts', 'the default vectors are orthogonal'],
  ['page: ciphertext size read from c alone', 'src/costs.ts',
    'const ciphertextG1 = ct.c0.length + ct.c.length;', 'const ciphertextG1 = ct.c.length;',
    'e2e', 'e2e/claims.spec.ts', 'comparison over 1..8'],
];

const skipped = new Set(['.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report', '__pycache__']);
const temporary = mkdtempSync(join(tmpdir(), 'predicate-gate-mutations-'));

function run(command, args, env = {}) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 900_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, ...env },
  });
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (d) => {
    for (const e of readdirSync(d).sort()) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else if (!p.endsWith('.map')) files.push(p);
    }
  };
  walk(dist);
  const h = createHash('sha256');
  for (const f of files) {
    h.update(relative(dist, f));
    h.update(readFileSync(f));
  }
  return h.digest('hex');
}

function build() {
  const r = run('npm', ['run', 'build']);
  if (r.status !== 0) throw new Error(`build failed\n${r.stdout}\n${r.stderr}`);
  return artifactHash();
}

function owner(runner, file, name) {
  return runner === 'unit'
    ? run('npx', ['vitest', 'run', file, '-t', name])
    : run('npx', ['playwright', 'test', '--project=claims', '--retries=0', '--reporter=line', file, '-g', name], { CI: '1' });
}

const evidence = { recordedAt: new Date().toISOString(), baselineArtifactSha256: '', mutants: [], restored: false, allKilled: false };

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (p) => !relative(root, p).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const selected = MUTANTS.filter((m) => !unitOnly || m[4] === 'unit');
  // Baseline: every named owner passes on the unmutated source.
  evidence.baselineArtifactSha256 = build();
  for (const [name, , , , runner, file, test] of selected) {
    const r = owner(runner, file, test);
    if (r.status !== 0) throw new Error(`baseline owner failed for "${name}" (${test})\n${r.stdout}\n${r.stderr}`);
  }
  console.log(`Baseline: ${selected.length} owners pass.`);

  for (const [name, file, before, after, runner, testFile, test] of selected) {
    const path = join(temporary, file);
    const original = readFileSync(path, 'utf8');
    if (original.split(before).length !== 2) throw new Error(`${name}: anchor must occur exactly once in ${file}`);
    writeFileSync(path, original.replace(before, after));
    try {
      // Page mutants must change what ships. Unit mutants are judged by Vitest
      // alone (some, such as an unused witness, would not pass tsc and so
      // could never ship in the first place).
      if (runner === 'e2e' && build() === evidence.baselineArtifactSha256) {
        throw new Error(`${name}: production build did not change`);
      }
      const r = owner(runner, testFile, test);
      const out = (r.stdout + r.stderr).replace(/\x1b\[[0-9;]*m/g, '');
      const killed = r.status !== 0 && out.includes(test.slice(0, 30));
      if (!killed) throw new Error(`SURVIVED: ${name} — owner "${test}" stayed green\n${out.slice(-4000)}`);
      evidence.mutants.push({ name, file, owner: test, killed: true });
      console.log(`KILLED: ${name}  (${test})`);
    } finally {
      writeFileSync(path, original);
    }
  }

  evidence.restored = build() === evidence.baselineArtifactSha256;
  if (!evidence.restored) throw new Error('restoring the sources did not restore the build');
  evidence.allKilled = evidence.mutants.length === selected.length;
  if (!unitOnly) writeFileSync(join(root, 'mutation-evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`All ${selected.length} mutants killed; sources and build restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
