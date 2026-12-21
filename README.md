# Predicate Gate

**Attribute-hiding inner-product predicate encryption · Wee 2017 (k = 1, SXDH) · BLS12-381**

A key that answers one yes-or-no question about an encrypted record, while the record's attributes
stay hidden, even from the people who can test them. Every query this lab supports compiles to one
test: is `⟨z, y⟩` zero?

## What It Is

An interactive, browser-only lab for **inner-product predicate encryption**, the attribute-hiding
cousin of attribute-based encryption. In ABE ([Attribute Gate](https://systemslibrarian.github.io/crypto-lab-attribute-gate/))
a ciphertext carries its attributes in the clear so that keys know what to try. Here the
attributes are a vector `z` folded into the ciphertext, a key carries a vector `y`, and decryption
succeeds exactly when `⟨z, y⟩ = 0`.

The primitives, all real and all implemented in this repo:

- **Wee 2017 §5.1** (Hoeteck Wee, *Attribute-Hiding Predicate Encryption in Bilinear Groups,
  Revisited*, TCC 2017), instantiated with `k = 1`, so the assumption is SXDH. Setup, KeyGen,
  Encrypt and Decrypt are written by hand on **BLS12-381** using `@noble/curves` for the group
  arithmetic and the pairing. A ciphertext is `2 + n` elements of G1, a key is 3 elements of G2, and
  decryption costs exactly three pairings.
- **The query encodings** of Katz, Sahai and Waters (EUROCRYPT 2008, §5): anonymous identity
  matching, hidden-vector encryption with wildcards, OR of equalities by polynomial roots, AND with
  a random weight, and exact thresholds. **Comparison and range** queries over hidden-vector
  encryption come from Boneh and Waters (TCC 2007, §6).
- **A KEM-to-AEAD wrapper**: the encapsulated `G_T` element goes through HKDF-SHA-256 to an
  AES-256-GCM key, and the GCM tag is the visible match test. This wrapper is the lab's own
  adaptation; no theorem covers it and there is no CCA claim.

**Security model.** Wee proves the general partially hiding scheme in full (§5.3, analysed in
§5.4–5.5) and *sketches* this inner-product case and its proof as a warm-up (§5.1), under k-Lin
(SXDH for `k = 1`). This lab re-proves neither. Keys are **not** predicate-private: a key carries
`y`, and Shen, Shi and Waters (TCC 2009) explain why no public-key scheme can hide the question
anyway. Answers are information: enough authorised tokens reveal the value.

**Not production cryptography.** A teaching demo. Nothing is constant-time; keys live in memory
for one page session; there is no backend.

## Exhibits

1. **What the server sees** — two records encrypted and routed by one key ("department 7, any
   clearance?"). The page shows what an ABE header would carry, then the ciphertext object's actual
   fields and element counts: equal shapes, no readable tags. It states the structure and does not
   claim a demonstration of indistinguishability.
2. **The inner-product test** — enter `z` and `y`; the page runs the real decryption, prints
   `⟨z, y⟩` computed in plain integers, recomputes the leftover term `⟨z,y⟩·s·r·AᵀU` from the
   secret exponents by a second route, and checks the two agree. A sealed record opens only on a
   match.
3. **Every query is an inner product** — choose identity, wildcard pattern, OR, AND, exact
   threshold, comparison `x ≤ a`, or range `a ≤ x ≤ b`. The page shows the key vector and the
   record vector the question becomes, runs the real scheme, and compares its answer with the
   answer the definition gives. The AND encoding's footnote (a leaked weight lets a non-matching
   record through) is run, not described.
4. **Break the randomisers** — the wildcard encoding multiplies each position by a fresh random
   `r_i`. A deliberately broken mode, never the default, sets every `r_i = 1`; then pattern
   `(1, 3)` against record `(2, 2)` falsely matches, because the differences −1 and +1 cancel.
   The page raises an alarm.
5. **One bit at a time** — a value from 1 to 16 is encrypted; a gateway asks with authorised
   comparison tokens and binary search pins it in ⌈log₂ 16⌉ = 4 answers. Then a token for a secret
   threshold is probed with the public key alone, by encrypting chosen records, and its question is
   recovered. Both are authorised functionality, not attacks, and the page says so.
6. **Costs** — sizes, pairing counts and times measured from a real run, beside Boneh–Waters §3's
   "trivial" construction (one public-key ciphertext per predicate), computed from its formula and
   labelled as such.
7. **What this is not** — what is real, what is not claimed, and what was not built.
8. **Challenge** — write `recover(oracle) -> bytes` in Python. Each trial encrypts a fresh value
   from 1 to 32 under a fresh master key; `oracle.ask(a)` issues a real comparison key for
   `x ≤ a` and decapsulates the trial's ciphertext with it; there are 5 asks. A return wins only
   if it is in range, exact, and consistent with every answer given. Binary search wins every
   trial; a fixed guess wins 1 in 32.

**Further reading** follows the exhibits: six works, each mapped to the exhibits it supports, with
DOIs checked against Crossref on 2026-12-17.

## When to Use It

**Use it to:**

- See the difference between hiding a message and hiding its *labels*, and why a filtering server
  needs the second.
- Watch identity, wildcard, OR, threshold and range questions reduce to a single inner-product
  test, with the vectors on screen.
- Break an encoding yourself and see why the per-position randomisers are there.
- Understand that a predicate key is a disclosure policy: every token issued is a bit released.

**Do NOT use it to:**

- **Protect anything.** Not production crypto: no constant-time code, no CCA security, no key
  management.
- **Conclude that predicate encryption is broken.** Recovering a value from authorised answers,
  or a token's question from public encryptions, is the functionality doing what it was asked.
- **Estimate real-world performance.** Times are measured in your browser on small dimensions.

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-predicate-gate/>**

Encrypt and route records, compile questions to vectors, remove the randomisers, binary-search an
encrypted value, probe a token, measure costs, and run your own Python attack in the Challenge.

## What Can Go Wrong

- **Removing the randomisers.** Without a fresh `r_i` per position, mismatches at different
  positions can cancel and a non-matching record opens (Exhibit 4).
- **Issuing too many tokens.** Each comparison token answers one bit; `⌈log₂ n⌉` of them identify a
  value in `1..n` (Exhibit 5, Challenge).
- **Expecting the key to hide its question.** In the public-key setting anyone can encrypt records
  of their choosing and watch which ones a token opens (Exhibit 5).
- **The zero key vector.** It matches every record. KeyGen refuses it, and an all-wildcard pattern,
  which compiles to it, is refused too.
- **Leaked AND weights.** The AND encoding is safe in the selective model the paper uses; a holder
  who learns the random weight can build a non-matching record that passes (Exhibit 3).
- **Treating a GCM tag failure as an error.** Here it is the expected "no match", not a fault.

## Real-World Usage

Attribute-hiding predicate encryption is mostly a research tool. Its ideas appear in encrypted
search and filtering (searchable encryption, private stream filtering), in anonymous identity-based
encryption, where the recipient's identity is hidden, and in the inner-product functional
encryption family ([Function Key](https://systemslibrarian.github.io/crypto-lab-function-key/)).
Deployed attribute-based encryption, such as the ETSI TS 103 532 schemes, keeps attributes public;
that is the gap this lab's first exhibit shows.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-predicate-gate.git
cd crypto-lab-predicate-gate
npm ci
npm run dev
```

Python kit for the Challenge (no third-party packages):

```bash
npm run test:python
cd python && python3 run_game.py solutions/binary_search.py
```

## Related Demos

- [Attribute Gate](https://systemslibrarian.github.io/crypto-lab-attribute-gate/) — ciphertext-policy ABE (FAME), where attributes travel in the clear.
- [Function Key](https://systemslibrarian.github.io/crypto-lab-function-key/) — inner-product functional encryption: a key releases `⟨x, y⟩` itself.
- [Search Vault](https://systemslibrarian.github.io/crypto-lab-search-vault/) — searchable encryption, including public-key keyword search (PEKS), the setting Boneh and Waters extend.
- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/) — pairing-based identity-based encryption (BasicIdent and HIBE).
- [Circuit Gate](https://systemslibrarian.github.io/crypto-lab-circuit-gate/) — lattice ABE for circuits.

## Build & Verify

```bash
npm test                 # Vitest: scheme, KATs, encodings, leak, costs, Challenge, reading
npm run test:python      # Python kit + an independent exponent model
npm run build
npm run test:a11y        # axe WCAG A/AA gate, every state driven, desktop and 380px
npm run test:claims      # does the page tell the truth; Challenge; Further reading
npm run test:mutations   # every verdict-owning condition mutated; each must be killed
```

- **Unit tests (Vitest):** the match-iff-zero invariant on random pairs; the decryption residual
  against a second computation from the exponents; randomised encryption; ciphertext shape;
  the zero-vector and dimension refusals; hand-written truth tables for every encoding, including
  wildcards, OR roots, threshold boundaries `t − 1, t, t + 1` and range endpoints; the broken-mode
  false match; binary-search recovery and token probing; measured costs; the Challenge oracle,
  checker and budgets.
- **KATs (`src/crypto/kat.test.ts`):** the BLS12-381 subgroup order and compressed G1/G2 generator
  encodings, bilinearity and non-degeneracy; RFC 5869 Appendix A (HKDF-SHA-256); Wycheproof
  AES-256-GCM vectors from C2SP/wycheproof at commit `cb2308fa`. Nothing in the scheme hashes to
  the curve, so there is no RFC 9380 vector. Wee's scheme has no external test vectors.
- **Self-generated fixtures:** `python/fixtures/encodings.json` is generated by this lab from a
  fixed seed (`npm run fixtures:update`) and checked by an independent Python model of §5.1 over
  `Z_q` exponents (`python/tests/test_model.py`) that shares no code with the TypeScript. They are
  regression pins, not external vectors.
- **Claims suite (`e2e/claims.spec.ts`):** reads the inputs back off the page and computes every
  expected answer in the test, from each query's definition; covers every fail-closed path,
  retirement, the no-op guard and the negative claims.
- **Mutations (`scripts/mutations.mjs`):** 19 mutants, among them the inner-product sign and a
  coordinate in decryption, the real-mode randomiser, the wildcard encoding, the range endpoint,
  the binary search, and every Challenge condition. All are killed by their named owning test; the
  last full run is recorded in `mutation-evidence.json`.
- **Accessibility gate (`e2e/a11y.spec.ts`):** axe-core WCAG A/AA plus measured text contrast,
  non-text contrast, control names, keyboard reachability of scrollers, invisible focus targets
  and reflow, in every driven state at desktop width and 380px.
- **Accuracy notes:** `docs/accuracy-findings.md`, including that Boneh–Waters' comparison token,
  as printed, tests `x ≤ a` while their §3.1 defines `x ≥ a`.

## Performance

Measured in Chromium on a two-core machine: encrypting a 16-dimensional record takes about 45 ms
and a decryption about 30 ms; a 64-dimensional encryption about 210 ms. Decryption is three
pairings plus one multi-scalar multiplication in G1, whatever the query.

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

The [dated bibliographic verification record](docs/doi-verification.json) identifies the existing reading citations, publication editions and unresolved catalog identities. Bibliographic maintenance does not change scientific-review or Challenge acceptance.
