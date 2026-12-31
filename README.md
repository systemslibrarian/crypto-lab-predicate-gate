# Predicate Gate

**Attribute-hiding inner-product predicate encryption · Wee 2017 (k = 1, SXDH) · BLS12-381**

A key that answers one yes-or-no question about an encrypted record, while the record's attributes
stay hidden, even from the people who can test them. Every query this lab supports compiles to one
test: is `⟨z, y⟩` zero?

## What It Is

An interactive, browser-only lab for **inner-product predicate encryption**, the attribute-hiding
cousin of attribute-based encryption. In ABE ([Attribute Gate](https://systemslibrarian.github.io/crypto-lab-attribute-gate/))
a ciphertext carries its attributes, or its access policy, in the clear so that keys know what to try. Here the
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
   trial; a fixed guess wins 1 in 32. The first broken rule (a sixth ask, a wrong argument, a
   wrong return type, more than 4 seconds) ends the batch as an error, never as a loss. A
   take-home Python kit plays the same game, without the encryption, on the student's computer.

**Further reading** follows the exhibits: eight works, each labelled with the exhibits it supports.
Six DOIs were checked against Crossref on 2026-12-17; the two attack papers added later were
checked against OpenAlex on 2026-12-23.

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
- **Leaked AND weights.** The AND encoding is safe in the selective model the paper uses; a key
  holder can read the random weight from the key and build a non-matching record that passes (Exhibit 3).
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

Python kit for the Challenge (Python 3.10 or newer, no third-party packages):

```bash
npm run test:python
cd python && python3 run_game.py solutions/binary_search.py
```

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **What the server sees, Every query is an inner product, Costs, Challenge.** Dan Boneh and Brent Waters, “Conjunctive, Subset, and Range Queries on Encrypted Data,” Lecture Notes in Computer Science, 2007, pp. 535–554. [doi:10.1007/978-3-540-70936-7_29](https://doi.org/10.1007/978-3-540-70936-7_29). What the server sees: The introduction’s mail-gateway and payment-gateway examples are the setting: a server tests a predicate on encrypted data without the full key. Every query is an inner product: Section 6 builds comparison and range queries from hidden-vector encryption with a unary encoding; compare equations (4) and (5) with Section 3.1. Costs: Section 3 gives the brute-force construction with one ciphertext per predicate; Section 6 gives the hidden-vector cost the page measures against it. Challenge: Section 6’s comparison tokens are what the oracle issues; each one answers a single authorised threshold question.
- **The inner-product test, What this is not.** Hoeteck Wee, “Attribute-Hiding Predicate Encryption in Bilinear Groups, Revisited,” Lecture Notes in Computer Science, 2017, pp. 206–233. [doi:10.1007/978-3-319-70500-2_8](https://doi.org/10.1007/978-3-319-70500-2_8). The inner-product test: Section 5.1 gives the inner-product scheme run here and the decryption identity whose leftover term vanishes exactly when the inner product is zero. What this is not: Sections 5.3 to 5.5 hold the formal theorem for the general scheme; Section 5.1 is the warm-up sketch for the inner-product case.
- **Every query is an inner product, Break the randomisers.** Jonathan Katz, Amit Sahai and Brent Waters, “Predicate Encryption Supporting Disjunctions, Polynomial Equations, and Inner Products,” Lecture Notes in Computer Science, 2008, pp. 146–162. [doi:10.1007/978-3-540-78967-3_9](https://doi.org/10.1007/978-3-540-78967-3_9). Every query is an inner product: Section 5 compiles anonymous IBE, hidden-vector encryption, polynomials, disjunctions, conjunctions and exact thresholds into inner-product tests. Break the randomisers: Section 5.2 multiplies each position by a fresh random value and states the correctness condition that makes cancellation negligible.
- **One bit at a time.** Emily Shen, Elaine Shi and Brent Waters, “Predicate Privacy in Encryption Systems,” Lecture Notes in Computer Science, 2009, pp. 457–473. [doi:10.1007/978-3-642-00457-5_27](https://doi.org/10.1007/978-3-642-00457-5_27). One bit at a time: The introduction explains why a public-key token cannot hide its own predicate: anyone can encrypt chosen plaintexts and test them.
- **One bit at a time — key testing by encryption.** Dan Boneh, Ananth Raghunathan and Gil Segev, “Function-Private Identity-Based Encryption: Hiding the Function in Functional Encryption,” Lecture Notes in Computer Science, 2013, pp. 461–478. [doi:10.1007/978-3-642-40084-1_26](https://doi.org/10.1007/978-3-642-40084-1_26). Shows that a decryption key always gives something away about its identity, because anyone can test whether it decrypts ciphertexts encrypted for identities of their choosing, so key privacy can only be asked for when the key’s question is hard to guess; Exhibit 5’s token probe runs this test on a comparison token whose threshold has only 16 possible values.
- **One bit at a time, Challenge.** Dan Boneh, Amit Sahai and Brent Waters, “Functional Encryption: Definitions and Challenges,” Lecture Notes in Computer Science, 2011, pp. 253–273. [doi:10.1007/978-3-642-19571-6_16](https://doi.org/10.1007/978-3-642-19571-6_16). One bit at a time: The definitions make the released function the measure of what is authorised, which is why collected answers are disclosure rather than a break. Challenge: The definitions scope the result: recovering the value from authorised answers is the functionality working, not a security failure.
- **One bit at a time, Challenge — reconstruction from range answers.** Georgios Kellaris, George Kollios, Kobbi Nissim and Adam O’Neill, “Generic Attacks on Secure Outsourced Databases,” Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security, 2016, pp. 1329–1340. [doi:10.1145/2976749.2978386](https://doi.org/10.1145/2976749.2978386). Shows that a server which sees only which encrypted records each range query matches, as a gateway holding range tokens does, can reconstruct every record’s value without knowing the queries, after about N⁴ queries from a known distribution over N possible values; Exhibit 5 and the Challenge need only ⌈log₂ N⌉ answers because the asker chooses each threshold.
- **What this is not.** Shweta Agrawal, David Mandell Freeman and Vinod Vaikuntanathan, “Functional Encryption for Inner Product Predicates from Learning with Errors,” Lecture Notes in Computer Science, 2011, pp. 21–40. [doi:10.1007/978-3-642-25385-0_2](https://doi.org/10.1007/978-3-642-25385-0_2). What this is not: A lattice-based inner-product predicate scheme, the post-quantum route this pairing-based lab does not take. It is proved only weakly attribute-hiding, in the selective model: the attributes stay hidden from keys that do not match.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Attribute Gate](https://systemslibrarian.github.io/crypto-lab-attribute-gate/)
- [Function Key](https://systemslibrarian.github.io/crypto-lab-function-key/)
- [Search Vault](https://systemslibrarian.github.io/crypto-lab-search-vault/)
- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [Circuit Gate](https://systemslibrarian.github.io/crypto-lab-circuit-gate/)

<!-- END GENERATED RELATED DEMOS -->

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
  checker, budgets, explanations and fresh randomness. `python/fixtures/decisions.json` holds 30
  short Challenge games that both these tests and the Python kit's tests play.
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
- **Mutations (`scripts/mutations.mjs`):** 26 mutants, among them the inner-product sign and a
  coordinate in decryption, the real-mode randomiser, the wildcard encoding, the range endpoint,
  the binary search, and every Challenge condition. Each must be killed by its named owning test.
  The 21 unit-level ones run before every deploy; `mutation-evidence.json` records the last full
  run, from before the seven newest Challenge mutants were added.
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
