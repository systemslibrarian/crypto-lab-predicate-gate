# BUILD BRIEF — crypto-lab-predicate-gate

Binding spec: `audits/_MASTER-TEMPLATE.md` in the `crypto-lab` catalog repo. Use the copy in
`../crypto-lab/` if the catalog is cloned beside this repo. Otherwise use a **gitignored** local
copy named `CRYPTO-LAB-TEMPLATE.md` made from the current catalog file (see `audits/kickoff.md`). An
older `CRYPTO-LAB-TEMPLATE.md` from August 2026 still describes a theme toggle and the old deploy
file; it is not the standard. Start the build with `audits/kickoff.md`, which is the whole prompt.
Where this brief and the template disagree on structure, the template wins; report the conflict.
Where this brief is stricter on substance, the brief wins.

Written 2026-12-17. This brief fills the template's NEW DEMO BRIEF block and the seven §1 sections,
then turns them into acceptance checks.

---

## NEW DEMO BRIEF

| Field | Value |
|---|---|
| **Repo name** | `crypto-lab-predicate-gate` |
| **Short name (H1)** | Predicate Gate |
| **Subtitle (spec label)** | Attribute-hiding inner-product predicate encryption · Wee 2017 (k = 1, SXDH) · BLS12-381 |
| **One-liner** | A key answers one yes/no question about an encrypted record (is ⟨x, y⟩ = 0?), and the record's attributes stay hidden even from the key holder. |
| **Concept to teach** | Predicate encryption hides the attributes, not only the payload. Identity match, wildcard conjunctions, OR, comparison, range and exact-threshold queries are all inner products in disguise, and the yes/no answers still leak once you collect enough of them. |
| **Primitives / spec** | Wee, "Attribute-Hiding Predicate Encryption in Bilinear Groups, Revisited" (TCC 2017), §5.1 inner-product predicate scheme, instantiated with k = 1 (MDDH₁, i.e. DDH in both source groups, SXDH) on BLS12-381 via `@noble/curves`. The encodings come from Katz–Sahai–Waters (EUROCRYPT 2008) §5 and Boneh–Waters (TCC 2007) §6. HKDF-SHA-256 and AES-256-GCM come from WebCrypto. |
| **`--accent`** | `#c084fc` (the lab's identity colour; it differs from the neighbouring ABE labs: Attribute Gate `#38bdf8`, Function Key `#ffb84d`, Lattice IBE `#62e6b4`). Verify ≥ 3:1 for UI and ≥ 4.5:1 for any text drawn in it on the surfaces it actually sits on. The **card** accent is chosen by the catalog session from the grid's four-colour rotation; that is a different thing (catalog `CLAUDE.md`, "Accent colour"). |
| **Favicon** | 🔎 — before using it, grep the sibling labs' `index.html` favicons. If it is taken, report it and propose another; do not pick silently. |
| **In scope** | Wee17 §5.1 KEM (Setup, KeyGen, Enc, Dec) with k = 1; the KSW08 §5 encodings: anonymous IBE, hidden-vector encryption (HVE) with wildcards, polynomial/OR, AND with a random coefficient, and exact threshold; BW07 §6 comparison and range queries by unary encoding over HVE; BW07 §3's "trivial construction" as a measured cost baseline; a visibly broken HVE mode without the per-position randomisers; a token-collection leak demo; a demo that the token does not hide its own query; and a Python Challenge. |
| **Non-goals** | Composite-order KSW08 / BW07 (cited, not built); Okamoto–Takashima dual pairing vector spaces; Wee17's general partially-hiding scheme (§5.3); function-hiding (predicate-private) IPE; lattice IPE (Agrawal–Freeman–Vaikuntanathan 2011); CCA security; any claim that the AES-GCM wrapper inherits the paper's theorem. |

---

## Thesis

Attribute Gate encrypts to a rule, but its ciphertexts **name** the attributes or the policy in
the clear. Function Key releases the **value** of an inner product. This lab sits between them: the
key holder learns **one bit** (does the record satisfy my predicate?), and the record's attribute
vector stays hidden.

Three things the lab makes executable rather than describes:

1. **Everything is an inner product.** KSW08 §5 compiles identity match, HVE wildcards,
   disjunctions, polynomial evaluation and exact thresholds into the single test `⟨x, y⟩ = 0`.
   BW07 §6 builds comparison and range queries on top of HVE with a unary encoding. The learner
   picks a query and watches it become a vector.
2. **The randomisers are load-bearing.** KSW08's HVE encoding multiplies position `i` by a fresh
   random `r_i`. Drop them and a mismatched record can match: with `a = (1, 3)` and `x = (2, 2)`,
   `Σ(a_i − x_i) = 0`. The learner causes this false match in a visibly broken mode.
3. **One bit at a time is still information.** A gateway holding authorised comparison tokens
   learns the hidden value by binary search, in about `log₂ n` tokens. This is **not a break**: it
   is exactly what those tokens were authorised to answer. And because encryption is public, a
   token holder can encrypt values of its own choosing and learn what its token tests for. The
   query is not hidden (the predicate-privacy problem; Shen–Shi–Waters 2009).

---

## The construction (read from the PDF, not from this summary)

Catalog `CL14930`, §5.1 "Warm-Up I: Inner Product Predicate, i.e. n′ = 0". Text extraction loses
the transpose marks, so check the PDF for every `⊤`. As extracted, with `A ← D_k` a
`(k+1) × k` matrix, `U, W_1, …, W_n ← Z_q^{(k+1)×k}` and `κ ← Z_q^{k+1}`:

- `mpk = ([Aᵀ]₁, [AᵀU]₁, {[AᵀW_i]₁}_i, [Aᵀκ]_T)`
- `Enc(z)`: `s ← Z_q^k`; `ct = ([sᵀAᵀ]₁, {[sᵀAᵀ(z_i U + W_i)]₁}_i)`, `kem = [sᵀAᵀκ]_T`
- `KeyGen(y)`: `r ← Z_q^k`; `sk_y = ([κ − Σ_i y_i W_i r]₂, [r]₂)`
- `Dec`: pair `ct₀` with `sk₀`, and `Σ_i y_i · ct_i` (one multi-scalar multiplication in `G1`)
  with `[r]₂`. The exponent is `sᵀAᵀκ + ⟨z, y⟩ · sᵀAᵀU r`, which equals `kem` exactly when
  `⟨z, y⟩ = 0`.

With **k = 1**, `A` is `2 × 1`, so for dimension `n` the ciphertext is 2 + `n` elements of `G1`, the
key is 3 elements of `G2`, and decryption takes 3 pairings plus one `n`-term multi-scalar
multiplication. That is the cost the page should display, **measured** (count the calls).

**What the paper proves and what this lab claims.** Wee proves semi-adaptive simulation-based
security (with an unbounded simulator) under k-Lin for the general partially hiding scheme (§5.3,
analysed in §5.4–5.5).
For the inner-product case, §5.1 gives a proof **sketch** as a warm-up. The page says exactly that:
"the paper sketches security for this scheme in §5.1 and proves its general scheme in §5.3; this lab
implements §5.1 and does not re-prove it". Do not write "proven strongly attribute-hiding" about
the code on this page.

**KEM to record.** `kem ∈ G_T` → HKDF-SHA-256 → AES-256-GCM, matching Attribute Gate's
`src/fame/kem.ts` pattern (read that file for the encoding and domain-separation style, and use a
different HKDF `info` string). The GCM tag is the lab's **match oracle**: a non-matching key yields
an unrelated `G_T` element, and authentication fails. As in Attribute Gate's FABESA lesson, the
wrapper is a teaching adaptation. The tag recognises a key; it authenticates no sender, and the
page makes no CCA claim.

**Field.** All vectors live in `Z_q`, where `q` is the BLS12-381 scalar-field prime (the group
order `r` in noble's naming). Every encoding below is computed mod `q`. Negative numbers are
represented mod `q` and displayed as signed small integers where small.

---

## The encodings

Each is one function from (query, record attributes) to (key vector `y`, ciphertext vector `z`).
Each gets a fixture table of expected match/no-match **written by hand from the predicate's
definition**.

- **Anonymous IBE (KSW08 §5.1, dimension 2).** Key for identity `I`: `(1, I)`. Encrypt to `J`:
  `(−J, 1)`. The inner product is `⟨(1, I), (−J, 1)⟩ = I − J`, so it matches iff `I = J`. Pin the
  sign convention in a test.
- **HVE with wildcards (KSW08 §5.2, dimension 2ℓ).** Key for `(a_1, …, a_ℓ)` with `*` allowed:
  positions `2i−1, 2i` are `(1, a_i)`, or `(0, 0)` for `*`. Ciphertext for `(x_1, …, x_ℓ)`: fresh
  random `r_i`, positions `(−r_i x_i, r_i)`. This is the Boneh–Waters HVE functionality (BW07 §5).
- **Polynomial / OR (KSW08 §5.3–5.4, dimension d+1).** Key = coefficients of `p`; ciphertext =
  `(w^d, …, w^0)`. OR of equalities = roots of `p`.
- **AND with a random coefficient (KSW08 §5.4).** `p(x₁, x₂) = ρ(x₁ − I₁) + (x₂ − I₂)` for random
  `ρ`. Show KSW08's own footnote: if the key leaks `ρ`, an adversary can find a non-matching pair
  that satisfies `p`. The paper notes this is harmless only in the selective model. Display the
  footnote's point; do not claim more.
- **Exact threshold (KSW08 §5.5, dimension ℓ+1).** Matches iff `|S ∩ S'| = t` **exactly**. Link
  out to Attribute Gate's Fuzzy IBE lesson ("at least `t`, attributes visible" versus "exactly `t`,
  attributes hidden"). That lesson is being added in the same batch; check it exists before
  linking, and leave a `// [extension] point` if not.
- **Comparison and range (BW07 §6).** Value `x ∈ {1, …, n}` becomes a unary 0/1 vector over HVE
  width `n`; a token for `x ≥ a` is an HVE pattern with one fixed position. Range `[a, b]`
  encrypts the pair `(x, x)` and tests `x ≥ a ∧ x ≤ b`. Read §6 for how the `≤` half is encoded and
  implement what it says.
- **Trivial construction baseline (BW07 §3).** One ordinary public-key ciphertext per predicate.
  Do not implement a full scheme: count and display its ciphertext length (linear in the number of
  predicates) beside the HVE cost (linear in `n·w`, token size `O(w)`), as BW07 §3.1 and §6
  state. Label the baseline's numbers as computed from those formulas.

Keep `n` small enough that the page runs comfortably on a laptop (for example values 1–8, at most
two dimensions). **Measure** encryption and decryption time; do not assume it.

---

## §1 SCOPE

**Real:** BLS12-381 `G1`/`G2`/`G_T` arithmetic and pairings (`@noble/curves`); the Wee17 §5.1
algorithms written by hand in `src/ipe/`; every encoding in `src/encodings/`; HKDF and AES-GCM via
WebCrypto; randomness from `crypto.getRandomValues` (a seeded mode is allowed for reproducible
fixtures and must be labelled).

**Modeled:** the "mail gateway" or "payment gateway" roles from BW07's introduction are panels on
one page; there is no network.

**Not implemented** (honesty panel, one line each): composite-order KSW08 / BW07; Wee17 §5.3; k = 2
(DLIN); function-hiding IPE (catalog `EP2015-0672`); lattice IPE (`EP2011-0410`); CCA; any proof
for the KEM-plus-AEAD composition.

---

## §1 SECURITY / CORRECTNESS INVARIANTS

Each is a named test, and each rendered verdict gets a §4.1c mutation of the mechanism behind it.

1. **Match iff zero.** For random `z`, `y` with `⟨z, y⟩ = 0`, the record authenticates. With
   `⟨z, y⟩ ≠ 0`, it fails closed. The expected value of `⟨z, y⟩` is computed in the test by plain
   modular arithmetic, **not** imported from the lab.
2. **Exponent identity, independently.** In a witness mode (the lab knows `s`, `r`, `U`, `W_i`,
   `κ`, as Attribute Gate's `predictedResidual` does), the decryption residual equals
   `e(g, h)^{⟨z, y⟩ · sᵀAᵀU r}`. It is recomputed from the exponents by a second route and compared
   on screen.
3. **Randomised encryption.** Two encryptions of the same `z` differ in every `G1` component.
4. **Hiding is structural, and stated only as structure.** Two ciphertexts for different `z` have
   identical shape and length. The page states what an observer sees (group elements, lengths) and
   does **not** claim a demonstrated indistinguishability.
5. **Encodings match their definitions.** For every encoding, the hand-written fixture table
   (query, record, expected) agrees with the real decryption, including wildcards, OR roots,
   threshold boundaries `t − 1, t, t + 1`, and range endpoints `a − 1, a, b, b + 1`.
6. **Randomisers are necessary.** In the broken "no randomisers" mode, the fixture
   `a = (1, 3)`, `x = (2, 2)` **matches** (ALARM). In the real mode it does not.
7. **Collected answers leak, and the page counts them.** With comparison tokens for chosen
   thresholds, binary search recovers `x` in at most `⌈log₂ n⌉` token uses; the page shows the
   count and the recovered value, and verifies it against the encrypted `x`.
8. **The token's query is not hidden.** Holding one HVE token and the public key only, the page
   encrypts candidate records and finds what the token tests for. The page cites the
   predicate-privacy problem (catalog `EP2008-0536`) and does not claim a general attack beyond
   this demonstration.
9. **Retirement and no-op guard** (§4.1b) for every verdict.

---

## §1 ARCHITECTURE

```
src/ipe/params.ts      group handles, k = 1 matrix shapes, D_k sampling
src/ipe/wee17.ts       setup / keygen / encrypt / decrypt (+ witness for invariant 2)
src/ipe/kem.ts         G_T → HKDF → AES-256-GCM, tag as match oracle
src/encodings/*.ts     anonibe.ts, hve.ts, poly.ts, andrand.ts, threshold.ts, range.ts
src/leak/binary.ts     token-collection search
src/leak/query.ts      recover a token's query with public encryption
src/costs.ts           measured counts + BW07 §3 baseline formula
src/ui/*.ts            one module per section
src/**/*.test.ts       colocated Vitest
python/                Challenge kit (see §2.1)
```

Add an independent check: a small Python exponent-level model of §5.1 (no pairings, just `Z_q`
arithmetic on the exponents) that recomputes the inner products and expected match bits for the
pinned fixtures. It must not share code with the TypeScript.

---

## §1 UI

1. **Plain-language intro** (no maths): a server filters encrypted mail without reading it and
   without learning anything except "forward or not".
2. **What the server sees.** The same record encrypted by Attribute Gate-style ABE (labels visible;
   show a sample label line and link to the lab) and by this scheme (group elements only). Text
   and data only; do not embed Attribute Gate's code.
3. **The inner-product test.** Pick `z` and `y` in small dimension; run the real decryption; show
   the residual exponent term vanishing when `⟨z, y⟩ = 0` (invariant 2).
4. **Query compiler.** Choose a query type (identity, wildcard pattern, OR, AND, exact threshold,
   `≥ a`, range). The page shows the key vector and ciphertext vector it becomes, then runs it.
5. **Break the randomisers** (broken mode, never default, marked broken).
6. **One bit at a time.** The binary-search gateway, then the "what does my token test?" demo.
7. **Costs.** Measured sizes and times, plus BW07 §3's baseline.
8. **What this is not** (honesty panel).
9. **Challenge** (last), then **Further reading**.

Stacks below 640 px.

---

## §1 VISUAL SEMANTICS

- A match on a matching record: success. A non-match on a non-matching record: correct refusal,
  not an error.
- A **false match** (broken mode): ALARM.
- Binary-search recovery: neutral "authorised answers combined". It is not drawn as an attack
  succeeding, because the tokens were authorised; the text says so.
- Icon + text + colour throughout; check in grayscale and deuteranopia.

---

## §1 EDGE CASES (fail closed, each with a tooltip)

- A vector entry outside `Z_q`, or a non-integer: reject on input.
- Key vector `y = 0`: refuse KeyGen (it would match everything); explain why.
- Dimension mismatch between key and ciphertext: refuse.
- Range with `a > b`: refuse.
- HVE pattern of all wildcards: refused. It encodes to the zero key vector, which the
  previous rule refuses. *(A first revision said "allowed, but labelled"; that contradicted
  the zero-vector rule, and the build caught it.)*
- An exact-threshold `t` larger than the universe: refuse.
- Any input change retires dependent verdicts, and says so.

---

## §1 EXTENSION SEAMS (`// [extension] point`, do not build)

- k = 2 (DLIN) instantiation, for direct comparison with FAME's assumption.
- Wee17 §5.3's partially hiding scheme (public attributes plus a hidden inner product).
- A lattice IPE track for comparison with Circuit Gate.

---

## §2 TEACH

- Show the compile step (query → vector) as the headline mechanism.
- Break it yourself: the randomiser removal, and the binary search.
- Compute both sides and compare: the residual exponent (invariant 2); the recovered value versus
  the encrypted one.
- Visual honesty: vectors are over `Z_q`. Never plot them as points in the real plane as if
  geometry over the reals applied. A labelled illustration is fine.
- **Copyright:** ideas are not copyrighted. Recreate any figure from the papers' concepts and this
  lab's own computed data in the lab's own design; never trace a figure, its layout, labels or
  styling. Quote at most one short passage from any one article and paraphrase the rest.

---

## §2.1 CHALLENGE

- **Kind:** Recover. **Goal:** recover a hidden value `x ∈ {1, …, n}` using as few comparison
  tokens as possible.
- **Contract:** `solve(ask) -> int`, where `ask(a)` returns the real match bit for token `x ≥ a`
  on a fresh ciphertext, produced by the authoritative JavaScript oracle through the shared
  component's bridge. Fresh setup, `x` and ciphertext per trial; a budget of queries per trial.
  Success = exact `x` within budget. **Chance baseline:** `1/n`. **Metric:** success rate and mean
  queries, with the confidence method stated before coding.
- **Tier:** propose **Tier A** (a hidden value is recovered; the checker could silently accept a
  wrong answer if a condition broke). Mutate every condition that owns the verdict: the
  match-bit oracle, the budget check and the equality check. The catalog session confirms the
  tier.
- Use the shared component from `crypto-lab-hidden-bit` at an exact pinned release (see how
  Attribute Gate's `package.json` pins it). Python only; deferred Pyodide load; kit with starter,
  solution, fixtures and native tests. No secrets in share links.

---

## §2.2 FURTHER READING

Verify every DOI's title, authors, venue, pages and year against Crossref (DataCite on a 404),
record the check date, and read the cited sections before writing each "what to look for" note.
Distinguish conference, journal and ePrint versions.

| Exhibit(s) | Work | Catalog ID | Identifier (verify) |
|---|---|---|---|
| 3, 4 | Wee, "Attribute-Hiding Predicate Encryption in Bilinear Groups, Revisited", TCC 2017 | `CL14930` | `10.1007/978-3-319-70500-2_8` |
| 4, 5 | Katz, Sahai, Waters, "Predicate Encryption Supporting Disjunctions, Polynomial Equations, and Inner Products", EUROCRYPT 2008 | `EP2007-0404` | `10.1007/978-3-540-78967-3_9` |
| 2, 4, 7 | Boneh, Waters, "Conjunctive, Subset, and Range Queries on Encrypted Data", TCC 2007 | `EP2006-0287` | `10.1007/978-3-540-70936-7_29` |
| 6 | Shen, Shi, Waters, "Predicate Privacy in Encryption Systems", TCC 2009 | `EP2008-0536` | `10.1007/978-3-642-00457-5_27` |
| 8 | Boneh, Sahai, Waters, "Functional Encryption: Definitions and Challenges", TCC 2011 | `EP2010-0543` | `10.1007/978-3-642-19571-6_16` |
| 8 | Agrawal, Freeman, Vaikuntanathan, "Functional Encryption for Inner Product Predicates from Learning with Errors", ASIACRYPT 2011 | `EP2011-0410` | `10.1007/978-3-642-25385-0_2` |

Keep the list to what the lab actually teaches from; drop any row the build does not use.

---

## ACCEPTANCE CHECKS

1. Vitest: every invariant above is a named test; fixtures are hand-written from definitions; the
   Python exponent model agrees on every pinned fixture.
2. KATs: BLS12-381 pairing and hash-to-curve vectors come from the library's own published test
   vectors or the RFC 9380 appendix, and are checked in this repo's tests. The lab's own scheme has
   no external KAT. Pin seeded transcripts only after the Python model agrees, and say in the
   README that they are self-generated.
3. `e2e/claims.spec.ts`: headline recomputed from on-screen values (parse `z`, `y`, compute
   `⟨z, y⟩`, compare with the verdict); every fail-closed path; retirement; no-op guard; §4.1d
   negative claims (no CCA, no theorem for the wrapper, the token's query is not hidden, collected
   bits leak).
4. Mutations (from a script, §4.1c): the inner-product sign or a coordinate in `Dec`; the HVE
   randomiser (set `r_i = 1` in the **real** mode, and the false-match test must fail); the
   wildcard encoding; the range endpoint; the binary-search verification; the Challenge
   conditions.
5. a11y: zero violations with every section driven into its post-interaction and failure states.
6. README per §5, with the honesty framing above; LICENSE (MIT, Paul Clark); root `.gitignore`;
   deploy and Dependabot per §6–§6.2.

## Hand-off

When built, report so the `crypto-lab` hub session adds the card (proposed category
`ENCRYPTION | PRIVACY`), the section mapping, `concept-coverage.md` (§47 lists the identity,
attribute and functional encryption labs) and the corpus entry. Do not edit catalog files from this
repo.

---

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
