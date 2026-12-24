# Accuracy findings

Things found while building this lab by reading the primary sources against the brief and against
the code. Each entry says what the source or brief said, what was done, and where the evidence is.
Dated 2026-12-17.

## 1. Boneh–Waters 2007: the comparison token computes `x ≤ a`, while §3.1 defines `x ≥ a`

*Source:* Boneh and Waters, "Conjunctive, Subset, and Range Queries on Encrypted Data", the saved
ePrint copy in the Master Catalog (`EP2006-0287`).

- §3.1 defines the comparison family as `P_a(x) = 1` iff `x_j ≥ a_j` for all `j`.
- §6 encrypts with the unary vector of equation (4): `σ_{i,j} = 1` if `j ≥ x_i`, else 0.
- The token of equation (5) puts a 1 at position `a_i` and wildcards elsewhere. (The equation
  is printed as "1 if `x_i = j`"; from the worked example beside it, `a_i = j` is meant.)
- A token with a 1 at position `a` matches exactly when `σ_a = 1`, that is when `a ≥ x`:
  the construction as written tests **`x ≤ a`**, the mirror of the §3.1 family.

Either direction is equally easy (encrypt `1 if j ≤ x` instead, and the same token tests `x ≥ a`).
The lab implements equation (4) as printed, labels the token "`x ≤ a`" everywhere, keeps the
mirrored encoding (`unaryAtLeast`) for the lower end of a range, and says on the page (Exhibit 3)
that equations (4) and (5) compute `x ≤ a` although §3.1 introduces `x ≥ a`. The unit tests
`comparison over HVE (BW07 §6): the token tests x <= a` pin the direction; a mutant that moves the
endpoint (`>=` to `>`) is killed by them (`scripts/mutations.mjs`).

The published TCC 2007 version was not available to check, so the finding is stated against the
saved ePrint copy only.

## 2. The Challenge contract differs from the brief

The brief proposed `solve(ask) -> int` with `ask(a)` answering `x ≥ a`. The shipped Challenge is
`recover(oracle) -> bytes` with `oracle.ask(a)` answering `x ≤ a`:

- `recover(oracle) -> bytes` is the shared component's entry point for every Recover-kind
  Challenge in the fleet (`crypto-lab-hidden-bit`, pinned commit in `package.json`).
- `x ≤ a` is what the comparison token computes (finding 1), so the oracle answers with the
  token the page teaches rather than with its mirror.

Values are 1..32, the budget is 5 = ⌈log₂ 32⌉ tokens, and the chance baseline for a fixed guess is
1/32. The checker requires the value to be in range, exact, and consistent with every answer the
oracle gave; each of those three conditions has its own mutant.

## 3. The brief's all-wildcard edge case contradicted its zero-vector rule

The first revision of the brief said an all-wildcard HVE pattern was "allowed, but labelled". An
all-wildcard pattern compiles to the zero key vector, which the brief's previous rule (and Wee's
KeyGen in this lab) refuses, because it would match every record. The build caught the
contradiction in `src/encodings/encodings.test.ts`; the brief was corrected, and the page refuses
the pattern with that explanation.

## 4. Wee 2017 §5.1 is a sketch

Wee presents the inner-product scheme used here in §5.1 as a warm-up and writes that the section
"sketch[es] the scheme and the proof"; the full theorem is for the general partially hiding scheme
(§5.3, analysed in §5.4–5.5). The page and README say exactly that and claim no proof for this
instance beyond the paper's sketch.

## 5. No hash-to-curve KAT, because nothing hashes to the curve

The brief's acceptance checks name hash-to-curve vectors from RFC 9380. This scheme samples every
group element as a scalar multiple of a fixed generator; nothing is hashed to a curve, so an
RFC 9380 vector would test code the lab does not run. What is checked instead
(`src/crypto/kat.test.ts`): the subgroup order, the compressed G1 and G2 generator encodings,
bilinearity and non-degeneracy, RFC 5869 Appendix A (HKDF-SHA-256) and Wycheproof AES-256-GCM
vectors, one of them longer than a block.

## 6. The AES-GCM wrapper is an adaptation

Wee's scheme encapsulates a `G_T` element. The lab derives an AES-256-GCM key from it with
HKDF-SHA-256 and uses the GCM tag as the match test on the page. That wrapper is this lab's
choice; no theorem in the cited papers covers it, and there is no CCA claim. The honesty panel
says so.

## 7. Four sentences corrected against the other cited papers (2026-12-24)

The remaining four papers behind the exhibits were read against the page, in the ePrint copies of the
Master Catalog.

- *Boneh, Sahai and Waters* (`EP2010-0543`, §3.1): in ciphertext-policy ABE the ciphertext carries the
  access policy and the key holds the attributes. Exhibit 1 said that both kinds ship the attributes
  beside the ciphertext; it now says that of key-policy ABE only.
- *Katz, Sahai and Waters* (`EP2007-0404`, §5.2): with the randomisers a false match still has a negligible
  chance. Exhibit 4 said mismatches can "never" cancel; it now gives the condition.
- *The same paper* (§5.4, footnote 2): the page and README spoke of the AND weight as something that may leak.
  The key in this lab carries it in the clear, and both now say so.
- *Agrawal, Freeman and Vaikuntanathan* (`EP2011-0410`, §2.1 and Theorem 4.2): the scheme is proved weakly
  attribute-hiding in the selective model. The Further reading note now says so.

Nothing else that these papers bear on needed a change: the five encodings (KSW08 §5.1–5.5), the definitions
that scope the Challenge (Boneh, Sahai and Waters, Definition 1), and the argument that a public-key token
cannot hide its question (Shen, Shi and Waters, `EP2008-0536`, §1).
