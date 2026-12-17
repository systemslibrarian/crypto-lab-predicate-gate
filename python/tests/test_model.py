"""Independent checks of the browser's pinned fixtures.

Nothing here imports or ports the TypeScript. Three things are re-derived:

1. The expected match bit, from each predicate's DEFINITION (equality,
   pattern match, membership, overlap count, comparison).
2. <z, y> mod q, with Python integers, which must be 0 exactly when the real
   browser scheme reported a match.
3. Wee 2017 §5.1 for k = 1, as an exponent-level model: decryption equals the
   encapsulated value iff <z, y> = 0 mod q, for random exponents.
"""

from __future__ import annotations

import json
import secrets
import unittest
from pathlib import Path

Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
FIXTURES = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "encodings.json").read_text())


def definition_holds(kind: str, query: dict, record: dict) -> bool:
    if kind == "identity":
        return query["identity"] == record["identity"]
    if kind == "hve":
        return all(p == "*" or p == x for p, x in zip(query["pattern"], record["attributes"], strict=True))
    if kind == "or":
        return record["value"] in query["values"]
    if kind == "threshold":
        return len(set(query["set"]) & set(record["set"])) == record["t"]
    if kind == "at_most":
        return record["x"] <= query["a"]
    if kind == "range":
        return query["a"] <= record["x"] <= query["b"]
    raise AssertionError(f"unknown kind {kind}")


def own_key_vector(kind: str, query: dict) -> list[int] | None:
    """Python's own encoding of the deterministic key vectors (KSW08 §5, BW07 §6)."""
    if kind == "identity":
        return [1, query["identity"] % Q]
    if kind == "hve":
        out: list[int] = []
        for p in query["pattern"]:
            out += [0, 0] if p == "*" else [1, p % Q]
        return out
    if kind == "threshold":
        return [1 if i in query["set"] else 0 for i in range(1, query["universe"] + 1)] + [1]
    if kind == "at_most":
        return own_key_vector("hve", {"pattern": [1 if j == query["a"] else "*" for j in range(1, query["n"] + 1)]})
    if kind == "range":
        n = query["n"]
        first = [1 if j == query["a"] else "*" for j in range(1, n + 1)]
        second = [1 if j == query["b"] else "*" for j in range(1, n + 1)]
        return own_key_vector("hve", {"pattern": first + second})
    if kind == "or":
        coeffs = [1]  # ascending
        for root in query["values"]:
            nxt = [0] * (len(coeffs) + 1)
            for i, c in enumerate(coeffs):
                nxt[i + 1] = (nxt[i + 1] + c) % Q
                nxt[i] = (nxt[i] - root * c) % Q
            coeffs = nxt
        coeffs += [0] * (query["degree"] + 1 - len(coeffs))
        return list(reversed(coeffs))
    return None


def dot(a: list[int], b: list[int]) -> int:
    assert len(a) == len(b)
    return sum(x * y for x, y in zip(a, b, strict=True)) % Q


class FixtureTests(unittest.TestCase):
    def test_there_are_fixtures_of_every_kind(self):
        kinds = {row["kind"] for row in FIXTURES["rows"]}
        self.assertEqual(kinds, {"identity", "hve", "or", "threshold", "at_most", "range"})

    def test_real_match_bit_equals_the_definition(self):
        for row in FIXTURES["rows"]:
            with self.subTest(row=row["kind"], query=row["query"], record=row["record"]):
                self.assertEqual(row["matched"], definition_holds(row["kind"], row["query"], row["record"]))

    def test_inner_product_is_zero_exactly_when_matched(self):
        for row in FIXTURES["rows"]:
            y = [int(v) for v in row["key_vector"]]
            z = [int(v) for v in row["record_vector"]]
            with self.subTest(row=row["kind"]):
                self.assertEqual(dot(y, z) == 0, row["matched"])

    def test_key_vectors_match_python_own_encoding(self):
        for row in FIXTURES["rows"]:
            mine = own_key_vector(row["kind"], row["query"])
            if mine is not None:
                with self.subTest(row=row["kind"], query=row["query"]):
                    self.assertEqual([int(v) for v in row["key_vector"]], mine)


class Wee17ExponentModel(unittest.TestCase):
    """Wee 2017 §5.1 with k = 1, in the exponent. A = (1, a)^T."""

    @staticmethod
    def run_scheme(z: list[int], y: list[int]) -> tuple[int, int]:
        rnd = lambda: secrets.randbelow(Q - 1) + 1  # noqa: E731
        a = rnd()
        u = (rnd(), rnd())
        w = [(rnd(), rnd()) for _ in z]
        kappa = (rnd(), rnd())
        s, r = rnd(), rnd()
        at = lambda v: (v[0] + a * v[1]) % Q  # noqa: E731
        kem = s * at(kappa) % Q
        # ct_0 = [s A^T]_1 = (s, s a); sk_0 = kappa - r sum y_i W_i
        sk0 = ((kappa[0] - r * sum(yi * wi[0] for yi, wi in zip(y, w))) % Q,
               (kappa[1] - r * sum(yi * wi[1] for yi, wi in zip(y, w))) % Q)
        first = (s * sk0[0] + s * a * sk0[1]) % Q
        cts = [s * (zi * at(u) + at(wi)) % Q for zi, wi in zip(z, w)]
        second = sum(yi * ci for yi, ci in zip(y, cts)) * r % Q
        return (first + second) % Q, kem

    def test_matches_iff_orthogonal(self):
        for trial in range(200):
            z = [secrets.randbelow(Q) for _ in range(5)]
            y = [secrets.randbelow(Q) for _ in range(5)]
            if trial % 2 == 0:
                head = sum(a * b for a, b in zip(z[:4], y[:4])) % Q
                y[4] = (-head * pow(z[4], -1, Q)) % Q
            dec, kem = self.run_scheme(z, y)
            self.assertEqual(dec == kem, dot(z, y) == 0)


if __name__ == "__main__":
    unittest.main()
