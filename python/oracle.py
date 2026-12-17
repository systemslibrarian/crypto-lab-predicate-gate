"""Standard-library model of the Predicate Gate Challenge contract.

The browser is the cryptographic implementation: every ask(a) there issues a
real Wee 2017 comparison key over BLS12-381 and decapsulates the trial's
ciphertext with it. This downloadable model keeps the same public interface,
budget, validation and checker so you can develop without a browser. It
answers from the hidden value directly and is not an encryption scheme.
"""

from __future__ import annotations

import secrets

VALUES = 32
QUERY_LIMIT = 5  # ceil(log2 32)
INFO_LIMIT = 1


class Oracle:
    """One fresh game. Construct a new instance for every trial."""

    def __init__(self, hidden: int | None = None) -> None:
        value = secrets.randbelow(VALUES) + 1 if hidden is None else hidden
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= VALUES:
            raise ValueError("challenge value is outside 1..32")
        self._hidden = value
        self._info_calls = 0
        self._asks = 0
        self._ended = False
        self.issued: list[tuple[int, bool]] = []

    def _ensure_live(self) -> None:
        if self._ended:
            raise RuntimeError("This game has ended after an oracle error")

    def info(self) -> dict[str, int | str]:
        self._ensure_live()
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            self._ended = True
            raise RuntimeError("This game allows info exactly once")
        return {
            "values_min": 1,
            "values_max": VALUES,
            "query_limit": QUERY_LIMIT,
            "question": "ask(a) returns True exactly when the hidden value x satisfies x <= a",
            "result_encoding": "one byte holding the recovered value",
        }

    def ask(self, a: object) -> bool:
        self._ensure_live()
        # Charged before validation, exactly as in the browser game kit.
        self._asks += 1
        if self._asks > QUERY_LIMIT:
            self._ended = True
            raise RuntimeError(f"Over budget: this game allows {QUERY_LIMIT} asks")
        if isinstance(a, bool) or not isinstance(a, int):
            self._ended = True
            raise TypeError("oracle.ask(a) needs an integer threshold a")
        if not 1 <= a <= VALUES:
            self._ended = True
            raise ValueError(f"oracle.ask(a): a must be from 1 through {VALUES}")
        answer = self._hidden <= a
        self.issued.append((a, answer))
        return answer

    def judge(self, result: bytes) -> tuple[bool, dict[str, int | bool]]:
        if not isinstance(result, bytes) or len(result) != 1:
            raise TypeError("recover must return exactly one byte")
        value = result[0]
        in_range = 1 <= value <= VALUES
        exact = value == self._hidden
        consistent = all((value <= a) == answer for a, answer in self.issued)
        return in_range and exact and consistent, {
            "values": VALUES,
            "tokens_used": len(self.issued),
            "token_limit": QUERY_LIMIT,
            "value_in_range": in_range,
            "exact_value": exact,
            "consistent_with_answers": consistent,
        }
