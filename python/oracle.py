"""The threshold-recovery game of the Predicate Gate Challenge, for your own computer.

The game hides a value x from 1 to 32. Your program may ask at most five
questions "is x <= a?" and must return x.

On the page, x is really encrypted: every ask issues a real Wee 2017 key for
the question over BLS12-381 and tries it on the ciphertext. Python's standard
library has no pairings, so this kit compares x with a directly. It is not an
encryption scheme. A program sees the same here as on the page, because all it
ever gets there is the answer, True or False. The rules, limits, checks and
words are the page's; the words are in fixtures/messages.json, which the page
reads too.

This file is for this classroom game only.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

WORDS = json.loads((Path(__file__).resolve().parent / "fixtures" / "messages.json").read_text(encoding="utf-8"))
EXERCISES = (WORDS["exercise"],)
VALUES = WORDS["info"]["values_max"]          # x is from 1 to VALUES
QUERY_LIMIT = WORDS["info"]["query_limit"]    # calls to ask
INFO_LIMIT = WORDS["info_limit"]              # calls to info
ERRORS = WORDS["errors"]
DETAILS = WORDS["details"]


class GameError(Exception):
    """A broken rule. The game ends as an error: never a win, never a loss."""


@dataclass
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict = field(default_factory=dict)


def _no_argument(argument: object) -> bool:
    """info() arrives as [] and info(None) as None, as on the page."""
    return argument is None or (type(argument) in (list, tuple) and len(argument) == 0)


def _threshold(argument: object) -> int:
    """The page accepts a JavaScript number that is a whole number (so 16.0 too, but not True)."""
    if type(argument) not in (int, float) or argument != argument or argument in (float("inf"), float("-inf")):
        raise GameError(ERRORS["ask_type"])
    if argument != int(argument):
        raise GameError(ERRORS["ask_type"])
    if not 1 <= argument <= VALUES:
        raise GameError(ERRORS["ask_range"])
    return int(argument)


class Game:
    """One fresh game. The hidden value is drawn with the `secrets` module."""

    def __init__(self, hidden: int | None = None) -> None:
        value = secrets.randbelow(VALUES) + 1 if hidden is None else hidden
        if type(value) is not int or not 1 <= value <= VALUES:
            raise ValueError(f"the hidden value must be a whole number from 1 to {VALUES}")
        self._hidden = value
        self._issued: list[tuple[int, bool]] = []
        self._counted = 0
        self._uncounted = 0
        self._closed = False
        self._failed = False

    def _check_open(self) -> None:
        if self._closed or self._failed:
            raise GameError(ERRORS["shared_ended"])

    def info(self, argument: object = None) -> dict:
        """The public rules of the game, as a dict. Free, but at most once per game."""
        self._check_open()
        try:
            self._uncounted += 1
            if self._uncounted > INFO_LIMIT:
                raise GameError(ERRORS["shared_info_limit"])
            if not _no_argument(argument):
                raise GameError(ERRORS["info_argument"])
            return dict(WORDS["info"])
        except Exception:
            self._failed = True
            raise

    def ask(self, argument: object = None) -> bool:
        """Is x <= a? The call is counted before its argument is checked, as on the page."""
        self._check_open()
        try:
            self._counted += 1
            if self._counted > QUERY_LIMIT:
                raise GameError(ERRORS["shared_over_budget"].replace("{count}", str(self._counted)))
            threshold = _threshold(argument)
            answer = self._hidden <= threshold
            self._issued.append((threshold, answer))
            return answer
        except Exception:
            self._failed = True
            raise

    def finish(self, answer: object) -> Outcome:
        """Judge the program's answer. A wrong type or length ends the game as an error."""
        self._check_open()
        try:
            if not isinstance(answer, (bytes, bytearray, memoryview)):
                raise GameError(ERRORS["answer_type"])
            answer = bytes(memoryview(answer))
            if len(answer) != 1:
                raise GameError(ERRORS["answer_length"].replace("{count}", str(len(answer))))
        except Exception:
            self._failed = True
            raise
        self._closed = True
        return judge(answer[0], self._hidden, self._issued)


def judge(value: int, hidden: int, issued: list[tuple[int, bool]]) -> Outcome:
    """The page's three conditions, explained in the page's order."""
    in_range = 1 <= value <= VALUES
    exact = value == hidden
    consistent = all((value <= threshold) == answer for threshold, answer in issued)
    won = in_range and exact and consistent
    if won:
        detail = DETAILS["won"].replace("{used}", str(len(issued)))
    elif not in_range:
        detail = DETAILS["range"]
    elif not consistent:
        detail = DETAILS["contradiction"]
    else:
        detail = DETAILS["unfinished"]
    return Outcome(
        won=won,
        title=WORDS["titles"]["won" if won else "lost"],
        detail=detail,
        record={
            "values": VALUES,
            "tokens_used": len(issued),
            "token_limit": QUERY_LIMIT,
            "value_in_range": in_range,
            "exact_value": exact,
            "consistent_with_answers": consistent,
        },
    )


def create_game(exercise: str = EXERCISES[0], hidden: int | None = None) -> Game:
    """A fresh game. Tests may fix the hidden value."""
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return Game(hidden)
