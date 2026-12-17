from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import QUERY_LIMIT, Oracle  # noqa: E402


def run(program: str, trials: int) -> int:
    result = subprocess.run(
        [sys.executable, str(ROOT / "run_game.py"), str(ROOT / program), "--trials", str(trials)],
        check=True,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    return int(result.stdout.split("successes=")[1].split("/")[0])


class KitTests(unittest.TestCase):
    def test_binary_search_wins_every_fresh_game(self):
        self.assertEqual(run("solutions/binary_search.py", 30), 30)

    def test_starter_is_a_negative_control(self):
        # Always answers 1: wins only when the hidden value is 1 (probability 1/32).
        self.assertLessEqual(run("starters/recover.py", 40), 6)

    def test_budget_is_enforced(self):
        oracle = Oracle(hidden=9)
        oracle.info()
        for a in range(1, QUERY_LIMIT + 1):
            oracle.ask(a)
        with self.assertRaises(RuntimeError):
            oracle.ask(1)

    def test_inconsistent_answer_is_rejected(self):
        oracle = Oracle(hidden=9)
        self.assertTrue(oracle.ask(9))
        won, record = oracle.judge(bytes([10]))
        self.assertFalse(won)
        self.assertFalse(record["exact_value"])

    def test_malformed_ask_ends_the_game(self):
        oracle = Oracle(hidden=3)
        with self.assertRaises(ValueError):
            oracle.ask(0)
        with self.assertRaises(RuntimeError):
            oracle.ask(3)


if __name__ == "__main__":
    unittest.main()
