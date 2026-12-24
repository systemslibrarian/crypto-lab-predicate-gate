"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them from the python folder with:  python3 -m unittest discover -s tests
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import EXERCISES, Game, GameError, create_game, judge  # noqa: E402

WORDS = json.loads((ROOT / "fixtures" / "messages.json").read_text(encoding="utf-8"))
CASES = json.loads((ROOT / "fixtures" / "decisions.json").read_text(encoding="utf-8"))["cases"]
SOLUTION = (ROOT / "solutions" / "binary_search.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
ERRORS = WORDS["errors"]
DETAILS = WORDS["details"]


def program(body):
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def count_wins(source):
    """Play the program once against each of the 32 hidden values."""
    with run_game.Runner(source) as runner:
        return sum(runner.play(create_game(hidden=x)).won for x in range(1, 33))


def literal(value):
    """The Python source text of a fixture value."""
    return repr(run_game.decode(value))


def case_program(case):
    """The fixture case as a student program. It checks the answers itself."""
    lines = ["seen = []"]
    for method, argument in case["calls"]:
        text = "" if argument == [] else literal(argument)
        if isinstance(argument, list) and argument:
            text = ", ".join(literal(item) for item in argument)
        lines.append(f"seen.append(oracle.{method}({text}))" if method == "ask" else f"oracle.{method}({text})")
    lines.append(f"assert seen == {case['answers']!r}, seen")
    lines.append(f"return {literal(case.get('returns', {'__bytes__': '01'}))}")
    return program("\n".join(lines))


class Contract(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(EXERCISES, ("predicate-gate-threshold-recovery",))
        self.assertEqual((oracle.VALUES, oracle.QUERY_LIMIT, oracle.INFO_LIMIT), (32, 5, 1))
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        self.assertEqual(run_game.METHODS, ("info", "ask"))

    def test_info_is_the_public_rules_only(self):
        info = create_game(hidden=5).info()
        self.assertEqual(info, WORDS["info"])
        self.assertEqual(sorted(info), ["query_limit", "question", "result_encoding", "values_max", "values_min"])

    def test_every_answer_is_the_comparison(self):
        for hidden in range(1, 33):
            for a in range(1, 33):
                self.assertIs(create_game(hidden=hidden).ask(a), hidden <= a)

    def test_fresh_value_for_every_game(self):
        values = {create_game()._hidden for _ in range(2_000)}
        # One of the 32 values is missing with probability below 32 * (31/32)^2000 < 10^-26.
        self.assertEqual(values, set(range(1, 33)))

    def test_hidden_value_is_checked(self):
        for bad in (0, 33, True, 3.0, "3"):
            with self.assertRaises(ValueError):
                Game(bad)


class SharedDecisions(unittest.TestCase):
    """fixtures/decisions.json: the page's unit tests play the same cases."""

    def expected_error(self, case):
        return ERRORS[case["error"]].replace("{count}", str(case.get("count")))

    def test_on_the_game(self):
        for case in CASES:
            with self.subTest(case["name"]):
                game = create_game(hidden=case["hidden"])
                seen = []
                try:
                    for method, argument in case["calls"]:
                        result = getattr(game, method)(run_game.decode(argument))
                        if method == "ask":
                            seen.append(result)
                    outcome = game.finish(run_game.decode(case["returns"]))
                except GameError as error:
                    self.assertEqual(str(error), self.expected_error(case))
                    with self.assertRaises(GameError) as ended:
                        game.ask(16)
                    self.assertEqual(str(ended.exception), ERRORS["shared_ended"])
                else:
                    self.assertNotIn("error", case)
                    self.assertEqual(outcome.won, case["won"])
                    self.assertEqual(outcome.title, WORDS["titles"]["won" if case["won"] else "lost"])
                    self.assertEqual(outcome.detail, DETAILS[case["detail"]].replace("{used}", str(case.get("used"))))
                    self.assertEqual(outcome.record["tokens_used"], len(case["answers"]))
                self.assertEqual(seen, case["answers"])

    def test_through_the_separate_process(self):
        for case in CASES:
            with self.subTest(case["name"]):
                game = create_game(hidden=case["hidden"])
                if "error" in case:
                    self.assertEqual(stopped(case_program(case), game), self.expected_error(case))
                else:
                    outcome = play(case_program(case), game)
                    self.assertEqual((outcome.won, outcome.detail), (case["won"], DETAILS[case["detail"]].replace("{used}", str(case.get("used")))))


class WinRule(unittest.TestCase):
    def test_solution_wins_for_every_hidden_value_with_five_asks(self):
        with run_game.Runner(SOLUTION) as runner:
            for x in range(1, 33):
                outcome = runner.play(create_game(hidden=x))
                self.assertTrue(outcome.won, x)
                self.assertEqual(outcome.record["tokens_used"], 5)

    def test_weaker_programs_win_as_often_as_the_text_says(self):
        # The starter always returns 1: one value in 32.
        self.assertEqual(count_wins(STARTER), 1)
        # Halving with only four asks leaves two values, and one of them wins: 16 in 32.
        four = program("lo, hi = 1, 32\nfor _ in range(4):\n    mid = (lo + hi) // 2\n    if oracle.ask(mid):\n        hi = mid\n    else:\n        lo = mid + 1\nreturn bytes([lo])")
        self.assertEqual(count_wins(four), 16)
        # Five questions fixed in advance leave six groups of values: 6 in 32.
        fixed = program("lo = 1\nfor a in (5, 10, 16, 21, 26):\n    if not oracle.ask(a):\n        lo = a + 1\nreturn bytes([lo])")
        self.assertEqual(count_wins(fixed), 6)

    def test_each_condition_on_its_own(self):
        issued = [(16, True), (8, False)]
        self.assertTrue(judge(12, 12, issued).won)
        out_of_range = judge(33, 33, [])
        self.assertEqual((out_of_range.won, out_of_range.record["value_in_range"], out_of_range.record["exact_value"]), (False, False, True))
        wrong = judge(11, 12, issued)
        self.assertEqual((wrong.won, wrong.record["exact_value"], wrong.record["consistent_with_answers"]), (False, False, True))
        # Only possible with a made-up record: the right value against a false answer.
        inconsistent = judge(12, 12, [(16, False)])
        self.assertEqual((inconsistent.won, inconsistent.record["exact_value"], inconsistent.record["consistent_with_answers"]), (False, True, False))

    def test_record(self):
        game = create_game(hidden=9)
        game.ask(9)
        self.assertEqual(game.finish(bytes([10])).record, {
            "values": 32, "tokens_used": 1, "token_limit": 5, "value_in_range": True,
            "exact_value": False, "consistent_with_answers": False,
        })

    def test_byte_like_answers_are_judged_by_their_content(self):
        class Sneaky(bytes):
            def __getitem__(self, index):
                return 9

        for answer in (bytearray([9]), memoryview(bytes([9])), bytes([9])):
            self.assertTrue(create_game(hidden=9).finish(answer).won)
        self.assertFalse(create_game(hidden=9).finish(Sneaky(bytes([8]))).won)


class Isolation(unittest.TestCase):
    """The program runs in its own process and sees only info and ask."""

    def test_program_sees_only_info_and_ask(self):
        self.assertIn("The oracle has no method '_hidden'", stopped(program("return bytes([oracle._hidden])"), create_game(hidden=7)))
        self.assertIn("no attribute '__self__'", stopped(program("return bytes([oracle.ask.__self__._hidden])"), create_game(hidden=7)))
        self.assertIn("The oracle is read-only.", stopped(program("oracle._counted = 0\nreturn bytes([7])"), create_game(hidden=7)))
        self.assertTrue(play(program("assert dir(oracle) == ['ask', 'info'], dir(oracle)\nreturn bytes([7])"), create_game(hidden=7)).won)

    def test_game_is_not_in_the_program_process(self):
        source = program(
            "import gc, sys\n"
            "games = [o for o in gc.get_objects() if type(o).__name__ in ('Game', 'Runner')\n"
            "         or (isinstance(o, dict) and isinstance(o.get('_hidden'), int))]\n"
            "f = sys._getframe()\n"
            "while f:\n"
            "    games += [v for v in f.f_locals.values() if type(v).__name__ == 'Game']\n"
            "    f = f.f_back\n"
            "return bytes([32 if games else 1])"
        )
        self.assertTrue(play(source, create_game(hidden=1)).won)
        # The same search finds a game made in its own process: it would see one if it were there.
        scope = {}
        exec(source, scope)
        local = create_game(hidden=1)
        self.assertEqual(scope["recover"](None), bytes([32]))
        del local

    def test_changing_the_random_source_changes_nothing(self):
        source = "import os, random, secrets\nsecrets.randbelow = lambda n: 0\nos.urandom = bytes\nrandom.seed(0)\n" + program("return bytes([1])")
        with run_game.Runner(source) as runner:
            wins = sum(runner.play(create_game()).won for _ in range(40))
        # A fixed guess wins 40 games of 40 only with probability 32^-40.
        self.assertLess(wins, 40)

    def test_first_broken_rule_ends_the_batch_even_when_caught(self):
        search = "lo, hi = 1, 32\nwhile lo < hi:\n    mid = (lo + hi) // 2\n    if oracle.ask(mid):\n        hi = mid\n    else:\n        lo = mid + 1\n"
        sixth = program(search + "try:\n    oracle.ask(1)\nexcept Exception:\n    pass\nreturn bytes([lo])")
        self.assertEqual(stopped(sixth, create_game()), ERRORS["shared_over_budget"].replace("{count}", "6"))
        # An error raised in the program's own process (a number too large to send) counts too.
        too_large = program("try:\n    oracle.ask(2**60)\nexcept Exception:\n    pass\n" + search + "return bytes([lo])")
        self.assertIn("too large to send", stopped(too_large, create_game()))


class Runner(unittest.TestCase):
    """The rest of the page's behaviour: helpers, async programs, errors, the time limit, the command."""

    def test_helpers_are_in_scope(self):
        self.assertTrue(play(program("return xor(fill(1, 5), hex('02'))"), create_game(hidden=7)).won)

    def test_missing_result_and_entry_point(self):
        self.assertIn("without returning anything", stopped(program("oracle.ask(1)"), create_game()))
        self.assertIn("def recover(oracle)", stopped("x = 1\n", create_game()))
        self.assertIn("Line 2: ZeroDivisionError", stopped(program("return bytes([1 // 0])"), create_game()))
        self.assertIn("Numbers sent to the lab must be finite.", stopped(program("oracle.ask(float('nan'))\nreturn bytes([1])"), create_game()))

    def test_async_program_must_await(self):
        source = "async def recover(oracle) -> bytes:\n    return bytes([7 if await oracle.ask(7) else 8])\n"
        self.assertTrue(play(source, create_game(hidden=7)).won)
        lazy = "async def recover(oracle) -> bytes:\n    oracle.ask(7)\n    return bytes([7])\n"
        self.assertIn("Await every oracle call", stopped(lazy, create_game(hidden=7)))

    def test_time_limit(self):
        self.assertIn("took longer than 0.5 seconds", stopped(program("import time\ntime.sleep(3)\nreturn bytes([1])"), create_game(), 0.5))

    def test_run_game_as_a_command(self):
        def run(*arguments):
            return subprocess.run([sys.executable, str(ROOT / "run_game.py"), *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = run("solutions/binary_search.py", "--trials", "30")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("30/30 wins", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return bytes([oracle._hidden])"), encoding="utf-8")
            failed = run(str(cheat), "--trials", "5")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("The oracle has no method '_hidden'", failed.stdout)
        self.assertIn("0 games were completed", failed.stdout)


if __name__ == "__main__":
    unittest.main()
