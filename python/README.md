# Predicate Gate Challenge: the Python kit

The same game as the Challenge on the Predicate Gate page, on your own computer.
You need Python 3.10 or newer and nothing else.

## Start here

```sh
python3 run_game.py starters/recover.py                     # the starter: one ask, then a guess
python3 run_game.py solutions/binary_search.py --trials 20  # the worked attack
python3 -m unittest discover -s tests                       # the kit's own tests
```

Run these commands in this folder. Write your program in a new file, for example
`my_attack.py`, and run `python3 run_game.py my_attack.py`.

## The game

There is a hidden value x, a whole number from 1 to 32. You may ask at most five
questions of the form "is x <= a?". Find x.

- Write `def recover(oracle) -> bytes:`.
- `oracle.ask(a)` takes a whole number a from 1 to 32 and returns `True` if x <= a,
  or `False` if x > a.
- `oracle.info()` is optional and free, once per game. It returns the rules as a dict.
- Return one byte that holds x, for example `bytes([7])` if x is 7.

## How a game is won

You win when the byte you return is x. The checker also compares your byte with
every answer you got; the right value always fits them. Every game has a new x,
drawn with Python's `secrets` module, and each value is equally likely. A program
that ignores the answers wins with probability 1/32.

These end the game and the whole batch as an error, never as a win or a loss,
even when your program catches the error:

- a sixth call to `ask` (every call counts, also one with a wrong argument);
- `ask` with anything other than a whole number from 1 to 32 (`True` is refused);
- `info` with an argument, or a second call to `info`;
- an answer that is not bytes (a bytearray is fine), or not exactly 1 byte long;
- a game that takes longer than 4 seconds, or a program that raises an error.

Before you run, predict: how many different results can five yes/no answers have?
Is that enough to tell 32 values apart? What would happen with only four answers?

## What is in the kit

- `starters/recover.py`: the page's starter. It makes one ask, prints the answer
  and guesses. Start from it.
- `solutions/binary_search.py`: the page's worked attack. Try the Challenge
  yourself before you open it.
- `run_game.py`: plays fresh games and counts the wins. As on the page, your
  program runs in a separate Python process. It gets an `oracle` with `info` and
  `ask` and nothing else; the hidden value stays in the `run_game.py` process.
- `oracle.py`: the game itself. On the page, x is really encrypted: every `ask(a)`
  makes a real Wee 2017 key for the question over BLS12-381 and tries it on the
  ciphertext. Python's standard library has no pairings, so this kit compares x
  with a directly and is not an encryption scheme. Your program sees the same in
  both places: `True` or `False`.
- `labkit/helpers.py`: the helpers that the page gives every program
  (`hex`, `xor`, `blocks`, `concat`, `equal`, `complement`, `fill`).
- `fixtures/messages.json`: the words of every result and refusal. The page reads
  them from this file too.
- `fixtures/decisions.json`: 30 short games with their expected results. The
  page's tests play them with real encryption, and the kit's tests play them here.
- `fixtures/encodings.json` and `tests/test_model.py`: an independent check of the
  page's encryption code. The test works out every expected match from the
  question's definition, recomputes each inner product modulo the BLS12-381 group
  order, and runs the scheme of Wee 2017 §5.1 on its exponents.
- `tests/test_kit.py`: the kit's tests.
