# Predicate Gate threshold-recovery kit

Implement `recover(oracle) -> bytes`. Call `oracle.info()` once, ask at most
five comparison questions `oracle.ask(a)` (each answers whether the hidden
value `x` satisfies `x <= a`), and return the hidden value as one byte.

In the browser, every `ask(a)` issues a real Wee 2017 comparison key over
BLS12-381 and decapsulates a fresh ciphertext with it. This downloadable,
standard-library model mirrors the interface, budget, validation and checker;
it answers from the hidden value and is not an encryption scheme.

```sh
python3 run_game.py starters/recover.py --trials 10
python3 run_game.py solutions/binary_search.py --trials 10
python3 -m unittest discover -s tests
```

`tests/test_model.py` independently checks the browser's pinned fixtures
(`fixtures/encodings.json`): it re-derives every expected match from the
predicate's definition, recomputes each inner product modulo the BLS12-381
group order, and runs an exponent-level model of Wee 2017 §5.1.
