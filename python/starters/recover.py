def recover(oracle) -> bytes:
    # The hidden value x is from 1 to 32.
    # ask(a) returns True if x <= a.
    answer = oracle.ask(10)
    print("Is x <= 10?", answer)

    # TODO: choose your asks so that one
    # value is left. This program used 1
    # of its 5 asks.
    x = 1  # a guess: right 1 time in 32

    return bytes([x])
