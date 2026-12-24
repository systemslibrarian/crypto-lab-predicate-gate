def recover(oracle) -> bytes:
    # Every value from lo to hi is
    # still possible.
    public = oracle.info()
    lo, hi = public["values_min"], public["values_max"]
    while lo < hi:
        # Ask at the middle, so either
        # answer removes half of them.
        mid = (lo + hi) // 2
        if oracle.ask(mid):
            hi = mid      # x <= mid
        else:
            lo = mid + 1  # x > mid
    return bytes([lo])
