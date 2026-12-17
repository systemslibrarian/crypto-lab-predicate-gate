def recover(oracle) -> bytes:
    public = oracle.info()
    lo, hi = public["values_min"], public["values_max"]
    while lo < hi:
        mid = (lo + hi) // 2
        if oracle.ask(mid):
            hi = mid
        else:
            lo = mid + 1
    return bytes([lo])
