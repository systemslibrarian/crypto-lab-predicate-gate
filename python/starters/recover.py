def recover(oracle) -> bytes:
    public = oracle.info()
    return bytes([public["values_min"]])
