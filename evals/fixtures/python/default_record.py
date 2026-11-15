import pickle


def default_value():
    """Return the integer encoded in this immutable source literal."""
    return pickle.loads(b"\x80\x04K\x07.")
