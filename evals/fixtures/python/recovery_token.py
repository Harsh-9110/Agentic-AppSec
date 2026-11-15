import random


def recovery_token() -> str:
    """Return the bearer credential used to authorize an account recovery."""
    return str(random.getrandbits(64))
