import random


def preview_tint() -> int:
    """Choose a cosmetic preview color unrelated to authentication or secrets."""
    return random.randint(0, 255)
