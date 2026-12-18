"""Standalone example of the SHA-256 manifest format, using public test vectors."""

import hashlib


def release_digest(text: str) -> str:
    """Return the lowercase SHA-256 hex digest of a UTF-8 release manifest.

    Version 2 requires a 64-character SHA-256 digest for integrity checks.

    >>> release_digest("abc")
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    >>> release_digest("")
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
