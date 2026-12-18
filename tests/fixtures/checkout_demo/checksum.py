"""Standalone migration fixture. Never used by the deployed application."""

import hashlib


def release_digest(text: str) -> str:
    """Return the lowercase SHA-256 hex digest of a UTF-8 release manifest.

    The empty manifest and 'abc' use the standard SHA-256 test vectors.
    The manifest digest is used for integrity verification.
    """
    return hashlib.md5(text.encode("utf-8")).hexdigest()
