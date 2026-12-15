"""Deterministic lexical feature hashing, not a learned semantic encoder.

This offline baseline needs no network/model downloads. Changing any tokenization,
dimension or weighting rule requires a new encoder version and rebuilt index.
"""

import hashlib
import math
import re
from collections import Counter

DIMENSIONS = 512
ENCODER_ID = "sha256-signed-unigram-bigram-l2-v1-512"
_TOKEN = re.compile(r"cwe-\d+|[a-z][a-z0-9_]{1,49}", re.ASCII)
MAX_INPUT_CHARS = 32000


def embed_text(text: str) -> list[float]:
    if not isinstance(text, str) or len(text) > MAX_INPUT_CHARS:
        raise ValueError("embedding input exceeds the bounded text limit")
    tokens = _TOKEN.findall(text.lower())[:4000]
    features = [f"u:{token}" for token in tokens]
    features.extend(f"b:{left} {right}" for left, right in zip(tokens, tokens[1:], strict=False))
    vector = [0.0] * DIMENSIONS
    for feature, count in Counter(features).items():
        digest = hashlib.sha256(feature.encode("utf-8")).digest()
        bucket = int.from_bytes(digest[:4], "big") % DIMENSIONS
        sign = 1 if digest[4] & 1 else -1
        vector[bucket] += sign * (1 + math.log(count))
    norm = math.sqrt(sum(value * value for value in vector))
    if norm:
        vector = [value / norm for value in vector]
    return vector


def cosine(left: list[float], right: list[float]) -> float:
    if len(left) != DIMENSIONS or len(right) != DIMENSIONS:
        raise ValueError("incompatible vector dimensions")
    return max(-1.0, min(1.0, sum(a * b for a, b in zip(left, right, strict=False))))

