"""Hashing and Shannon entropy helpers."""

from __future__ import annotations

import hashlib
import math
from collections import Counter


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0-8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def entropy_label(value: float) -> str:
    if value >= 7.2:
        return "very high (likely packed/encrypted)"
    if value >= 6.5:
        return "high"
    if value >= 4.5:
        return "moderate"
    return "low"
