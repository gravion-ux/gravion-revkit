"""Bounded deobfuscation helpers. Everything here is pure data work."""

from __future__ import annotations

import base64
import binascii
import re

_B64_RE = re.compile(rb"[A-Za-z0-9+/]{12,}={0,2}")
_HEX_RE = re.compile(rb"\b[0-9a-fA-F]{16,}\b")
MAX_BLOB = 8192


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 9 <= b <= 13 or 32 <= b < 127)
    return good / len(data)


def decode_blobs(data: bytes, limit: int = 50) -> list[dict]:
    """Find and decode base64/hex blobs that decode to printable text."""
    out: list[dict] = []
    for m in _B64_RE.finditer(data):
        blob = m.group()
        if len(blob) > MAX_BLOB or len(blob) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(decoded) >= 4 and _printable_ratio(decoded) > 0.9:
            out.append({"offset": m.start(), "encoding": "base64",
                        "decoded": decoded.decode("utf-8", "replace")[:200]})
        if len(out) >= limit:
            return out
    for m in _HEX_RE.finditer(data):
        blob = m.group()
        if len(blob) > MAX_BLOB or len(blob) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(blob.decode("ascii"))
        except ValueError:
            continue
        if len(decoded) >= 4 and _printable_ratio(decoded) > 0.9:
            out.append({"offset": m.start(), "encoding": "hex",
                        "decoded": decoded.decode("utf-8", "replace")[:200]})
        if len(out) >= limit:
            break
    return out


def _english_score(data: bytes) -> float:
    """Printable ratio plus a bonus for common English letters/spaces."""
    if not data:
        return 0.0
    common = sum(1 for b in data if chr(b).lower() in "etaoinshrdlu ")
    return _printable_ratio(data) * 0.5 + (common / len(data)) * 0.5


def xor_bruteforce(blob: bytes, max_key_len: int = 8) -> list[dict]:
    """Try single-byte and short repeating XOR keys on a bounded blob.

    Returns candidates whose output is mostly printable, best first.
    """
    if not blob or len(blob) > MAX_BLOB:
        return []
    candidates = []
    for key_len in range(1, max_key_len + 1):
        if key_len == 1:
            keys = [bytes([k]) for k in range(256)]
        else:
            # Derive key bytes from assumed plaintext space frequency per column.
            key = bytearray()
            for col in range(key_len):
                column = blob[col::key_len]
                best = max(range(256), key=lambda k: sum(
                    1 for b in column if 32 <= (b ^ k) < 127))
                key.append(best)
            keys = [bytes(key)]
        for key in keys:
            decoded = bytes(b ^ key[i % len(key)] for i, b in enumerate(blob))
            ratio = _printable_ratio(decoded)
            if ratio > 0.9:
                candidates.append({
                    "key_hex": key.hex(), "printable_ratio": round(ratio, 3),
                    "score": round(_english_score(decoded), 3),
                    "decoded_preview": decoded.decode("utf-8", "replace")[:120],
                })
    candidates.sort(key=lambda c: -c["score"])
    return candidates[:5]


def string_array_hints(data: bytes) -> list[dict]:
    """Flag likely JS string-array obfuscation (long arrays of short strings)."""
    text = data.decode("utf-8", "replace")
    hints = []
    for m in re.finditer(r"\[(?:\s*['\"][^'\"]{1,40}['\"]\s*,){8,}", text):
        count = m.group(0).count(",") + 1
        hints.append({"offset": m.start(), "kind": "string_array",
                      "approx_entries": count})
    return hints[:20]
