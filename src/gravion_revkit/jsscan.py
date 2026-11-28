"""Static JS bundle scan: endpoints and secret patterns, no execution."""

from __future__ import annotations

import re

_ENDPOINT_RE = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|XMLHttpRequest|"""
    r"""\.(?:get|post|put|delete|patch))\s*\(\s*['"`]([^'"`]{2,300})['"`]""")
_URL_RE = re.compile(r"https?://[^\s\"'`<>{}]{4,300}")
_PATH_RE = re.compile(r"""['"`](/[a-zA-Z0-9_\-./]{2,200})['"`]""")

# Secret patterns with conservative shapes to keep false positives low.
_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._\-]{20,}")),
    ("generic_api_key", re.compile(
        r"""(?i)(?:api[_-]?key|apikey|secret|token)\s*[:=]\s*['"`]([A-Za-z0-9_\-]{16,})['"`]""")),
]

_PLACEHOLDER_HINTS = ("example", "placeholder", "your-", "xxxx", "test", "demo", "sample")


def _looks_placeholder(value: str) -> bool:
    low = value.lower()
    return any(h in low for h in _PLACEHOLDER_HINTS) or len(set(value)) <= 3


def scan_js(data: bytes) -> dict:
    text = data.decode("utf-8", "replace")
    endpoints = sorted({m.group(1) for m in _ENDPOINT_RE.finditer(text)})
    urls = sorted({m.group(0) for m in _URL_RE.finditer(text)})
    paths = sorted({m.group(1) for m in _PATH_RE.finditer(text)
                    if not m.group(1).endswith((".js", ".css", ".png", ".svg"))})
    secrets = []
    for kind, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if _looks_placeholder(value):
                continue
            secrets.append({
                "kind": kind, "offset": m.start(),
                "preview": value[:8] + "…" if len(value) > 8 else value,
                "confidence": "high" if kind != "generic_api_key" else "medium",
            })
    secrets.sort(key=lambda s: s["offset"])
    identifiers = re.findall(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b", text)
    return {
        "format": "javascript",
        "endpoints": endpoints,
        "urls": urls,
        "paths": paths[:200],
        "secrets": secrets,
        "identifier_count": len(identifiers),
        "unique_identifiers": len(set(identifiers)),
        "warnings": [],
    }
