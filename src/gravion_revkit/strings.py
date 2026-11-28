"""String extraction with evidence offsets."""

from __future__ import annotations

import re

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(data: bytes, min_len: int = 4, limit: int = 500) -> list[dict]:
    """Extract ASCII and UTF-16LE strings with byte offsets.

    Results are deterministically ordered by offset so reports are
    reproducible across runs.
    """
    found: list[dict] = []
    for m in _ASCII_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) >= min_len:
            found.append({"offset": m.start(), "encoding": "ascii", "value": s})
    for m in _UTF16_RE.finditer(data):
        s = m.group().decode("utf-16-le", "replace")
        if len(s) >= min_len:
            found.append({"offset": m.start(), "encoding": "utf-16le", "value": s})
    found.sort(key=lambda item: (item["offset"], item["encoding"]))
    return found[:limit]


_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b[a-z0-9][a-z0-9-]{1,62}(?:\.[a-z0-9][a-z0-9-]{1,62})+\b")


def extract_iocs(strings: list[dict]) -> dict:
    urls, ips, domains = set(), set(), set()
    for item in strings:
        value = item["value"]
        urls.update(_URL_RE.findall(value))
        for ip in _IP_RE.findall(value):
            if all(0 <= int(part) <= 255 for part in ip.split(".")):
                ips.add(ip)
        for dom in _DOMAIN_RE.findall(value.lower()):
            if not dom.endswith((".dll", ".exe", ".so", ".dylib", ".class", ".jar")):
                domains.add(dom)
    return {
        "urls": sorted(urls),
        "ips": sorted(ips),
        "domains": sorted(domains),
    }
