"""HAR capture inventory: endpoints, methods, hosts, status codes."""

from __future__ import annotations

import json
from collections import Counter
from urllib.parse import urlparse


def parse_har(data: bytes) -> dict:
    result: dict = {"format": "har", "endpoints": [], "hosts": [],
                    "methods": {}, "statuses": {}, "warnings": []}
    try:
        doc = json.loads(data.decode("utf-8", "replace"))
        entries = doc.get("log", {}).get("entries", [])
    except (json.JSONDecodeError, AttributeError):
        result["warnings"].append("HAR JSON not readable")
        return result
    endpoints = set()
    hosts = set()
    methods: Counter = Counter()
    statuses: Counter = Counter()
    for entry in entries[:10000]:
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = req.get("url", "")
        method = req.get("method", "")
        if url:
            parsed = urlparse(url)
            hosts.add(parsed.netloc)
            endpoints.add(f"{method} {parsed.scheme}://{parsed.netloc}{parsed.path}")
        if method:
            methods[method] += 1
        if resp.get("status") is not None:
            statuses[str(resp["status"])] += 1
    result["endpoints"] = sorted(endpoints)
    result["hosts"] = sorted(h for h in hosts if h)
    result["methods"] = dict(sorted(methods.items()))
    result["statuses"] = dict(sorted(statuses.items()))
    result["entry_count"] = len(entries)
    return result


def parse_pcap(data: bytes) -> dict:
    """Header-level PCAP summary (full dissection belongs to adapters)."""
    result: dict = {"format": "pcap", "warnings": []}
    if len(data) < 24:
        result["warnings"].append("PCAP header truncated")
        return result
    magic = data[:4]
    result["pcapng"] = magic == b"\x0a\x0d\x0d\x0a"
    if not result["pcapng"]:
        little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        result["endianness"] = "little" if little else "big"
        result["nanosecond_timestamps"] = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    return result
