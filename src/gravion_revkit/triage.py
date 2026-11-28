"""Triage orchestration: one deterministic case file per sample."""

from __future__ import annotations

import os

from . import __version__
from .adapters import detect_adapters, recommended_next
from .apk import parse_apk, parse_jar
from .deobfuscate import decode_blobs, string_array_hints
from .detect import detect_format
from .dex import parse_dex
from .elf import parse_elf
from .entropy import entropy, entropy_label, hashes
from .har import parse_har, parse_pcap
from .jsscan import scan_js
from .macho import parse_macho
from .pe import parse_pe
from .strings import extract_iocs, extract_strings

MAX_SAMPLE_BYTES = 256 * 1024 * 1024


def _findings(fmt: str, analysis: dict, ent: float, iocs: dict) -> list[dict]:
    findings = []
    if ent >= 7.2:
        findings.append({
            "severity": "medium", "confidence": "high",
            "title": "Very high overall entropy",
            "detail": f"entropy {ent:.2f} suggests packing or encryption",
        })
    for hint in analysis.get("packer_hints", []):
        findings.append({"severity": "medium", "confidence": "medium",
                         "title": "Packer fingerprint", "detail": hint})
    for secret in analysis.get("secrets", []):
        findings.append({
            "severity": "high", "confidence": secret["confidence"],
            "title": f"Possible {secret['kind']} in source",
            "detail": f"offset {secret['offset']}, preview {secret['preview']}",
        })
    perms = analysis.get("permissions", [])
    risky = [p for p in perms if p.endswith((
        "READ_SMS", "SEND_SMS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION",
        "READ_CONTACTS", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"))]
    if risky:
        findings.append({
            "severity": "medium", "confidence": "high",
            "title": "Sensitive Android permissions",
            "detail": ", ".join(risky),
        })
    if iocs["urls"]:
        findings.append({
            "severity": "info", "confidence": "high",
            "title": "Network indicators present",
            "detail": f"{len(iocs['urls'])} URL(s), {len(iocs['ips'])} IP(s), "
                      f"{len(iocs['domains'])} domain(s) extracted",
        })
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    return findings


def triage_bytes(data: bytes, filename: str = "") -> dict:
    fmt = detect_format(data, filename)
    ent = entropy(data)
    strings = extract_strings(data)
    iocs = extract_iocs(strings)

    if fmt == "pe":
        analysis = parse_pe(data)
    elif fmt == "elf":
        analysis = parse_elf(data)
    elif fmt == "macho":
        analysis = parse_macho(data)
    elif fmt == "dex":
        analysis = parse_dex(data)
    elif fmt in ("apk", "aab", "zip"):
        analysis = parse_apk(data, fmt)
    elif fmt == "jar":
        analysis = parse_jar(data)
    elif fmt == "javascript":
        analysis = scan_js(data)
    elif fmt == "har":
        analysis = parse_har(data)
    elif fmt == "pcap":
        analysis = parse_pcap(data)
    else:
        analysis = {"format": fmt, "warnings": []}

    adapters = detect_adapters()
    return {
        "tool": "gravion-revkit",
        "tool_version": __version__,
        "file": filename,
        "size": len(data),
        "format": fmt,
        "hashes": hashes(data),
        "entropy": round(ent, 3),
        "entropy_label": entropy_label(ent),
        "analysis": analysis,
        "strings": strings,
        "iocs": iocs,
        "decoded_blobs": decode_blobs(data),
        "string_array_hints": string_array_hints(data) if fmt == "javascript" else [],
        "findings": _findings(fmt, analysis, ent, iocs),
        "adapters": adapters,
        "recommended_next": recommended_next(fmt, adapters),
        "safety": {
            "executed_sample": False,
            "network_calls": False,
            "read_only": True,
        },
    }


def triage_file(path: str) -> dict:
    size = os.path.getsize(path)
    if size > MAX_SAMPLE_BYTES:
        raise ValueError(f"sample exceeds {MAX_SAMPLE_BYTES} byte limit")
    with open(path, "rb") as fh:
        data = fh.read()
    return triage_bytes(data, os.path.basename(path))
