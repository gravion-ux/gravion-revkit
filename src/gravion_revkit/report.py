"""Report rendering: JSON is canonical; Markdown is the human view."""

from __future__ import annotations

import html
import json


def to_json(case: dict) -> str:
    return json.dumps(case, indent=2, sort_keys=True) + "\n"


def to_markdown(case: dict) -> str:
    lines = [
        f"# RevKit triage — {case['file'] or 'sample'}",
        "",
        f"- Format: `{case['format']}`",
        f"- Size: {case['size']} bytes",
        f"- SHA-256: `{case['hashes']['sha256']}`",
        f"- Entropy: {case['entropy']} ({case['entropy_label']})",
        f"- Tool: gravion-revkit {case['tool_version']} (read-only, sample not executed)",
        "",
        "## Findings",
        "",
    ]
    if case["findings"]:
        lines.append("| Severity | Confidence | Finding | Detail |")
        lines.append("|---|---|---|---|")
        for f in case["findings"]:
            lines.append(f"| {f['severity']} | {f['confidence']} | {f['title']} | {f['detail']} |")
    else:
        lines.append("No ranked findings. Absence of findings is not proof of safety.")
    lines += ["", "## Indicators", ""]
    iocs = case["iocs"]
    for kind in ("urls", "ips", "domains"):
        values = iocs[kind]
        lines.append(f"- {kind}: {len(values)}")
        for v in values[:20]:
            lines.append(f"  - `{v}`")
    analysis = case["analysis"]
    if analysis.get("sections"):
        lines += ["", "## Sections", "", "| Name | Size | Entropy |", "|---|---|---|"]
        for s in analysis["sections"]:
            size = s.get("raw_size", s.get("size", ""))
            lines.append(f"| {s['name']} | {size} | {s['entropy']} |")
    if analysis.get("imports"):
        lines += ["", "## Imports", ""] + [f"- `{i}`" for i in analysis["imports"][:50]]
    if analysis.get("permissions"):
        lines += ["", "## Permissions", ""] + [f"- `{p}`" for p in analysis["permissions"]]
    if analysis.get("endpoints"):
        lines += ["", "## Endpoints", ""] + [f"- `{e}`" for e in analysis["endpoints"][:50]]
    if case["decoded_blobs"]:
        lines += ["", "## Decoded blobs", ""]
        for b in case["decoded_blobs"][:20]:
            lines.append(f"- offset {b['offset']} ({b['encoding']}): `{b['decoded'][:80]}`")
    if case["recommended_next"]:
        lines += ["", "## Recommended next steps", ""]
        lines += [f"- {r}" for r in case["recommended_next"]]
    lines += ["", "## Strings (first 50, with offsets)", ""]
    for s in case["strings"][:50]:
        lines.append(f"- `0x{s['offset']:x}` ({s['encoding']}): {s['value'][:120]}")
    lines.append("")
    return "\n".join(lines)


def to_html(case: dict) -> str:
    md = to_markdown(case)
    body = html.escape(md)
    return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
            f"<title>RevKit triage — {html.escape(case['file'] or 'sample')}</title>"
            "</head><body><pre>" + body + "</pre></body></html>\n")
