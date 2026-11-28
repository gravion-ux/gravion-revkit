"""revkit command-line interface."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .deobfuscate import xor_bruteforce
from .report import to_html, to_json, to_markdown
from .triage import triage_file


def _cmd_triage(args: argparse.Namespace) -> int:
    try:
        case = triage_file(args.path)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        out = to_json(case)
    elif args.format == "html":
        out = to_html(case)
    else:
        out = to_markdown(case)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)
    return 0


def _cmd_xor(args: argparse.Namespace) -> int:
    try:
        blob = bytes.fromhex(args.hex)
    except ValueError:
        print("error: --hex must be valid hexadecimal", file=sys.stderr)
        return 2
    results = xor_bruteforce(blob, max_key_len=args.max_key_len)
    if not results:
        print("no printable XOR candidate found")
        return 1
    for r in results:
        print(f"key={r['key_hex']} ratio={r['printable_ratio']} :: {r['decoded_preview']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="revkit",
        description="Safe reverse-engineering triage. Read-only; samples are never executed.")
    parser.add_argument("--version", action="version", version=f"revkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    tri = sub.add_parser("triage", help="triage a sample into an evidence-linked case file")
    tri.add_argument("path")
    tri.add_argument("--format", choices=("json", "markdown", "html"), default="markdown")
    tri.add_argument("--out", help="write report to this file instead of stdout")
    tri.set_defaults(func=_cmd_triage)

    xor = sub.add_parser("xor", help="brute-force XOR keys on a hex blob")
    xor.add_argument("--hex", required=True)
    xor.add_argument("--max-key-len", type=int, default=8)
    xor.set_defaults(func=_cmd_xor)

    args = parser.parse_args(argv)
    return args.func(args)
