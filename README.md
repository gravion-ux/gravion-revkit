# gravion-revkit

One CLI that reverse-engineers anything safely: **triage first, adapters
second, evidence always.**

RevKit turns a mixed pile of artifacts — PE/ELF/Mach-O binaries, APK/DEX,
JS bundles, HAR/API captures, PCAP headers — into one deterministic,
evidence-linked case file (JSON, Markdown, or HTML). Every finding carries
severity, confidence, and the offset or field it came from, so another
analyst or tool can reproduce the result exactly.

## Safety model

- **Read-only by default.** RevKit never executes the sample it analyses.
- **No network calls** in core paths.
- Archive handling rejects path-traversal entries and oversized members.
- External analysers (Ghidra, rizin, jadx, apktool, Frida, tshark) are
  *detected and recommended*, never required and never auto-run.

Honest limits: triage output is evidence, not proof. Header-level parsing
cannot replace a real decompiler, and absence of findings does not mean a
sample is safe.

## Install

```bash
pip install .
```

Zero runtime dependencies; Python 3.9+.

## Usage

```bash
revkit triage sample.apk                 # Markdown report
revkit triage sample.exe --format json   # canonical JSON case file
revkit triage bundle.js --format html --out report.html
revkit xor --hex 3a2b...                 # bounded XOR key search on a blob
```

## What triage extracts

- Format detection with structural verification (spoofed headers fall
  through to `unknown`, not confident nonsense)
- MD5/SHA-1/SHA-256, overall and per-section entropy
- PE sections/imports/exports, ELF sections/dynamic symbols, Mach-O load
  commands and dylibs
- APK permissions, components, native libs, and a DEX class index
- JS endpoints, URLs, and secret-pattern hits with placeholder filtering
- HAR endpoint inventory (method, host, path, status)
- ASCII/UTF-16 strings with offsets, IOC extraction, base64/hex blob
  decoding, string-array obfuscation hints
- Ranked findings and recommended next tools

## Development

```bash
python -m unittest discover -s tests -v
```

Tests build synthetic PE/ELF/Mach-O/DEX/APK/HAR fixtures byte by byte and
include malformed-input cases, so parser regressions fail loudly.

## License

MIT — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).

Built by Priyanshu Kumar Thakur.

## Supported formats

| Format | What triage extracts |
| --- | --- |
| PE (Windows) | Sections, imports, exports, entropy per section |
| ELF (Linux) | Sections, dynamic symbols |
| Mach-O (macOS) | Load commands, linked dylibs |
| APK (Android) | Permissions, components, native libraries, DEX class index |
| JS bundles | Endpoints, URLs, secret-pattern hits with placeholder filtering |
| HAR captures | Endpoint inventory: method, host, path, status |

## Scope and limitations

- Triage, not verdict: the report ranks findings and recommends next
  tools; it does not execute samples and does not declare a file
  malicious.
- Structural verification means spoofed or truncated headers fall
  through to `unknown` rather than producing confident nonsense, but
  heavily packed or encrypted payloads will still hide their contents.
- Analyse files you own or are authorised to examine, in an isolated
  environment where that is appropriate.

## How it works

Format detection runs first and verifies structure before any parser
trusts the header. Hashes and entropy are computed overall and per
section, strings are extracted with offsets, IOCs and encoded blobs
(base64/hex) are surfaced, and every observation is folded into a
ranked finding list with a recommended next step, so the first five
minutes of an investigation start from evidence instead of guesswork.
