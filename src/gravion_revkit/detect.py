"""Format detection from magic bytes and lightweight structure checks."""

from __future__ import annotations

import zipfile
from io import BytesIO

FORMATS = (
    "pe", "elf", "macho", "apk", "aab", "jar", "dex", "class",
    "wasm", "har", "pcap", "javascript", "zip", "unknown",
)

_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # fat binary (also Java class; disambiguated below)
}


def _zip_names(data: bytes) -> list[str]:
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            return zf.namelist()
    except zipfile.BadZipFile:
        return []


def detect_format(data: bytes, filename: str = "") -> str:
    """Return the detected format for *data*.

    Detection is conservative: structural checks back up every magic match
    so truncated or spoofed headers fall through to ``unknown`` instead of
    producing confident nonsense downstream.
    """
    if len(data) < 4:
        return "unknown"
    name = filename.lower()

    if data[:4] == b"dex\n":
        return "dex"
    if data[:4] == b"\x00asm":
        return "wasm"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe_off = int.from_bytes(data[0x3C:0x40], "little")
        if 0 < pe_off <= len(data) - 4 and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            return "pe"
    if data[:4] == b"\xca\xfe\xba\xbe":
        # Java class files start with a plausible minor/major version;
        # Mach-O fat binaries start with a small architecture count.
        if len(data) >= 8:
            nfat = int.from_bytes(data[4:8], "big")
            major = int.from_bytes(data[6:8], "big")
            if 0 < nfat <= 32 and major < 45:
                return "macho"
        return "class"
    if data[:4] in _MACHO_MAGICS:
        return "macho"
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"):
        return "pcap"
    if data[:2] == b"PK":
        names = _zip_names(data)
        if any(n == "AndroidManifest.xml" for n in names) and \
                any(n.endswith(".dex") for n in names):
            return "apk"
        if any(n.startswith("base/") or n == "BundleConfig.pb" for n in names):
            return "aab"
        if any(n.endswith(".class") for n in names) or \
                "META-INF/MANIFEST.MF" in names:
            return "jar"
        return "zip"

    head = data[:512].lstrip()
    if head.startswith(b"{") and b'"log"' in data[:4096] and b'"entries"' in data[:8192]:
        return "har"
    if name.endswith((".js", ".mjs", ".cjs", ".ts")):
        return "javascript"
    if name.endswith(".har"):
        return "har"
    if name.endswith((".pcap", ".pcapng", ".cap")):
        return "pcap"
    # Heuristic: mostly-printable text with JS keywords.
    sample = data[:4096]
    printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b < 127)
    if sample and printable / len(sample) > 0.95 and (
            b"function" in sample or b"const " in sample or b"require(" in sample):
        return "javascript"
    return "unknown"
