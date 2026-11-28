"""APK/AAB/JAR container analysis with archive-safety limits."""

from __future__ import annotations

import re
import zipfile
from io import BytesIO

from .dex import parse_dex

MAX_ENTRIES = 4096
MAX_ENTRY_BYTES = 64 * 1024 * 1024
_PERM_RE = re.compile(r"android\.permission\.[A-Z_]+")
_COMPONENT_HINTS = ("activity", "service", "receiver", "provider")


def _safe_names(zf: zipfile.ZipFile) -> tuple[list[str], list[str]]:
    names, warnings = [], []
    for info in zf.infolist()[:MAX_ENTRIES]:
        name = info.filename
        if name.startswith(("/", "\\")) or ".." in name.split("/"):
            warnings.append(f"unsafe archive path skipped: {name}")
            continue
        if info.file_size > MAX_ENTRY_BYTES:
            warnings.append(f"oversized entry skipped: {name}")
            continue
        names.append(name)
    return names, warnings


def _manifest_strings(data: bytes) -> list[str]:
    """Pull printable strings out of a binary AndroidManifest.xml.

    Full AXML decoding needs a real parser; the string pool still yields
    package names, permissions and component class names for triage.
    """
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        out.append(m.group().decode("utf-16-le", "replace"))
    for m in re.finditer(rb"[\x20-\x7e]{4,}", data):
        out.append(m.group().decode("ascii", "replace"))
    return out


def parse_apk(data: bytes, fmt: str = "apk") -> dict:
    result: dict = {"format": fmt, "entries": [], "permissions": [],
                    "components": [], "native_libs": [], "dex": [],
                    "warnings": []}
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            names, warnings = _safe_names(zf)
            result["warnings"].extend(warnings)
            result["entries"] = names
            result["native_libs"] = [n for n in names if n.endswith(".so")]
            if "AndroidManifest.xml" in names:
                strings = _manifest_strings(zf.read("AndroidManifest.xml"))
                perms = sorted({p for s in strings for p in _PERM_RE.findall(s)})
                result["permissions"] = perms
                result["components"] = sorted({
                    s for s in strings
                    if any(h in s.lower() for h in _COMPONENT_HINTS) and "." in s
                })[:200]
            for name in names:
                if name.endswith(".dex"):
                    result["dex"].append({"entry": name, **parse_dex(zf.read(name))})
    except zipfile.BadZipFile:
        result["warnings"].append("not a readable zip container")
    return result


def parse_jar(data: bytes) -> dict:
    result: dict = {"format": "jar", "entries": [], "classes": [], "warnings": []}
    try:
        with zipfile.ZipFile(BytesIO(data)) as zf:
            names, warnings = _safe_names(zf)
            result["warnings"].extend(warnings)
            result["entries"] = names
            result["classes"] = [n[:-6].replace("/", ".") for n in names
                                 if n.endswith(".class")]
    except zipfile.BadZipFile:
        result["warnings"].append("not a readable zip container")
    return result
