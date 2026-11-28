"""Optional adapter detection.

RevKit never requires external tools. When a well-known analyser is
installed, the report names it as a recommended next step; RevKit does
not execute samples and does not run adapters automatically.
"""

from __future__ import annotations

import shutil

ADAPTERS = {
    "ghidra": ("analyzeHeadless", "deep decompilation of native binaries"),
    "rizin": ("rizin", "scriptable native analysis"),
    "radare2": ("r2", "scriptable native analysis"),
    "jadx": ("jadx", "DEX/APK decompilation to Java-like source"),
    "apktool": ("apktool", "APK resource decoding"),
    "frida": ("frida", "runtime instrumentation (opt-in, scope-gated)"),
    "tshark": ("tshark", "PCAP dissection"),
}

_FORMAT_ADAPTERS = {
    "pe": ["ghidra", "rizin"],
    "elf": ["ghidra", "rizin"],
    "macho": ["ghidra", "rizin"],
    "apk": ["jadx", "apktool"],
    "dex": ["jadx"],
    "pcap": ["tshark"],
}


def detect_adapters() -> dict:
    found = {}
    for name, (binary, purpose) in ADAPTERS.items():
        path = shutil.which(binary)
        found[name] = {"installed": path is not None, "path": path, "purpose": purpose}
    return found


def recommended_next(fmt: str, adapters: dict) -> list[str]:
    out = []
    for name in _FORMAT_ADAPTERS.get(fmt, []):
        info = adapters.get(name, {})
        state = "installed" if info.get("installed") else "not installed"
        out.append(f"{name} ({state}): {info.get('purpose', '')}")
    return out
