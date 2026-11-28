"""Minimal, defensive Mach-O parser (header + load-command inventory)."""

from __future__ import annotations

import struct

_CPU = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64", 18: "PowerPC"}
_LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0xC: "LC_LOAD_DYLIB",
    0xE: "LC_LOAD_DYLINKER", 0x19: "LC_SEGMENT_64", 0x1B: "LC_UUID",
    0x1C: "LC_RPATH", 0x22: "LC_DYLD_INFO", 0x24: "LC_VERSION_MIN_MACOSX",
    0x26: "LC_FUNCTION_STARTS", 0x2B: "LC_CODE_SIGNATURE",
    0x80000022: "LC_DYLD_INFO_ONLY", 0x80000028: "LC_MAIN",
    0x8000001F: "LC_REEXPORT_DYLIB", 0x80000018: "LC_LOAD_WEAK_DYLIB",
}


def parse_macho(data: bytes) -> dict:
    result: dict = {"format": "macho", "load_commands": [], "dylibs": [],
                    "warnings": []}
    try:
        magic = data[:4]
        if magic == b"\xca\xfe\xba\xbe":
            nfat = struct.unpack_from(">I", data, 4)[0]
            result["fat_architectures"] = nfat
            if nfat >= 1 and len(data) >= 28:
                off = struct.unpack_from(">I", data, 16)[0]
                if 0 < off < len(data):
                    return parse_macho(data[off:])
            result["warnings"].append("fat binary slice not readable")
            return result
        little = magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
        endian = "<" if little else ">"
        result["bits"] = 64 if is64 else 32
        cpu = struct.unpack_from(endian + "I", data, 4)[0]
        result["machine"] = _CPU.get(cpu, hex(cpu))
        ncmds = struct.unpack_from(endian + "I", data, 16)[0]
        off = 32 if is64 else 28
        for _ in range(min(ncmds, 512)):
            if off + 8 > len(data):
                result["warnings"].append("load commands truncated")
                break
            cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
            name = _LC_NAMES.get(cmd, hex(cmd))
            result["load_commands"].append(name)
            if name in ("LC_LOAD_DYLIB", "LC_REEXPORT_DYLIB", "LC_LOAD_WEAK_DYLIB") \
                    and off + 24 <= len(data):
                name_off = struct.unpack_from(endian + "I", data, off + 8)[0]
                start = off + name_off
                if 0 <= start < len(data):
                    end = data.find(b"\x00", start, off + cmdsize)
                    result["dylibs"].append(
                        data[start:end if end != -1 else off + cmdsize]
                        .decode("ascii", "replace"))
            if cmdsize < 8:
                result["warnings"].append("invalid load command size")
                break
            off += cmdsize
    except (struct.error, IndexError, OverflowError) as exc:
        result["warnings"].append(f"parse error: {exc}")
    return result
