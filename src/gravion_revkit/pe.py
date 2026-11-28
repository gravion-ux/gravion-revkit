"""Minimal, defensive PE parser (headers, sections, imports, exports)."""

from __future__ import annotations

import struct

from .entropy import entropy

_MACHINES = {
    0x014C: "x86", 0x8664: "x86-64", 0x01C0: "ARM", 0xAA64: "ARM64",
    0x0200: "IA64", 0x01F0: "PowerPC",
}

PACKER_HINTS = ("UPX", "MPRESS", "ASPack", ".themida", "VMProtect", "Enigma")


def _cstr(data: bytes, off: int, limit: int = 512) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end == -1:
        end = min(len(data), off + limit)
    return data[off:end].decode("ascii", "replace")


def parse_pe(data: bytes) -> dict:
    result: dict = {"format": "pe", "sections": [], "imports": [], "exports": [],
                    "packer_hints": [], "warnings": []}
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] != b"PE\x00\x00":
            result["warnings"].append("PE signature missing")
            return result
        machine, n_sections, timestamp, _symtab, _nsyms, opt_size, _chars = \
            struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        result["machine"] = _MACHINES.get(machine, hex(machine))
        result["timestamp"] = timestamp
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        result["pe32_plus"] = magic == 0x20B
        dd_base = opt_off + (112 if magic == 0x20B else 96)
        n_dirs = struct.unpack_from("<I", data, dd_base - 4)[0] if opt_size else 0

        def directory(idx: int):
            if idx >= n_dirs:
                return 0, 0
            return struct.unpack_from("<II", data, dd_base + idx * 8)

        sec_off = opt_off + opt_size
        sections = []
        for i in range(min(n_sections, 96)):
            off = sec_off + i * 40
            if off + 40 > len(data):
                result["warnings"].append("section table truncated")
                break
            name = data[off:off + 8].split(b"\x00")[0].decode("ascii", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            raw = data[raw_ptr:raw_ptr + raw_size] if raw_ptr < len(data) else b""
            sections.append({
                "name": name, "virtual_size": vsize, "virtual_address": vaddr,
                "raw_size": raw_size, "raw_offset": raw_ptr,
                "entropy": round(entropy(raw), 3),
            })
            for hint in PACKER_HINTS:
                if hint.lower() in name.lower():
                    result["packer_hints"].append(f"section name suggests {hint}")
        result["sections"] = sections

        def rva_to_off(rva: int) -> int | None:
            for s in sections:
                start = s["virtual_address"]
                span = max(s["virtual_size"], s["raw_size"])
                if start <= rva < start + span:
                    return s["raw_offset"] + (rva - start)
            return rva if rva < len(data) else None

        imp_rva, _ = directory(1)
        if imp_rva:
            off = rva_to_off(imp_rva)
            guard = 0
            while off is not None and off + 20 <= len(data) and guard < 512:
                _oft, _ts, _fwd, name_rva, _ft = struct.unpack_from("<IIIII", data, off)
                if name_rva == 0:
                    break
                name_off = rva_to_off(name_rva)
                dll = _cstr(data, name_off) if name_off is not None else ""
                if dll:
                    result["imports"].append(dll)
                off += 20
                guard += 1
        exp_rva, _ = directory(0)
        if exp_rva:
            off = rva_to_off(exp_rva)
            if off is not None and off + 40 <= len(data):
                n_names = struct.unpack_from("<I", data, off + 24)[0]
                names_rva = struct.unpack_from("<I", data, off + 32)[0]
                names_off = rva_to_off(names_rva)
                if names_off is not None:
                    for i in range(min(n_names, 1024)):
                        if names_off + i * 4 + 4 > len(data):
                            break
                        nrva = struct.unpack_from("<I", data, names_off + i * 4)[0]
                        noff = rva_to_off(nrva)
                        if noff is not None:
                            fn = _cstr(data, noff)
                            if fn:
                                result["exports"].append(fn)
    except (struct.error, IndexError, OverflowError) as exc:
        result["warnings"].append(f"parse error: {exc}")
    return result
