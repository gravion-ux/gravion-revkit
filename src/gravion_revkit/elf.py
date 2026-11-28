"""Minimal, defensive ELF parser (header, sections, dynamic symbols)."""

from __future__ import annotations

import struct

from .entropy import entropy

_MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 8: "MIPS", 243: "RISC-V"}
_TYPES = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}


def parse_elf(data: bytes) -> dict:
    result: dict = {"format": "elf", "sections": [], "imports": [], "exports": [],
                    "warnings": []}
    try:
        if data[:4] != b"\x7fELF" or len(data) < 64:
            result["warnings"].append("ELF header truncated")
            return result
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else ">"
        is64 = ei_class == 2
        result["bits"] = 64 if is64 else 32
        result["endianness"] = "little" if ei_data == 1 else "big"
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        result["type"] = _TYPES.get(e_type, str(e_type))
        result["machine"] = _MACHINES.get(e_machine, str(e_machine))

        if is64:
            shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 0x3A)
        else:
            shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 0x2E)
        if shoff == 0 or shnum == 0 or shentsize == 0:
            result["warnings"].append("no section header table")
            return result

        def section_header(i: int):
            off = shoff + i * shentsize
            if is64:
                name, typ, _flags, _addr, offset, size = struct.unpack_from(
                    endian + "IIQQQQ", data, off)
                link = struct.unpack_from(endian + "I", data, off + 40)[0]
                entsize = struct.unpack_from(endian + "Q", data, off + 56)[0]
            else:
                name, typ, _flags, _addr, offset, size, link, _info, _align, entsize = \
                    struct.unpack_from(endian + "IIIIIIIIII", data, off)
            return name, typ, offset, size, link, entsize

        headers = []
        for i in range(min(shnum, 512)):
            if shoff + i * shentsize + shentsize > len(data):
                result["warnings"].append("section header table truncated")
                break
            headers.append(section_header(i))
        if not headers:
            return result

        def strtab_bytes(idx: int) -> bytes:
            if 0 <= idx < len(headers):
                _n, _t, off, size, _l, _e = headers[idx]
                return data[off:off + size]
            return b""

        shstr = strtab_bytes(shstrndx)

        def name_at(tab: bytes, off: int) -> str:
            if off < 0 or off >= len(tab):
                return ""
            end = tab.find(b"\x00", off)
            return tab[off:end if end != -1 else len(tab)].decode("ascii", "replace")

        for name_off, typ, off, size, link, entsize in headers:
            raw = data[off:off + size] if typ != 8 else b""  # SHT_NOBITS
            result["sections"].append({
                "name": name_at(shstr, name_off), "type": typ,
                "offset": off, "size": size,
                "entropy": round(entropy(raw), 3),
            })
            if typ == 11 and entsize:  # SHT_DYNSYM
                strtab = strtab_bytes(link)
                count = size // entsize
                for j in range(min(count, 4096)):
                    soff = off + j * entsize
                    if is64:
                        st_name = struct.unpack_from(endian + "I", data, soff)[0]
                        st_info = data[soff + 4]
                        st_shndx = struct.unpack_from(endian + "H", data, soff + 6)[0]
                    else:
                        st_name = struct.unpack_from(endian + "I", data, soff)[0]
                        st_info = data[soff + 12]
                        st_shndx = struct.unpack_from(endian + "H", data, soff + 14)[0]
                    sym = name_at(strtab, st_name)
                    if not sym:
                        continue
                    if st_shndx == 0:
                        result["imports"].append(sym)
                    elif st_info >> 4 in (1, 2):  # GLOBAL/WEAK
                        result["exports"].append(sym)
        result["imports"] = sorted(set(result["imports"]))
        result["exports"] = sorted(set(result["exports"]))
    except (struct.error, IndexError, OverflowError) as exc:
        result["warnings"].append(f"parse error: {exc}")
    return result
