"""DEX header parser: string/type/class indexes without executing code."""

from __future__ import annotations

import struct


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = off
    while pos < len(data) and pos - off < 5:
        byte = data[pos]
        result |= (byte & 0x7F) << shift
        pos += 1
        if not byte & 0x80:
            break
        shift += 7
    return result, pos


def parse_dex(data: bytes) -> dict:
    result: dict = {"format": "dex", "classes": [], "warnings": []}
    try:
        if len(data) < 0x70 or data[:4] != b"dex\n":
            result["warnings"].append("DEX header truncated")
            return result
        result["version"] = data[4:7].decode("ascii", "replace")
        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 0x38)
        type_ids_size, type_ids_off = struct.unpack_from("<II", data, 0x40)
        class_defs_size, class_defs_off = struct.unpack_from("<II", data, 0x60)
        result["string_count"] = string_ids_size
        result["type_count"] = type_ids_size
        result["class_count"] = class_defs_size

        def dex_string(idx: int) -> str:
            if idx >= string_ids_size:
                return ""
            soff = struct.unpack_from("<I", data, string_ids_off + idx * 4)[0]
            _len, pos = _uleb128(data, soff)
            end = data.find(b"\x00", pos)
            if end == -1:
                return ""
            return data[pos:end].decode("utf-8", "replace")

        def type_name(type_idx: int) -> str:
            if type_idx >= type_ids_size:
                return ""
            desc_idx = struct.unpack_from("<I", data, type_ids_off + type_idx * 4)[0]
            return dex_string(desc_idx)

        for i in range(min(class_defs_size, 2048)):
            off = class_defs_off + i * 32
            if off + 4 > len(data):
                result["warnings"].append("class_defs truncated")
                break
            class_idx = struct.unpack_from("<I", data, off)[0]
            name = type_name(class_idx)
            if name:
                result["classes"].append(name)
    except (struct.error, IndexError, OverflowError) as exc:
        result["warnings"].append(f"parse error: {exc}")
    return result
