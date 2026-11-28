"""Synthetic fixtures: minimal valid structures built byte by byte."""

from __future__ import annotations

import io
import json
import struct
import zipfile


def make_pe() -> bytes:
    data = bytearray(0x400)
    data[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\x00\x00"
    # COFF: machine x86-64, 1 section, opt size 240 (PE32+)
    struct.pack_into("<HHIIIHH", data, pe_off + 4, 0x8664, 1, 0, 0, 0, 240, 0)
    opt_off = pe_off + 24
    struct.pack_into("<H", data, opt_off, 0x20B)
    struct.pack_into("<I", data, opt_off + 108, 16)  # NumberOfRvaAndSizes
    sec_off = opt_off + 240
    data[sec_off:sec_off + 5] = b".text"
    struct.pack_into("<IIII", data, sec_off + 8, 0x100, 0x1000, 0x200, 0x200)
    data[0x200:0x210] = b"hello-revkit-pe\x00"
    return bytes(data)


def make_elf() -> bytes:
    # 64-bit little-endian ELF with null + .shstrtab + .text sections.
    shstr = b"\x00.shstrtab\x00.text\x00"
    text = b"\x90" * 16
    ehsize = 64
    text_off = ehsize
    shstr_off = text_off + len(text)
    shoff = shstr_off + len(shstr)
    data = bytearray(shoff + 3 * 64)
    data[0:4] = b"\x7fELF"
    data[4] = 2  # 64-bit
    data[5] = 1  # little endian
    data[6] = 1
    struct.pack_into("<HH", data, 16, 2, 62)
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, 64, 3, 1)
    data[text_off:text_off + len(text)] = text
    data[shstr_off:shstr_off + len(shstr)] = shstr

    def sh(i, name, typ, off, size):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + i * 64,
                         name, typ, 0, 0, off, size, 0, 0, 1, 0)
    sh(1, 1, 3, shstr_off, len(shstr))   # .shstrtab
    sh(2, 11, 1, text_off, len(text))    # .text
    return bytes(data)


def make_macho() -> bytes:
    data = bytearray(32 + 24 + 32)
    data[0:4] = b"\xcf\xfa\xed\xfe"
    struct.pack_into("<I", data, 4, 0x01000007)
    struct.pack_into("<I", data, 16, 1)  # ncmds
    struct.pack_into("<II", data, 32, 0xC, 56)  # LC_LOAD_DYLIB
    struct.pack_into("<I", data, 40, 24)  # name offset
    data[56:56 + 21] = b"/usr/lib/libSystem.B\x00"
    return bytes(data)


def make_dex() -> bytes:
    # One string "Lcom/example/Main;", one type, one class def.
    s = b"Lcom/example/Main;"
    header = bytearray(0x70)
    header[0:4] = b"dex\n"
    header[4:7] = b"035"
    string_data_off = 0x70 + 4 + 4 + 32
    struct.pack_into("<II", header, 0x38, 1, 0x70)          # string_ids
    struct.pack_into("<II", header, 0x40, 1, 0x74)          # type_ids
    struct.pack_into("<II", header, 0x60, 1, 0x78)          # class_defs
    body = bytearray()
    body += struct.pack("<I", string_data_off)
    body += struct.pack("<I", 0)                            # type desc idx 0
    body += struct.pack("<I", 0) + b"\x00" * 28             # class def
    body += bytes([len(s)]) + s + b"\x00"
    return bytes(header) + bytes(body)


def make_apk() -> bytes:
    buf = io.BytesIO()
    manifest = ("android.permission.INTERNET\x00"
                "android.permission.READ_SMS\x00"
                "com.example.MainActivity\x00").encode("utf-16-le")
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", make_dex())
        zf.writestr("lib/arm64-v8a/libx.so", b"\x7fELF")
    return buf.getvalue()


def make_har() -> bytes:
    doc = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://api.example.com/v1/users"},
         "response": {"status": 200}},
        {"request": {"method": "POST", "url": "https://api.example.com/v1/login"},
         "response": {"status": 401}},
    ]}}
    return json.dumps(doc).encode()


def make_js() -> bytes:
    return (b"const k = 'AKIAIOSFODNN7EXAMPLE';\n"
            b"fetch('/api/v1/users');\n"
            b"const u = 'https://api.example.com/data';\n"
            b"const key = 'ghp_1234567890abcdefghij1234567890abcd';\n"
            b"function demo() { return 1; }\n")
