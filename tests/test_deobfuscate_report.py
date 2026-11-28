import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gravion_revkit.deobfuscate import decode_blobs, string_array_hints, xor_bruteforce
from gravion_revkit.report import to_html, to_json, to_markdown
from gravion_revkit.triage import triage_bytes


class DeobfuscateTests(unittest.TestCase):
    def test_base64_blob(self):
        data = b"prefix aGVsbG8td29ybGQ= suffix"
        out = decode_blobs(data)
        self.assertTrue(any(b["decoded"] == "hello-world" for b in out))

    def test_hex_blob(self):
        data = b"x " + b"hello-world".hex().encode() + b" y"
        out = decode_blobs(data)
        self.assertTrue(any(b["decoded"] == "hello-world" for b in out))

    def test_xor_single_byte(self):
        plain = b"the quick brown fox jumps over the lazy dog"
        blob = bytes(b ^ 0x42 for b in plain)
        out = xor_bruteforce(blob)
        self.assertTrue(out)
        self.assertEqual(out[0]["key_hex"], "42")

    def test_xor_rejects_oversized(self):
        self.assertEqual(xor_bruteforce(b"\x00" * 9000), [])

    def test_string_array_hints(self):
        js = b"var a=['one','two','three','four','five','six','seven','eight','nine'];"
        self.assertTrue(string_array_hints(js))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.case = triage_bytes(b"function demo(){return 1;}", "a.js")

    def test_json_roundtrip(self):
        import json
        parsed = json.loads(to_json(self.case))
        self.assertEqual(parsed["format"], "javascript")

    def test_markdown(self):
        md = to_markdown(self.case)
        self.assertIn("# RevKit triage", md)
        self.assertIn(self.case["hashes"]["sha256"], md)

    def test_html_escapes(self):
        case = triage_bytes(b"function x(){return '<b>';}", "a.js")
        page = to_html(case)
        self.assertIn("&lt;b&gt;", page)


if __name__ == "__main__":
    unittest.main()
