import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from fixtures import make_apk, make_dex, make_elf, make_har, make_js, make_macho, make_pe

from gravion_revkit.detect import detect_format
from gravion_revkit.entropy import entropy, hashes
from gravion_revkit.strings import extract_iocs, extract_strings
from gravion_revkit.triage import triage_bytes


class DetectTests(unittest.TestCase):
    def test_pe(self):
        self.assertEqual(detect_format(make_pe()), "pe")

    def test_elf(self):
        self.assertEqual(detect_format(make_elf()), "elf")

    def test_macho(self):
        self.assertEqual(detect_format(make_macho()), "macho")

    def test_dex(self):
        self.assertEqual(detect_format(make_dex()), "dex")

    def test_apk(self):
        self.assertEqual(detect_format(make_apk()), "apk")

    def test_har(self):
        self.assertEqual(detect_format(make_har(), "x.har"), "har")

    def test_js_by_name(self):
        self.assertEqual(detect_format(make_js(), "app.js"), "javascript")

    def test_wasm(self):
        self.assertEqual(detect_format(b"\x00asm\x01\x00\x00\x00"), "wasm")

    def test_empty(self):
        self.assertEqual(detect_format(b""), "unknown")

    def test_spoofed_mz(self):
        self.assertEqual(detect_format(b"MZ" + b"\x00" * 100), "unknown")


class CoreTests(unittest.TestCase):
    def test_entropy_bounds(self):
        self.assertEqual(entropy(b""), 0.0)
        self.assertEqual(entropy(b"\x00" * 100), 0.0)
        self.assertGreater(entropy(bytes(range(256))), 7.9)

    def test_hashes(self):
        h = hashes(b"abc")
        self.assertEqual(h["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_strings_offsets(self):
        data = b"\x00\x01hello-world\x00\xff" + "wide-string".encode("utf-16-le")
        found = extract_strings(data)
        values = [s["value"] for s in found]
        self.assertIn("hello-world", values)
        self.assertIn("wide-string", values)
        offsets = [s["offset"] for s in found]
        self.assertEqual(offsets, sorted(offsets))

    def test_iocs(self):
        iocs = extract_iocs([{"value": "see https://api.example.com/x and 10.0.0.1"}])
        self.assertIn("https://api.example.com/x", iocs["urls"])
        self.assertIn("10.0.0.1", iocs["ips"])


class TriageTests(unittest.TestCase):
    def test_pe_case(self):
        case = triage_bytes(make_pe(), "sample.exe")
        self.assertEqual(case["format"], "pe")
        self.assertEqual(case["analysis"]["machine"], "x86-64")
        self.assertEqual(case["analysis"]["sections"][0]["name"], ".text")
        self.assertFalse(case["safety"]["executed_sample"])

    def test_elf_case(self):
        case = triage_bytes(make_elf(), "sample")
        self.assertEqual(case["format"], "elf")
        names = [s["name"] for s in case["analysis"]["sections"]]
        self.assertIn(".text", names)

    def test_macho_case(self):
        case = triage_bytes(make_macho(), "sample")
        self.assertEqual(case["format"], "macho")
        self.assertTrue(any("libSystem" in d for d in case["analysis"]["dylibs"]))

    def test_apk_case(self):
        case = triage_bytes(make_apk(), "app.apk")
        self.assertEqual(case["format"], "apk")
        self.assertIn("android.permission.READ_SMS", case["analysis"]["permissions"])
        self.assertEqual(case["analysis"]["dex"][0]["classes"],
                         ["Lcom/example/Main;"])
        titles = [f["title"] for f in case["findings"]]
        self.assertIn("Sensitive Android permissions", titles)

    def test_dex_case(self):
        case = triage_bytes(make_dex(), "classes.dex")
        self.assertEqual(case["analysis"]["class_count"], 1)

    def test_har_case(self):
        case = triage_bytes(make_har(), "cap.har")
        self.assertEqual(case["analysis"]["entry_count"], 2)
        self.assertIn("api.example.com", case["analysis"]["hosts"])

    def test_js_case(self):
        case = triage_bytes(make_js(), "app.js")
        kinds = [s["kind"] for s in case["analysis"]["secrets"]]
        self.assertIn("github_token", kinds)
        self.assertNotIn("aws_access_key", kinds)  # EXAMPLE placeholder filtered
        self.assertIn("/api/v1/users", case["analysis"]["endpoints"])

    def test_deterministic(self):
        a = triage_bytes(make_pe(), "s.exe")
        b = triage_bytes(make_pe(), "s.exe")
        self.assertEqual(a["strings"], b["strings"])
        self.assertEqual(a["findings"], b["findings"])


class MalformedTests(unittest.TestCase):
    def test_truncated_pe(self):
        case = triage_bytes(b"MZ" + b"\xff" * 10, "x.exe")
        self.assertIn(case["format"], ("pe", "unknown"))

    def test_random_bytes(self):
        case = triage_bytes(os.urandom(2048), "blob.bin")
        self.assertEqual(case["size"], 2048)

    def test_bad_zip(self):
        case = triage_bytes(b"PK\x03\x04" + b"\x00" * 50, "x.apk")
        self.assertIn(case["format"], ("zip", "apk", "unknown"))

    def test_bad_har(self):
        case = triage_bytes(b"{not json", "x.har")
        self.assertEqual(case["format"], "har")
        self.assertTrue(case["analysis"]["warnings"])


if __name__ == "__main__":
    unittest.main()
