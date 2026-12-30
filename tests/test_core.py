import tempfile
import unittest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from redactlm.core import redact_file, redact_text, scan_directory

class RedactTests(unittest.TestCase):
    def test_email_redaction_stable(self):
        result = redact_text("alice@example.com and alice@example.com")
        self.assertEqual(result["redacted"].count("[EMAIL_1]"), 2)
        self.assertEqual(result["replacement_count"], 1)

    def test_secret_redaction(self):
        result = redact_text("Authorization: Bearer abcdefghijklmnop")
        self.assertNotIn("abcdefghijklmnop", result["redacted"])

    def test_file_and_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "x.txt")
            path.write_text("mail bob@example.com", encoding="utf-8")
            self.assertEqual(redact_file(str(path))["replacement_count"], 1)
            self.assertTrue(scan_directory(tmp))

    def test_external_file_symlink_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "input")
            root.mkdir()
            outside = Path(tmp, "outside.md")
            outside.write_text("contact alice@example.com " * 8, encoding="utf-8")
            try:
                (root / "link.md").symlink_to(outside)
            except OSError:
                self.skipTest("symlinks unavailable")
            self.assertEqual(scan_directory(root), [])

if __name__ == "__main__":
    unittest.main()
