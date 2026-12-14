import tempfile
import unittest
from pathlib import Path

from leakscan.__main__ import main
from leakscan.scanner import scan_path, scan_text

# Fake secrets are built by concatenation so this test file itself does not
# contain a literal credential shape.
FAKE_AWS = "AKIA" + "1234567890ABCDEF"
FAKE_GH = "ghp_" + "a" * 36
FAKE_OPENAI = "sk-" + "b" * 32


class ScanTextTests(unittest.TestCase):
    def test_detects_aws_key_with_line_number(self):
        findings = scan_text(f"ok = 1\nkey = '{FAKE_AWS}'\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "aws-access-key-id")
        self.assertEqual(findings[0].line, 2)
        self.assertNotIn(FAKE_AWS, findings[0].preview)

    def test_detects_github_and_openai_tokens(self):
        rules = {f.rule for f in scan_text(f"{FAKE_GH}\n{FAKE_OPENAI}\n")}
        self.assertEqual(rules, {"github-token", "openai-api-key"})

    def test_detects_private_key_block(self):
        header = "-----BEGIN " + "PRIVATE KEY-----"
        findings = scan_text(header)
        self.assertEqual([f.rule for f in findings], ["private-key-block"])

    def test_generic_assignment_and_placeholder_skip(self):
        real = 'password = "' + "hunter2hunter2" + '"'
        placeholder = 'password = "changeme-please"'
        self.assertEqual(len(scan_text(real)), 1)
        self.assertEqual(scan_text(placeholder), [])

    def test_inline_ignore_comment(self):
        self.assertEqual(scan_text(f"{FAKE_AWS}  # leakscan:ignore"), [])

    def test_clean_text(self):
        self.assertEqual(scan_text("hello world\nx = 42\n"), [])


class ScanPathTests(unittest.TestCase):
    def test_scans_tree_and_skips_git_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f"key = '{FAKE_AWS}'\n")
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text(FAKE_GH)
            (root / "blob.bin").write_bytes(b"\x00\x01" + FAKE_AWS.encode())
            findings = scan_path(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].path, "app.py")

    def test_leakscanignore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixture.txt").write_text(FAKE_AWS)
            (root / ".leakscanignore").write_text("fixture.txt\n")
            self.assertEqual(scan_path(root), [])

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_path("/definitely/not/here")


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.txt"
            clean.write_text("nothing here\n")
            dirty = Path(tmp) / "dirty.txt"
            dirty.write_text(FAKE_AWS)
            self.assertEqual(main([str(clean)]), 0)
            self.assertEqual(main([str(dirty)]), 1)
            self.assertEqual(main([str(Path(tmp) / "nope")]), 2)


if __name__ == "__main__":
    unittest.main()
