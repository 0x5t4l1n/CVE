"""Tests for scripts/update_readme.py. Run with:

    python -m unittest discover -s scripts -p "test_*.py" -v
"""

import tempfile
import unittest
from pathlib import Path

import update_readme as ur

README_TEMPLATE = """# Title

Manual intro that must survive.

## Reported CVEs

<!-- AUTO-INDEX:REPORTED:START -->
stale
<!-- AUTO-INDEX:REPORTED:END -->

---

## Security Advisories

Manual advisories text.

<!-- AUTO-INDEX:ADVISORIES:START -->
<!-- AUTO-INDEX:ADVISORIES:END -->

## Patched

<!-- AUTO-INDEX:PATCHED:START -->
<!-- AUTO-INDEX:PATCHED:END -->

Manual footer.
"""


def report(ident, desc, severity="High", extra=""):
    return f"![x](y)\n\n# {ident} — {desc}\n\n**Severity:** {severity}\n{extra}\n"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "README.md").write_bytes(README_TEMPLATE.encode("utf-8"))

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, folder, name, text):
        d = self.root / folder
        d.mkdir(exist_ok=True)
        (d / name).write_bytes(text.encode("utf-8"))

    def readme(self):
        return (self.root / "README.md").read_bytes().decode("utf-8")

    def run_update(self):
        return ur.update_readme(self.root)


class GeneratorTests(Base):
    def test_cve_and_ghsa_entries(self):
        self.write("reported", "CVE-2026-1111.md", report("CVE-2026-1111", "Bug A", "High (7.5)"))
        self.write(
            "advisories",
            "GHSA-aaaa-bbbb-cccc.md",
            report("GHSA-aaaa-bbbb-cccc", "Advisory B", "Low"),
        )
        self.assertTrue(self.run_update())
        out = self.readme()
        self.assertIn("| [CVE-2026-1111](reported/CVE-2026-1111.md) | Bug A | High (7.5) |", out)
        self.assertIn(
            "| [GHSA-aaaa-bbbb-cccc](advisories/GHSA-aaaa-bbbb-cccc.md) | Advisory B | Low |", out
        )
        self.assertIn("| Advisory | Description | Severity |", out)

    def test_idempotent(self):
        self.write("reported", "CVE-2026-1111.md", report("CVE-2026-1111", "Bug A"))
        self.assertTrue(self.run_update())
        first = self.readme()
        self.assertFalse(self.run_update())
        self.assertEqual(first, self.readme())

    def test_manual_content_preserved(self):
        self.write("reported", "CVE-2026-1111.md", report("CVE-2026-1111", "Bug A"))
        self.run_update()
        out = self.readme()
        for text in ("Manual intro that must survive.", "Manual advisories text.", "Manual footer."):
            self.assertIn(text, out)
        self.assertNotIn("stale", out)

    def test_removed_report_disappears(self):
        self.write("reported", "CVE-2026-1111.md", report("CVE-2026-1111", "Bug A"))
        self.write("reported", "CVE-2026-2222.md", report("CVE-2026-2222", "Bug B"))
        self.run_update()
        self.assertIn("CVE-2026-2222", self.readme())
        (self.root / "reported" / "CVE-2026-2222.md").unlink()
        self.assertTrue(self.run_update())
        out = self.readme()
        self.assertNotIn("CVE-2026-2222", out)
        self.assertIn("CVE-2026-1111", out)

    def test_empty_or_missing_directories(self):
        self.assertTrue(self.run_update())
        self.assertEqual(self.readme().count(ur.EMPTY_NOTE), 3)
        (self.root / "advisories").mkdir()
        self.assertFalse(self.run_update())

    def test_cve_sorted_newest_first_numerically(self):
        for ident in ("CVE-2025-99999", "CVE-2026-9", "CVE-2026-100", "CVE-2026-20"):
            self.write("reported", f"{ident}.md", report(ident, ident))
        self.run_update()
        out = self.readme()
        order = [out.index(i) for i in ("CVE-2026-100]", "CVE-2026-20]", "CVE-2026-9]", "CVE-2025-99999]")]
        self.assertEqual(order, sorted(order))

    def test_advisories_sorted_by_date_then_id(self):
        self.write("advisories", "GHSA-aaaa-aaaa-aaaa.md", report("GHSA-aaaa-aaaa-aaaa", "old", extra="**Published:** 2026-01-01"))
        self.write("advisories", "GHSA-zzzz-zzzz-zzzz.md", report("GHSA-zzzz-zzzz-zzzz", "new", extra="**Published:** 2026-12-17"))
        self.run_update()
        out = self.readme()
        self.assertLess(out.index("GHSA-zzzz-zzzz-zzzz]"), out.index("GHSA-aaaa-aaaa-aaaa]"))

    def test_filename_with_spaces_is_url_encoded(self):
        self.write("advisories", "Vendor Advisory 1.md", "# Vendor Advisory 1 — Thing\n\n**Severity:** Medium\n")
        self.run_update()
        self.assertIn("[Vendor Advisory 1](advisories/Vendor%20Advisory%201.md)", self.readme())

    def test_pipe_in_description_is_escaped(self):
        self.write("reported", "CVE-2026-1.md", report("CVE-2026-1", "a | b"))
        self.run_update()
        self.assertIn("a \\| b", self.readme())

    def test_code_fence_heading_is_ignored(self):
        text = "```bash\n# not a heading\n```\n\n# CVE-2026-1 — Real heading\n"
        self.write("reported", "CVE-2026-1.md", text)
        self.run_update()
        self.assertIn("Real heading", self.readme())
        self.assertNotIn("not a heading", self.readme())

    def test_non_markdown_and_readme_files_ignored(self):
        self.write("reported", "notes.txt", "# CVE-2026-5 — nope")
        self.write("reported", "README.md", "# Folder readme")
        self.write("reported", ".hidden.md", "# hidden")
        self.run_update()
        self.assertEqual(self.readme().count(ur.EMPTY_NOTE), 3)

    def test_missing_marker_raises_and_does_not_write(self):
        (self.root / "README.md").write_bytes(b"# no markers\n")
        with self.assertRaises(ValueError):
            self.run_update()
        self.assertEqual(self.readme(), "# no markers\n")

    def test_check_mode_does_not_write(self):
        self.write("reported", "CVE-2026-1.md", report("CVE-2026-1", "Bug"))
        before = self.readme()
        self.assertTrue(ur.update_readme(self.root, check=True))
        self.assertEqual(before, self.readme())

    def test_crlf_readme_keeps_crlf(self):
        (self.root / "README.md").write_bytes(README_TEMPLATE.replace("\n", "\r\n").encode())
        self.write("reported", "CVE-2026-1.md", report("CVE-2026-1", "Bug"))
        self.run_update()
        raw = (self.root / "README.md").read_bytes()
        self.assertNotIn(b"\r\r", raw)
        self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"))
        self.assertFalse(self.run_update())


if __name__ == "__main__":
    unittest.main()
