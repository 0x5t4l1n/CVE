"""Run with Texio 0.1.3 on PATH: python -m unittest discover -s scripts -v."""

import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import update_readme as updater


REPORTED = {"cve_id": "CVE-2026-2", "description": "Reported finding", "severity": "High"}
PATCHED = {"cve_id": "CVE-2026-1", "description": "Patched finding", "severity": "Low"}
OLD_TABLE = "| CVE | Description | Severity |\n|-----|-------------|----------|\n| old | old | old |\n"
PREFIX = "# Research\n\nIntro stays.\n\n"
REPORTED_BODY = "\nReported prose.\n\n" + OLD_TABLE + "\n### Notes\nNested notes stay.\n\n---\n\n"
PATCHED_BODY = "\nPatched prose.\n\n" + OLD_TABLE + "\nTrailing notes stay.\n\n"
FOOTER = "## Other\n\nUnrelated content stays.\n"


class UpdateReadmeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "README.md"
        patch = mock.patch.object(updater, "README_PATH", str(self.path))
        patch.start()
        self.addCleanup(patch.stop)

    def document(self, reversed_order=False):
        sections = [("Reported", REPORTED_BODY), ("Patched", PATCHED_BODY)]
        if reversed_order:
            sections.reverse()
        return PREFIX + "".join("## " + name + "\n" + body for name, body in sections) + FOOTER

    def update(self):
        with contextlib.redirect_stdout(io.StringIO()):
            updater.update_readme([REPORTED], [PATCHED])

    def assert_refused(self, content):
        self.path.write_text(content)
        before = self.path.read_bytes()
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            self.update()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.path.parent.glob(".readme-update-*")), [])

    def test_normal_and_reordered_sections_preserve_all_other_bytes(self):
        for reversed_order in (False, True):
            with self.subTest(reversed_order=reversed_order):
                original = self.document(reversed_order)
                self.path.write_text(original)
                self.path.chmod(0o640)
                expected = original.replace(REPORTED_BODY, REPORTED_BODY.replace(
                    OLD_TABLE, updater.build_table([REPORTED], "reported")))
                expected = expected.replace(PATCHED_BODY, PATCHED_BODY.replace(
                    OLD_TABLE, updater.build_table([PATCHED], "patches")))
                self.update()
                self.assertEqual(self.path.read_bytes(), expected.encode())
                self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
                self.update()
                self.assertEqual(self.path.read_bytes(), expected.encode())

    def test_unrelated_cve_table_and_fenced_headings_are_preserved(self):
        original = PREFIX + OLD_TABLE + "\n```md\n## Reported\n## Patched\n```\n" + self.document()
        self.path.write_text(original)
        self.update()
        result = self.path.read_text()
        self.assertTrue(result.startswith(PREFIX + OLD_TABLE + "\n```md\n## Reported\n## Patched\n```\n"))
        self.assertIn(updater.build_table([REPORTED], "reported"), result)
        self.assertIn(updater.build_table([PATCHED], "patches"), result)

    def test_missing_or_duplicate_heading_leaves_original_unchanged(self):
        for heading in ("Reported", "Patched"):
            with self.subTest(heading=heading, failure="missing"):
                self.assert_refused(self.document().replace("## " + heading, "## Renamed"))
            with self.subTest(heading=heading, failure="duplicate"):
                self.assert_refused(self.document() + "\n## " + heading + "\nDuplicate.\n")

    def test_nested_target_sections_are_rejected_without_writing(self):
        for parent, child in (("Patched", "Reported"), ("Reported", "Patched")):
            with self.subTest(parent=parent, child=child):
                content = PREFIX + f"## {parent}\n\nParent prose.\n\n### {child}\n\n" + OLD_TABLE
                self.assert_refused(content)

    def test_missing_or_multiple_tables_leave_original_unchanged(self):
        self.assert_refused(self.document().replace(PATCHED_BODY, "\nNo table.\n"))
        self.assert_refused(self.document().replace(PATCHED_BODY, PATCHED_BODY + OLD_TABLE))

    def test_empty_directories_generate_empty_tables(self):
        self.path.write_text(self.document())
        with contextlib.redirect_stdout(io.StringIO()):
            updater.update_readme([], [])
        self.assertEqual(self.path.read_text().count(updater.build_table([], "reported")), 2)
        self.assertNotIn("| old |", self.path.read_text())

    def test_second_staged_write_failure_never_publishes_first(self):
        self.path.write_text(self.document())
        before = self.path.read_bytes()
        real_run = updater.run_texio

        def fail_second_write(*args):
            if args[0] == "replace" and "Patched" in args and "--write" in args:
                raise subprocess.CalledProcessError(1, "texio", stderr=b"simulated failure")
            return real_run(*args)

        with mock.patch.object(updater, "run_texio", side_effect=fail_second_write):
            with self.assertRaises(subprocess.CalledProcessError):
                self.update()
        self.assertEqual(self.path.read_bytes(), before)

    def test_concurrent_readme_edit_is_not_overwritten(self):
        self.path.write_text(self.document())
        real_run = updater.run_texio
        concurrent = b"# Edited by someone else\n"

        def edit_original(*args):
            result = real_run(*args)
            if "--write" in args:
                self.path.write_bytes(concurrent)
            return result

        with mock.patch.object(updater, "run_texio", side_effect=edit_original):
            with self.assertRaises(RuntimeError):
                self.update()
        self.assertEqual(self.path.read_bytes(), concurrent)

    def test_wrong_version_is_rejected(self):
        self.path.write_text(self.document())
        with mock.patch.object(updater, "run_texio", return_value=b"texio 0.1.2\n"):
            with self.assertRaises(ValueError):
                self.update()
        self.assertEqual(self.path.read_text(), self.document())

    def test_missing_binary_does_not_change_readme(self):
        self.path.write_text(self.document())
        with mock.patch.dict(os.environ, {"TEXIO_BINARY": str(self.path.parent / "absent")}):
            with self.assertRaises(FileNotFoundError):
                self.update()
        self.assertEqual(self.path.read_text(), self.document())

    def test_real_repository_data_is_regenerated_and_idempotent(self):
        self.path.write_bytes(Path(updater.REPO_ROOT, "README.md").read_bytes())
        with contextlib.redirect_stdout(io.StringIO()):
            updater.main()
            generated = self.path.read_bytes()
            updater.main()
        self.assertEqual(self.path.read_bytes(), generated)
        for heading, directory, folder in (
            ("Reported", updater.REPORTED_DIR, "reported"),
            ("Patched", updater.PATCHES_DIR, "patches"),
        ):
            body = updater.run_texio("section", self.path, heading, "--body-only")
            self.assertIn(updater.build_table(updater.collect_entries(directory), folder).encode(), body)

    def test_cve_collection_keeps_extraction_sorting_and_links(self):
        root = Path(self.tmp.name)
        (root / "CVE-2026-2.md").write_text("# CVE-2026-2 — Second finding\n**Severity:** High\\\n")
        (root / "CVE-2026-1.md").write_text("# First finding\n")
        (root / "unrelated.md").write_text("# Ignore\n")
        entries = updater.collect_entries(str(root))
        self.assertEqual(entries, [
            {"cve_id": "CVE-2026-1", "description": "First finding", "severity": "N/A"},
            {"cve_id": "CVE-2026-2", "description": "Second finding", "severity": "High"},
        ])
        self.assertIn("[CVE-2026-1](reported/CVE-2026-1.md)", updater.build_table(entries, "reported"))
        self.assertEqual(updater.collect_entries(str(root / "missing")), [])


if __name__ == "__main__":
    unittest.main()
