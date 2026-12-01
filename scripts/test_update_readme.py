"""Exercise the exact workflow update step with Texio 0.1.3 on PATH."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = (ROOT / ".github/workflows/update-readme.yml").read_text()
UPDATE = textwrap.dedent(WORKFLOW.split(
    "      - name: Update README.md\n        shell: bash\n        run: |\n", 1
)[1].split("\n      - name:", 1)[0])
TABLE = "| CVE | Description | Severity |\n|-----|-------------|----------|\n| old | old | old |\n"
REPORTED = "## Reported\n\nReported prose.\n\n" + TABLE + "\n### Notes\nKeep notes.\n\n---\n\n"
PATCHED = "## Patched\n\nPatched prose.\n\n" + TABLE + "\nTrailing notes.\n\n"
PREFIX = "# Research\n\nKeep introduction.\n\n"
FOOTER = "## Other\nKeep footer.\n"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "README.md"
        (self.root / "scripts").mkdir()
        for name in ("update_readme.py", "prepare_readme_sections.py"):
            shutil.copy2(ROOT / "scripts" / name, self.root / "scripts" / name)
        for folder, cve, description in (("reported", "CVE-2026-2", "Reported finding"),
                                         ("patches", "CVE-2026-1", "Patched finding")):
            (self.root / folder).mkdir()
            (self.root / folder / f"{cve}.md").write_text(f"# {description}\n**Severity:** High\n")
        binary = os.environ.get("TEXIO_BINARY", shutil.which("texio"))
        self.assertIsNotNone(binary, "Install Texio 0.1.3 before running tests")
        self.binary = Path(binary).resolve()
        self.env = dict(os.environ, PATH=str(self.binary.parent) + os.pathsep + os.environ['PATH'])
        self.assertEqual(subprocess.check_output([str(self.binary), '--version']).strip(), b'texio 0.1.3')

    def run_update(self, success=True, env=None):
        result = subprocess.run(["bash", "-eu", "-o", "pipefail", "-c", UPDATE],
                                cwd=self.root, env=env or self.env, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode())
        self.assertEqual(list(self.root.glob('.readme-update.*')), [])
        return result

    def refuse(self, content):
        self.path.write_text(content)
        before = self.path.read_bytes()
        self.run_update(success=False)
        self.assertEqual(self.path.read_bytes(), before)

    def test_reordered_sections_preserve_all_other_bytes_and_mode(self):
        for sections in ((REPORTED, PATCHED), (PATCHED, REPORTED)):
            with self.subTest(order=sections[0].splitlines()[0]):
                original = PREFIX + ''.join(sections) + FOOTER
                self.path.write_text(original)
                self.path.chmod(0o640)
                expected = original.replace(REPORTED, REPORTED.replace('| old | old | old |',
                    '| [CVE-2026-2](reported/CVE-2026-2.md) | Reported finding | High |'))
                expected = expected.replace(PATCHED, PATCHED.replace('| old | old | old |',
                    '| [CVE-2026-1](patches/CVE-2026-1.md) | Patched finding | High |'))
                self.run_update()
                self.assertEqual(self.path.read_bytes(), expected.encode())
                self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
                self.run_update()
                self.assertEqual(self.path.read_bytes(), expected.encode())

    def test_unrelated_table_and_fenced_headings_stay_unchanged(self):
        prefix = PREFIX + TABLE + '\n```md\n## Reported\n## Patched\n```\n'
        self.path.write_text(prefix + REPORTED + PATCHED + FOOTER)
        self.run_update()
        self.assertTrue(self.path.read_text().startswith(prefix))
        self.assertTrue(self.path.read_text().endswith(FOOTER))

    def test_missing_duplicate_and_nested_targets_are_refused(self):
        for title in ('Reported', 'Patched'):
            with self.subTest(title=title):
                self.refuse((REPORTED + PATCHED).replace('## ' + title, '## Renamed'))
                self.refuse(REPORTED + PATCHED + '\n## ' + title + '\nDuplicate.\n')
                self.refuse((REPORTED + PATCHED).replace('## ' + title, '### ' + title))

    def test_missing_and_ambiguous_tables_are_refused(self):
        self.refuse(REPORTED + PATCHED.replace(TABLE, 'No table.\n'))
        self.refuse(REPORTED + PATCHED + TABLE)

    def test_failed_second_write_does_not_publish_first(self):
        original = PREFIX + REPORTED + PATCHED + FOOTER
        self.path.write_text(original)
        bindir = self.root / 'bin'
        bindir.mkdir()
        wrapper = bindir / 'texio'
        wrapper.write_text('#!/bin/bash\nif [[ "$*" == *"--section Patched"* && "$*" == *"--write"* ]]; then exit 77; fi\nexec "$REAL_TEXIO" "$@"\n')
        wrapper.chmod(0o755)
        env = dict(self.env, REAL_TEXIO=str(self.binary), PATH=str(bindir) + os.pathsep + self.env['PATH'])
        self.run_update(success=False, env=env)
        self.assertEqual(self.path.read_text(), original)

    def test_empty_datasets_produce_empty_tables(self):
        self.path.write_text(REPORTED + PATCHED)
        for folder in ('reported', 'patches'):
            for path in (self.root / folder).iterdir():
                path.unlink()
        self.run_update()
        self.assertNotIn('| old |', self.path.read_text())
        self.assertEqual(self.path.read_text().count('|-----|-------------|----------|'), 2)

    def test_real_repository_data_is_idempotent(self):
        for folder in ('reported', 'patches'):
            shutil.rmtree(self.root / folder)
            shutil.copytree(ROOT / folder, self.root / folder)
        original = (ROOT / 'README.md').read_bytes()
        self.path.write_bytes(original)
        self.run_update()
        generated = self.path.read_bytes()
        self.run_update()
        self.assertEqual(self.path.read_bytes(), generated)
        self.assertIn(b'CVE-2026-', generated)


if __name__ == '__main__':
    unittest.main()
