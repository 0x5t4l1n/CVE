#!/usr/bin/env python3
"""
Scans the reported/ and patches/ directories for CVE markdown files,
extracts CVE ID, description, and severity, then rewrites the
Reported and Patched tables in README.md automatically.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README_PATH = os.path.join(REPO_ROOT, "README.md")
REPORTED_DIR = os.path.join(REPO_ROOT, "reported")
PATCHES_DIR = os.path.join(REPO_ROOT, "patches")


def extract_info(filepath: str) -> dict:
    """Return {cve_id, description, severity} parsed from a CVE markdown file."""
    with open(filepath, encoding="utf-8") as f:
        content = f.read()

    # CVE ID from filename (most reliable source)
    filename = os.path.basename(filepath)
    cve_id = re.sub(r"\.md$", "", filename, flags=re.IGNORECASE)

    # Description: grab from the first level-1 heading, strip the CVE prefix
    description = ""
    heading_match = re.search(r"^#\s+(?:CVE-[\d-]+\s*[—–-]+\s*)?(.*)", content, re.MULTILINE)
    if heading_match:
        description = heading_match.group(1).strip()

    # Severity: look for bold label **Severity:** value (same line or next word)
    severity = "N/A"
    sev_match = re.search(
        r"\*\*Severity:\*\*\s*([^\n|]+)", content, re.IGNORECASE
    )
    if sev_match:
        severity = sev_match.group(1).strip().rstrip("\\").strip()

    return {"cve_id": cve_id, "description": description, "severity": severity}


def build_table(entries: list, folder: str) -> str:
    """Build a markdown table string from a list of entry dicts."""
    lines = [
        "| CVE | Description | Severity |",
        "|-----|-------------|----------|",
    ]
    for e in entries:
        cve_link = f"[{e['cve_id']}]({folder}/{e['cve_id']}.md)"
        lines.append(f"| {cve_link} | {e['description']} | {e['severity']} |")
    # trailing newline preserves the blank line before the next `---` separator
    return "\n".join(lines) + "\n"


def collect_entries(directory: str) -> list:
    """Return sorted list of entry dicts for all CVE .md files in a directory."""
    entries = []
    if not os.path.isdir(directory):
        return entries
    for fname in sorted(os.listdir(directory)):
        if re.match(r"CVE-\d+-\d+\.md$", fname, re.IGNORECASE):
            fpath = os.path.join(directory, fname)
            entries.append(extract_info(fpath))
    return entries


TEXIO_VERSION = "texio 0.1.3"


def run_texio(*args: str) -> bytes:
    """Run the pinned CLI; propagate diagnostics and fail without fallback."""
    result = subprocess.run(
        [os.environ.get("TEXIO_BINARY", "texio"), *map(str, args)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return result.stdout


def validate_section_selections(path: Path) -> None:
    """Reject missing, duplicate or overlapping target subtrees."""
    headings = json.loads(run_texio("headings", path, "--json"))
    targets = []
    for title in ("Reported", "Patched"):
        indices = [i for i, heading in enumerate(headings) if heading["title"] == title]
        if len(indices) != 1:
            raise ValueError(f"Expected exactly one {title} heading")
        targets.append(indices[0])
    first, second = sorted(targets)
    # A section ends at the next heading of equal or lesser level. If no such
    # boundary occurs before the other target, their selected bodies overlap.
    if all(heading["level"] > headings[first]["level"]
           for heading in headings[first + 1:second + 1]):
        raise ValueError("Reported and Patched sections must not overlap")


def update_readme(reported_entries: list, patched_entries: list) -> None:
    """Select sections by heading and publish both staged edits together."""
    if run_texio("--version").decode().strip() != TEXIO_VERSION:
        raise ValueError("README updates require Texio 0.1.3")

    path = Path(README_PATH)
    original = path.read_bytes()
    # Keep prose, separators and nested content from each selected body. This
    # pattern only selects the generated table *within* a Texio-selected section;
    # it no longer decides which heading receives which dataset.
    table_pattern = re.compile(
        rb"^\| CVE \| Description \| Severity \|\n(?:\|[^\n]*\n?)*", re.MULTILINE
    )
    # Same filesystem as README so the final replace is atomic. Texio's two
    # individual writes are not a transaction; only the scratch file sees them.
    with tempfile.TemporaryDirectory(prefix=".readme-update-", dir=path.parent) as tmp:
        staged = Path(tmp) / "README.md"
        shutil.copy2(path, staged)
        if staged.read_bytes() != original:
            raise RuntimeError("README changed while staging; rerun the updater")
        validate_section_selections(staged)
        replacements = []
        for heading, entries, folder in (
            ("Reported", reported_entries, "reported"),
            ("Patched", patched_entries, "patches"),
        ):
            body = run_texio("section", staged, heading, "--body-only")
            matches = list(table_pattern.finditer(body))
            if len(matches) != 1:
                raise ValueError(f"Expected exactly one CVE table in {heading}")
            match = matches[0]
            replacement = Path(tmp) / f"{heading}.md"
            replacement.write_bytes(
                body[:match.start()] + build_table(entries, folder).encode() + body[match.end():]
            )
            args = ("replace", staged, "--section", heading, "--from", replacement)
            preview = run_texio(*args, "--dry-run")
            sys.stdout.write(preview.decode())
            replacements.append(args)
        for args in replacements:
            run_texio(*args, "--write")
        if path.read_bytes() != original:
            raise RuntimeError("README changed during generation; rerun the updater")
        if staged.read_bytes() != original:
            os.replace(staged, path)

    print(f"README.md updated: {len(reported_entries)} reported, {len(patched_entries)} patched.")


def main():
    reported = collect_entries(REPORTED_DIR)
    patched = collect_entries(PATCHES_DIR)
    update_readme(reported, patched)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            print(error.stderr.decode(), file=sys.stderr, end="")
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
