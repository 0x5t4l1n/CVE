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


def run_texio(*args) -> bytes:
    """Use TEXIO_BINARY for a local installation, or texio on PATH."""
    return subprocess.check_output(
        [os.environ.get("TEXIO_BINARY", "texio"), *map(str, args)]
    )


def update_readme(reported_entries: list, patched_entries: list) -> None:
    """Update the two existing level-two sections on a disposable copy."""
    if run_texio("--version").decode().strip() != "texio 0.1.3":
        raise ValueError("README updates require Texio 0.1.3")

    path = Path(README_PATH)
    # Only publish after both edits succeed; a failed second edit must not
    # leave the real README partially updated. copy2 preserves its file mode.
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / "README.md"
        shutil.copy2(path, staged)
        headings = json.loads(run_texio("headings", staged, "--json"))
        for heading, entries, folder in (
            ("Reported", reported_entries, "reported"),
            ("Patched", patched_entries, "patches"),
        ):
            # This repository uses ## Reported and ## Patched. Requiring that
            # layout also prevents overlapping parent/child selections.
            selected = [h for h in headings if h["title"] == heading]
            if selected != [{"level": 2, "title": heading}]:
                raise ValueError(f"Expected exactly one level-two {heading} heading")
            body = run_texio("section", staged, heading, "--body-only")
            # Keep prose, nested notes and separators; only regenerate the
            # existing table inside the named section, never tables elsewhere.
            body, count = re.subn(
                rb"^\| CVE \| Description \| Severity \|\n(?:\|[^\n]*\n?)*",
                lambda _: build_table(entries, folder).encode(), body, flags=re.MULTILINE,
            )
            if count != 1:
                raise ValueError(f"Expected exactly one CVE table in {heading}")
            replacement = Path(tmp) / "body.md"
            replacement.write_bytes(body)
            args = ("replace", staged, "--section", heading, "--from", replacement)
            print(run_texio(*args, "--dry-run").decode(), end="")
            run_texio(*args, "--write")
        if staged.read_bytes() != path.read_bytes():
            os.replace(staged, path)

    print(f"README.md updated: {len(reported_entries)} reported, {len(patched_entries)} patched.")


def main():
    reported = collect_entries(REPORTED_DIR)
    patched = collect_entries(PATCHES_DIR)
    update_readme(reported, patched)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
