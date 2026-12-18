#!/usr/bin/env python3
"""Regenerate the report indexes in README.md.

Scans these directories for Markdown files (discovered dynamically, nothing
is hardcoded):

    reported/     CVE-assigned vulnerabilities      -> Reported CVEs
    advisories/   advisories without a CVE ID (GHSA,
                  vendor advisories, ...)           -> Security Advisories
    patches/      CVEs where the security fix was
                  applied by the maintainer         -> Patched

and rewrites ONLY the content between the matching marker pairs in README.md:

    <!-- AUTO-INDEX:REPORTED:START -->  ...  <!-- AUTO-INDEX:REPORTED:END -->
    <!-- AUTO-INDEX:ADVISORIES:START --> ...  <!-- AUTO-INDEX:ADVISORIES:END -->
    <!-- AUTO-INDEX:PATCHED:START -->   ...  <!-- AUTO-INDEX:PATCHED:END -->

Everything outside the markers is preserved byte for byte.

Usage:
    python scripts/update_readme.py           # rewrite README.md if needed
    python scripts/update_readme.py --check   # exit 1 if README.md is stale

The output is deterministic and idempotent: running it twice produces no
additional changes.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parent.parent

# (marker name, directory, first column header)
SECTIONS = (
    ("REPORTED", "reported", "CVE"),
    ("ADVISORIES", "advisories", "Advisory"),
    ("PATCHED", "patches", "CVE"),
)

EMPTY_NOTE = "_No entries yet._"
SKIP_FILES = {"readme.md", "template.md"}

_CVE_RE = re.compile(r"^CVE-(\d{4})-(\d+)$", re.IGNORECASE)
_DATE_RE = re.compile(r"\*\*Published:\*\*\s*(\d{4}-\d{2}-\d{2})", re.IGNORECASE)
_SEVERITY_RE = re.compile(r"\*\*Severity:\*\*[ \t]*([^\n|]+)", re.IGNORECASE)
_HEADING_RE = re.compile(r"^#[ \t]+(.+?)[ \t]*#*[ \t]*$")
_FENCE_RE = re.compile(r"^\s*(```|~~~)")


def _strip_fenced_code(text: str) -> str:
    """Blank out fenced code blocks so '# comment' lines are not headings."""
    out, in_fence = [], False
    for line in text.splitlines():
        if _FENCE_RE.match(line):
            in_fence = not in_fence
            out.append("")
        else:
            out.append("" if in_fence else line)
    return "\n".join(out)


def _cell(value: str) -> str:
    """Make a string safe for a single Markdown table cell."""
    return " ".join(value.split()).replace("|", "\\|")


def extract_info(path: Path) -> dict:
    """Return id, description, severity and date parsed from a report file."""
    text = path.read_text(encoding="utf-8")
    ident = path.stem

    description = ""
    for line in _strip_fenced_code(text).splitlines():
        m = _HEADING_RE.match(line)
        if m:
            heading = m.group(1)
            # Drop a leading "<ID> — " / "<ID> - " prefix, if present.
            prefix = re.compile(
                r"^" + re.escape(ident) + r"\s*[—–:-]+\s*", re.IGNORECASE
            )
            description = prefix.sub("", heading).strip()
            break

    severity = "N/A"
    m = _SEVERITY_RE.search(text)
    if m:
        severity = m.group(1).strip().rstrip("\\").strip() or "N/A"

    m = _DATE_RE.search(text)
    date = m.group(1) if m else ""

    return {
        "id": ident,
        "description": description,
        "severity": severity,
        "date": date,
    }


def sort_key(entry: dict) -> tuple:
    """Newest first. CVEs by (year, number); anything else by date, then id."""
    m = _CVE_RE.match(entry["id"])
    if m:
        return (1, int(m.group(1)), int(m.group(2)), entry["id"].upper())
    return (0, entry["date"], 0, entry["id"].upper())


def collect_entries(directory: Path) -> list[dict]:
    """Return entries for every Markdown file in `directory`, newest first."""
    if not directory.is_dir():
        return []
    entries = [
        extract_info(p)
        for p in directory.iterdir()
        if p.is_file()
        and p.suffix.lower() == ".md"
        and not p.name.startswith(".")
        and p.name.lower() not in SKIP_FILES
    ]
    # Two-pass stable sort: newest first, with a fully deterministic tie-break.
    entries.sort(key=lambda e: e["id"].upper())
    entries.sort(key=sort_key, reverse=True)
    return entries


def build_table(entries: list[dict], folder: str, id_header: str) -> str:
    """Render a Markdown table (no trailing newline)."""
    if not entries:
        return EMPTY_NOTE
    lines = [
        f"| {id_header} | Description | Severity |",
        "|-----|-------------|----------|",
    ]
    for e in entries:
        link = f"[{_cell(e['id'])}]({folder}/{quote(e['id'])}.md)"
        lines.append(f"| {link} | {_cell(e['description'])} | {_cell(e['severity'])} |")
    return "\n".join(lines)


def _marker(name: str, edge: str) -> str:
    return f"<!-- AUTO-INDEX:{name}:{edge} -->"


def replace_block(readme: str, name: str, body: str) -> str:
    """Replace the content between one START/END marker pair."""
    start, end = _marker(name, "START"), _marker(name, "END")
    if readme.count(start) != 1 or readme.count(end) != 1:
        raise ValueError(
            f"README.md must contain exactly one {start} and one {end} marker"
        )
    i = readme.index(start) + len(start)
    j = readme.index(end)
    if j < i:
        raise ValueError(f"{end} appears before {start} in README.md")
    eol = "\r\n" if "\r\n" in readme else "\n"
    block = body.replace("\n", eol)
    return readme[:i] + eol + block + eol + readme[j:]


def render_readme(root: Path, readme_text: str) -> str:
    """Return `readme_text` with every generated block refreshed."""
    for name, folder, id_header in SECTIONS:
        entries = collect_entries(root / folder)
        readme_text = replace_block(
            readme_text, name, build_table(entries, folder, id_header)
        )
    return readme_text


def update_readme(root: Path, check: bool = False) -> bool:
    """Update README.md under `root`. Return True if it changed (or is stale)."""
    path = root / "README.md"
    # newline="" keeps the file's existing line endings untouched.
    with open(path, encoding="utf-8", newline="") as f:
        current = f.read()
    updated = render_readme(root, current)
    changed = updated != current
    if changed and not check:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(updated)
    return changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="do not write; exit 1 if README.md is out of date",
    )
    parser.add_argument(
        "--root", type=Path, default=REPO_ROOT, help="repository root (default: auto)"
    )
    args = parser.parse_args(argv)

    try:
        changed = update_readme(args.root, check=args.check)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print("README.md is out of date." if changed else "README.md is up to date.")
        return 1 if changed else 0
    print("README.md updated." if changed else "README.md already up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
