"""Prepare Texio-extracted section bodies; the existing updater stays unchanged."""

import json
from pathlib import Path
import re
import sys

from update_readme import REPORTED_DIR, PATCHES_DIR, build_table, collect_entries


def main(directory):
    directory = Path(directory)
    headings = json.loads((directory / "headings.json").read_bytes())
    for title, source, folder in (
        ("Reported", REPORTED_DIR, "reported"),
        ("Patched", PATCHES_DIR, "patches"),
    ):
        if [h for h in headings if h["title"] == title] != [{"level": 2, "title": title}]:
            raise ValueError(f"Expected exactly one level-two {title} heading")
        path = directory / f"{title}.md"
        body, count = re.subn(
            rb"^\| CVE \| Description \| Severity \|\n(?:\|[^\n]*\n?)*",
            lambda _: build_table(collect_entries(source), folder).encode(),
            path.read_bytes(), flags=re.MULTILINE,
        )
        if count != 1:
            raise ValueError(f"Expected exactly one CVE table in {title}")
        path.write_bytes(body)


if __name__ == "__main__":
    main(sys.argv[1])
