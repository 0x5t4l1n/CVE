# Adding a report

The tables in the root `README.md` are generated. **Never edit the content between the `<!-- AUTO-INDEX:... -->` markers by hand.** Add a Markdown file, push it to `main`, and the **Auto-update README index** workflow refreshes the README.

## Where files go

| Directory | Use for | README section |
|-----------|---------|----------------|
| `reported/` | Vulnerabilities with an assigned CVE ID | Reported CVEs |
| `advisories/` | Advisories with no CVE ID (GHSA, vendor advisories, other public disclosures) | Security Advisories |
| `patches/` | CVEs where the fix was applied by the maintainer | Patched |

## Add a CVE report

1. Create `reported/CVE-YYYY-NNNN.md`. The filename (without `.md`) is the ID shown in the README.
2. Use this shape (copy an existing report for the full layout):

   ```markdown
   ![CVE](https://img.shields.io/badge/CVE-YYYY--NNNN-red)

   # CVE-YYYY-NNNN — Short description of the vulnerability (Product)

   **Severity:** High (7.5)
   ```

   - The first level-1 heading becomes the **Description** column. A leading `CVE-YYYY-NNNN — ` is removed.
   - The first `**Severity:** ...` line becomes the **Severity** column (`N/A` if missing).

## Add a GHSA or other advisory

1. Create `advisories/GHSA-xxxx-xxxx-xxxx.md` (or a vendor ID such as `VENDOR-2026-01.md`).
2. Use the same layout, and add a publication date so newest advisories sort first:

   ```markdown
   # GHSA-xxxx-xxxx-xxxx — Short description (Product)

   **Severity:** Low (CVSS 3.3)
   **Published:** YYYY-MM-DD
   ```

3. Only record facts you verified (see the advisory itself). Do not invent CVE IDs, versions or details.

## Sorting

- CVEs: newest first, by year and then by number (numeric, so `CVE-2026-100` is above `CVE-2026-20`).
- Advisories: newest `**Published:**` date first, then by ID.

## Run the generator locally

```bash
python scripts/update_readme.py            # rewrite README.md
python scripts/update_readme.py --check    # exit 1 if README.md is stale
python -m unittest discover -s scripts -p "test_*.py" -v
```

The generator is idempotent: a second run changes nothing. If a marker is missing from `README.md` it stops with an error instead of guessing.

## Removing a report

Delete the Markdown file and push. The next workflow run removes its row.

## The website (GitHub Pages)

The site is built from the same Markdown files, so adding, editing or deleting a report also updates the website. No extra step is needed.

- Workflow: **Deploy site to GitHub Pages** (`.github/workflows/pages.yml`). It runs on pushes to `main` that touch `reported/`, `advisories/`, `patches/`, `README.md`, `SECURITY.md` or `site/`, and can be started manually.
- The home page "About" text is the intro of `README.md` (the text under the title, up to the first `---`). Edit the README intro and the site follows.
- Design and templates live in `site/` (`templates/base.html`, `static/style.css`, `static/app.js`). The generator is `scripts/build_site.py`.
- Preview locally:

  ```bash
  pip install -r site/requirements.txt
  python scripts/build_site.py --base /
  python -m http.server 8000 --directory _site   # open http://127.0.0.1:8000
  ```

One-time setup: in the repository go to **Settings → Pages** and set **Source** to **GitHub Actions**.
