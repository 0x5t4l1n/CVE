"""Tests for scripts/build_site.py. Requires the `markdown` package (site/requirements.txt).

    python -m unittest discover -s scripts -p "test_build_site.py" -v
"""

import tempfile
import unittest
from pathlib import Path

import build_site as bs

README = """# Title

[![badge](https://example.com/b.svg)](https://example.com)

Intro paragraph by **someone**.

- **Reported CVEs** - list item

The tables below are generated automatically; see docs.

---

## Reported CVEs
"""


def report(ident, desc, severity="High", extra=""):
    return f"# {ident} — {desc}\n\n**Severity:** {severity}\n{extra}\n"


class SiteTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "repo"
        self.root.mkdir()
        self.out = Path(self._tmp.name) / "out"
        (self.root / "README.md").write_text(README, encoding="utf-8")
        (self.root / "SECURITY.md").write_text("# Security\n\nMail me.\n", encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def add(self, folder, name, text):
        d = self.root / folder
        d.mkdir(exist_ok=True)
        (d / name).write_text(text, encoding="utf-8")

    def build(self, **kw):
        ctx = bs.Ctx("owner/repo", "main", kw.get("base", "/"), kw.get("site_url", ""), "2026-01-01")
        return bs.build(self.root, self.out, ctx)

    def read(self, rel):
        return (self.out / rel).read_text(encoding="utf-8")

    def test_cve_and_ghsa_pages(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "Bug A", "High (7.5)"))
        self.add("advisories", "GHSA-aaaa-bbbb-cccc.md", report("GHSA-aaaa-bbbb-cccc", "Advisory B", "Low"))
        data = self.build()
        self.assertEqual(len(data["reported"]), 1)
        self.assertIn("CVE-2026-1", self.read("reported/index.html"))
        self.assertIn("Advisory B", self.read("advisories/index.html"))
        self.assertIn("Bug A", self.read("reported/CVE-2026-1.html"))
        self.assertIn("sev-low", self.read("advisories/index.html"))
        self.assertIn("Intro paragraph", self.read("index.html"))
        self.assertNotIn("generated automatically", self.read("index.html"))
        self.assertNotIn("example.com/b.svg", self.read("index.html"))

    def test_empty_directories_build(self):
        self.build()
        for page in ("index.html", "reported/index.html", "advisories/index.html", "patches/index.html", "404.html"):
            self.assertTrue((self.out / page).exists(), page)
        self.assertIn("No entries yet", self.read("reported/index.html"))

    def test_html_in_description_is_escaped(self):
        self.add("reported", "CVE-2026-2.md", report("CVE-2026-2", "<script>alert(1)</script> & more"))
        self.build()
        page = self.read("reported/index.html")
        self.assertNotIn("<script>alert(1)", page)
        self.assertIn("&lt;script&gt;", page)

    def test_filename_with_spaces_gets_safe_slug(self):
        self.add("advisories", "Vendor Advisory 1.md", "# Vendor Advisory 1 — Thing\n\n**Severity:** Medium\n")
        self.build()
        self.assertTrue((self.out / "advisories" / "Vendor-Advisory-1.html").exists())
        self.assertIn('href="Vendor-Advisory-1.html"', self.read("advisories/index.html"))

    def test_slug_collisions_are_deduplicated(self):
        self.add("advisories", "a b.md", "# a b — one\n")
        self.add("advisories", "a-b.md", "# a-b — two\n")
        self.build()
        names = sorted(p.name for p in (self.out / "advisories").glob("a-b*.html"))
        self.assertEqual(len(names), 2)

    def test_relative_links_rewritten(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A"))
        self.add(
            "reported",
            "CVE-2026-3.md",
            "# CVE-2026-3 — B\n\n[sibling](CVE-2026-1.md) [doc](../docs/x.md) ![i](../img/a.png) [ext](https://e.com) [frag](#top)\n",
        )
        self.build()
        page = self.read("reported/CVE-2026-3.html")
        self.assertIn('href="../reported/CVE-2026-1.html"', page)
        self.assertIn('href="https://github.com/owner/repo/blob/main/docs/x.md"', page)
        self.assertIn('src="https://github.com/owner/repo/raw/main/img/a.png"', page)
        self.assertIn('href="https://e.com"', page)
        self.assertIn('href="#top"', page)

    def test_removed_report_disappears_on_rebuild(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A"))
        self.add("reported", "CVE-2026-2.md", report("CVE-2026-2", "B"))
        self.build()
        self.assertTrue((self.out / "reported" / "CVE-2026-2.html").exists())
        (self.root / "reported" / "CVE-2026-2.md").unlink()
        self.build()
        self.assertFalse((self.out / "reported" / "CVE-2026-2.html").exists())

    def test_refuses_to_clear_unrelated_directory(self):
        self.out.mkdir()
        (self.out / "important.txt").write_text("keep", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.build()
        self.assertTrue((self.out / "important.txt").exists())

    def test_sitemap_xml_only_with_site_url(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A"))
        self.build()
        self.assertFalse((self.out / "sitemap.xml").exists())
        self.build(site_url="https://owner.github.io/repo")
        self.assertIn("https://owner.github.io/repo/reported/CVE-2026-1.html", self.read("sitemap.xml"))

    def test_404_uses_base_path(self):
        self.build(base="/CVE")
        self.assertIn('href="/CVE/index.html"', self.read("404.html"))

    def test_no_theme_toggle_and_font_buttons_present(self):
        self.build()
        page = self.read("index.html")
        self.assertNotIn("theme-toggle", page)
        self.assertEqual(page.count("data-font="), 3)
        self.assertNotIn("data-theme", page)

    def test_list_page_has_labelled_working_controls(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A"))
        self.build()
        page = self.read("reported/index.html")
        for control in ("filter-q", "filter-sev", "filter-reset", "filter-count"):
            self.assertIn(f'id="{control}"', page)
        self.assertIn('<label for="filter-q">', page)
        self.assertIn('<label for="filter-sev">', page)

    def test_security_page_links_email_and_url(self):
        (self.root / "SECURITY.md").write_text(
            "# Security\n\nEmail: me@example.com\n\nKey:\nhttps://keys.example.org/vks/v1/by-fingerprint/ABC\n",
            encoding="utf-8",
        )
        self.build()
        page = self.read("security.html")
        self.assertIn('<a href="mailto:me@example.com">me@example.com</a>', page)
        self.assertIn('<a href="https://keys.example.org/vks/v1/by-fingerprint/ABC">', page)

    def test_linkify_leaves_existing_links_and_code_alone(self):
        src = '<p><a href="https://a.com">https://a.com</a> <code>x@y.com</code></p><pre>https://b.com</pre>'
        self.assertEqual(bs.linkify(src), src)
        self.assertEqual(
            bs.linkify("<p>see https://c.com/x.</p>"),
            '<p>see <a href="https://c.com/x">https://c.com/x</a>.</p>',
        )

    def test_every_page_has_skip_link_title_and_lang(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A"))
        self.build()
        for page in self.out.rglob("*.html"):
            text = page.read_text(encoding="utf-8")
            self.assertIn('<html lang="en">', text, page)
            self.assertIn('href="#content"', text, page)
            self.assertRegex(text, r"<title>[^<]+</title>", page)

    def test_inline_keeps_underscores_and_code(self):
        self.assertEqual(bs.inline("efi_image_parse() `x<y`"), "efi_image_parse() <code>x&lt;y</code>")
        self.assertEqual(bs.short("a `b c d e` f", 6).count("`") % 2, 0)

    def test_sev_class(self):
        self.assertEqual(bs.sev_class("High (7.5)"), "high")
        self.assertEqual(bs.sev_class("Moderate"), "moderate")
        self.assertEqual(bs.sev_class("???"), "na")

    def test_security_page_rendered(self):
        self.build()
        self.assertIn("Mail me.", self.read("security.html"))


if __name__ == "__main__":
    unittest.main()
