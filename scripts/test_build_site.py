"""Tests for scripts/build_site.py. Requires the `markdown` package (site/requirements.txt).

    python -m unittest discover -s scripts -p "test_build_site.py" -v
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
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


class SiteBase(unittest.TestCase):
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


class SiteTests(SiteBase):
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



class Page(HTMLParser):
    """Collects the head tags and images we care about from one HTML page."""

    def __init__(self, text):
        super().__init__()
        self.h1 = 0
        self.imgs = []  # (attrs, inside_link)
        self.meta = {}
        self.links = {}
        self.ld = []
        self._link_depth = 0
        self._in_ld = False
        self.title = ""
        self._in_title = False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "h1":
            self.h1 += 1
        elif tag == "a":
            self._link_depth += 1
        elif tag == "img":
            self.imgs.append((a, self._link_depth > 0))
        elif tag == "meta":
            key = a.get("name") or a.get("property")
            if key:
                self.meta[key] = a.get("content", "")
        elif tag == "link":
            self.links.setdefault(a.get("rel"), []).append(a)
        elif tag == "script" and a.get("type") == "application/ld+json":
            self._in_ld = True
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "a":
            self._link_depth -= 1
        elif tag == "script":
            self._in_ld = False
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_ld:
            self.ld.append(data)
        elif self._in_title:
            self.title += data


class SeoFeedImageTests(SiteBase):
    SITE = "https://owner.github.io/repo"

    def make_content(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "Old bug", "High", "**Published:** 2025-12-01\n"))
        self.add("reported", "CVE-2026-2.md", report("CVE-2026-2", "Recent `code` bug", "Medium", "**Published:** 2026-01-08\n"))
        self.add("advisories", "GHSA-aaaa-bbbb-cccc.md", report("GHSA-aaaa-bbbb-cccc", "Advisory", "Low", "**Published:** 2026-01-09\n"))
        self.add("patches", "CVE-2026-3.md", "# CVE-2026-3 — Patch\n\n**Severity:** High\n")
        (self.root / "SECURITY.md").write_text("## Security Policy\n\nEmail: a@b.com\n", encoding="utf-8")

    def build_site(self):
        self.make_content()
        ctx = bs.Ctx("owner/repo", "main", "/repo/", self.SITE, "2026-01-10")
        return bs.build(self.root, self.out, ctx)

    def pages(self):
        return [p for p in self.out.rglob("*.html") if p.name != "404.html"]

    def test_every_page_has_complete_seo_head(self):
        self.build_site()
        titles, descs = set(), set()
        for path in self.pages():
            rel = path.relative_to(self.out).as_posix()
            pg = Page(path.read_text(encoding="utf-8"))
            url = self.SITE + "/" + ("" if rel == "index.html" else rel)
            self.assertEqual(pg.links["canonical"][0]["href"], url, rel)
            for key in ("description", "og:title", "og:description", "og:url", "og:image", "og:type", "twitter:card", "robots", "author"):
                self.assertTrue(pg.meta.get(key), f"{rel} missing {key}")
            self.assertEqual(pg.meta["og:url"], url)
            self.assertTrue(pg.meta["og:image"].startswith(self.SITE + "/static/img/og-image.png"))
            self.assertEqual(pg.h1, 1, f"{rel} should have exactly one h1")
            self.assertNotIn(pg.title, titles, f"duplicate title {rel}")
            self.assertNotIn(pg.meta["description"], descs, f"duplicate description {rel}") if rel != "sitemap.html" else None
            titles.add(pg.title)
            descs.add(pg.meta["description"])
            self.assertLessEqual(len(pg.meta["description"]), 160)
            self.assertIn("alternate", pg.links)
            self.assertTrue(pg.ld or rel == "sitemap.html", rel)
            for block in pg.ld:
                obj = json.loads(block)
                self.assertEqual(obj["@context"], "https://schema.org")

    def test_404_is_noindex_without_canonical(self):
        self.build_site()
        pg = Page(self.read("404.html"))
        self.assertIn("noindex", pg.meta["robots"])
        self.assertNotIn("canonical", pg.links)

    def test_detail_jsonld_uses_only_real_dates(self):
        self.build_site()
        art = [json.loads(b) for b in Page(self.read("reported/CVE-2026-1.html")).ld][0]
        self.assertEqual(art["@type"], "TechArticle")
        self.assertEqual(art["datePublished"], "2025-12-01")
        patch = [json.loads(b) for b in Page(self.read("patches/CVE-2026-3.html")).ld][0]
        self.assertNotIn("datePublished", patch)  # no date known, so none claimed

    def test_sitemap_and_robots(self):
        self.build_site()
        ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        locs = {e.text for e in ET.fromstring(self.read("sitemap.xml")).findall("s:url/s:loc", ns)}
        expected = set()
        for p in self.pages():
            rel = p.relative_to(self.out).as_posix()
            expected.add(self.SITE + "/" + ("" if rel == "index.html" else rel))
        self.assertEqual(locs, expected)
        self.assertNotIn(self.SITE + "/404.html", locs)
        self.assertIn(f"Sitemap: {self.SITE}/sitemap.xml", self.read("robots.txt"))

    def test_rss_feed_is_valid_and_newest_first(self):
        self.build_site()
        root = ET.fromstring(self.read("feed.xml"))
        self.assertEqual(root.tag, "rss")
        self.assertEqual(root.get("version"), "2.0")
        ch = root.find("channel")
        for tag in ("title", "link", "description", "language", "lastBuildDate"):
            self.assertIsNotNone(ch.find(tag), tag)
        items = ch.findall("item")
        self.assertEqual(len(items), 4)
        for it in items:
            self.assertTrue(it.find("link").text.startswith(self.SITE + "/"))
            self.assertEqual(it.find("guid").text, it.find("link").text)
            self.assertIsNotNone(it.find("title"))
        titles = [it.find("title").text for it in items]
        self.assertTrue(titles[0].startswith("GHSA-aaaa-bbbb-cccc"))  # 2026-01-09 is newest
        self.assertEqual(items[0].find("pubDate").text, "Fri, 09 Jan 2026 00:00:00 GMT")
        self.assertNotIn("`", self.read("feed.xml"))
        self.assertIsNone(items[-1].find("pubDate"))  # undated entry: no invented date

    def test_json_feed_is_valid(self):
        self.build_site()
        feed = json.loads(self.read("feed.json"))
        self.assertEqual(feed["version"], "https://jsonfeed.org/version/1.1")
        self.assertEqual(feed["feed_url"], self.SITE + "/feed.json")
        self.assertEqual(len(feed["items"]), 4)
        first = feed["items"][0]
        self.assertEqual(first["date_published"], "2026-01-09T00:00:00Z")
        for it in feed["items"]:
            self.assertTrue(it["id"].startswith(self.SITE))
            self.assertIn("title", it)
        self.assertNotIn("date_published", feed["items"][-1])

    def test_all_images_have_alt_size_and_exist(self):
        self.build_site()
        for path in self.pages():
            pg = Page(path.read_text(encoding="utf-8"))
            for attrs, _ in pg.imgs:
                self.assertIn("alt", attrs, f"{path.name}: img without alt {attrs}")
                self.assertTrue(attrs.get("width") and attrs.get("height"), f"{path.name}: img without size {attrs}")
                src = attrs["src"]
                target = (path.parent / src).resolve()
                self.assertTrue(target.exists(), f"{path.name}: missing {src}")
        self.assertTrue((self.out / "static/img/og-image.png").exists())

    def test_home_links_to_feeds_policy_and_main_site(self):
        self.build_site()
        home = self.read("index.html")
        for href in ("feed.xml", "feed.json", "security.html", "https://w4nn4d13.in/"):
            self.assertRegex(home, rf'<a [^>]*href="{re.escape(href)}"')

    def test_home_lists_every_entry_with_severity_and_filters(self):
        self.build_site()
        home = self.read("index.html")
        for ident in ("CVE-2026-1", "CVE-2026-2", "GHSA-aaaa-bbbb-cccc", "CVE-2026-3"):
            self.assertIn(f"{ident}.html", home)
        self.assertEqual(home.count('class="sev '), 4)
        for control in ("filter-q", "filter-sev", "filter-kind", "filter-reset", "filter-count"):
            self.assertIn(f'id="{control}"', home)

    def test_moderate_and_medium_filter_together(self):
        self.add("reported", "CVE-2026-1.md", report("CVE-2026-1", "A", "Moderate"))
        self.add("reported", "CVE-2026-2.md", report("CVE-2026-2", "B", "Medium (5.9)"))
        self.build()
        page = self.read("reported/index.html")
        self.assertEqual(page.count('data-sev="medium"'), 2)
        self.assertEqual(page.count('<option value="medium">'), 1)

    def test_report_body_keeps_everything_after_its_heading(self):
        self.add("reported", "CVE-2026-1.md", "![b](https://e.com/b.svg)\n\n" + report("CVE-2026-1", "A", "High", "\n## Impact\n\nBad.\n"))
        self.build()
        page = self.read("reported/CVE-2026-1.html")
        self.assertIn("<strong>Severity:</strong> High", page)
        self.assertIn("Impact</h2>", page)
        self.assertEqual(Page(page).h1, 1)

    def test_new_tag_only_within_window(self):
        self.build_site()
        home = self.read("index.html")
        self.assertEqual(home.count('class="new"'), 2)  # 2026-01-08 and 2026-01-09 vs built 2026-01-10
        listing = self.read("reported/index.html")
        self.assertEqual(listing.count('class="new"'), 1)

    def test_dates_are_formatted_and_labelled(self):
        self.build_site()
        self.assertIn("January 9, 2026", self.read("advisories/index.html"))
        self.assertIn("<dt>Published</dt>", self.read("reported/CVE-2026-1.html"))
        self.assertNotIn("Added to archive", self.read("reported/CVE-2026-1.html"))

    def test_security_page_has_single_h1_from_file_heading(self):
        self.build_site()
        pg = Page(self.read("security.html"))
        self.assertEqual(pg.h1, 1)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_dates_from_git_history(self):
        self.add("reported", "CVE-2026-9.md", report("CVE-2026-9", "From git"))
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@example.com", "GIT_AUTHOR_DATE": "2026-05-04T12:00:00", "GIT_COMMITTER_DATE": "2026-05-04T12:00:00"}
        run = lambda *a: subprocess.run(["git", "-C", str(self.root), "-c", "commit.gpgsign=false", *a], check=True, capture_output=True, env=env)
        run("init", "-q")
        run("add", "-A")
        run("commit", "-q", "-m", "add")
        ctx = bs.Ctx("owner/repo", "main", "/", self.SITE, "2026-05-06")
        bs.build(self.root, self.out, ctx)
        self.assertIn("May 4, 2026", self.read("reported/index.html"))
        self.assertIn("Added to archive", self.read("reported/CVE-2026-9.html"))
        self.assertIn('class="new"', self.read("index.html"))  # 2 days old
        feed = json.loads(self.read("feed.json"))
        self.assertEqual(feed["items"][0]["date_published"], "2026-05-04T00:00:00Z")

    def test_content_removal_contact_on_every_page(self):
        self.build_site()
        for path in self.out.rglob("*.html"):
            text = path.read_text(encoding="utf-8")
            self.assertIn('href="mailto:support@w4nn4d13.in?subject=Content%20removal%20request"', text, path.name)
            self.assertNotIn("gmail.com", text, path.name)
            self.assertIn("Content removal:", text, path.name)

    def test_content_removal_policy_page_and_security_section(self):
        self.build_site()
        page = self.read("content-removal.html")
        self.assertIn("Content Removal Policy", page)
        self.assertEqual(Page(page).h1, 1)
        self.assertIn('href="mailto:support@w4nn4d13.in?subject=Content%20removal%20request"', page)
        sec = self.read("security.html")
        self.assertIn('id="content-removal"', sec)
        self.assertIn(self.SITE + "/content-removal.html", self.read("sitemap.xml"))
        for path in self.out.rglob("*.html"):
            self.assertIn("content-removal.html", path.read_text(encoding="utf-8"), path.name)

    def test_default_site_url_and_helpers(self):
        self.assertEqual(bs.default_site_url("0x5t4l1n/CVE"), "https://0x5t4l1n.github.io/CVE")
        self.assertEqual(bs.default_site_url("me/me.github.io"), "https://me.github.io")
        self.assertEqual(bs.pretty_date("2026-12-05"), "December 5, 2026")
        self.assertEqual(bs.pretty_date("nope"), "")
        self.assertEqual(bs.plain("a `b`  c"), "a b c")



if __name__ == "__main__":
    unittest.main()
