#!/usr/bin/env python3
"""Build the static GitHub Pages site from the repository content.

Sources (nothing is hardcoded; files are discovered dynamically):
    reported/*.md     -> Reported CVEs
    advisories/*.md   -> Security Advisories
    patches/*.md      -> Patched
    README.md         -> intro text on the home page
    SECURITY.md       -> security policy / contact page
    site/             -> templates and static assets (CSS, JS, SVG images)

Output goes to _site/ (git-ignored) and is deployed by
.github/workflows/pages.yml. Besides the HTML pages it writes:
    feed.xml          RSS 2.0 feed
    feed.json         JSON Feed 1.1
    sitemap.xml       with <lastmod> taken from git history
    robots.txt

Dates come from the report itself (a "**Published:** YYYY-MM-DD" line) or, when
absent, from git history (the day the file was added). Nothing is invented: when
no date is known, none is shown.

Usage:
    python scripts/build_site.py
    python scripts/build_site.py --out _site --repo owner/name --site-url https://owner.github.io/name
"""

from __future__ import annotations

import argparse
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from datetime import date, datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from urllib.parse import quote
from xml.sax.saxutils import escape as xml_escape

import markdown

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_readme as ur  # noqa: E402  (shared discovery + sorting logic)

REPO_ROOT = ur.REPO_ROOT
SITE_SRC = REPO_ROOT / "site"
DEFAULT_REPO = "0x5t4l1n/CVE"
MARKER = ".cve-site-build"
SITE_NAME = "CVE Research"
AUTHOR_NAME = "Stalin S"
CONTACT_EMAIL = "w4nn4d133@gmail.com"  # content removal and general contact
TAGLINE = "Vulnerability Disclosures and Security Advisories"
SITE_DESCRIPTION = "CVE disclosures, security advisories and patches by Stalin S (0x5t4l1n)."
OG_IMAGE = "static/img/og-image.png"
NEW_DAYS = 7  # an entry is marked NEW for this many days after its date
FEED_LIMIT = 50

SECTIONS = (
    {
        "key": "reported",
        "title": "Reported CVEs",
        "id_header": "CVE",
        "icon": "icon-bug.svg",
        "blurb": "Vulnerabilities discovered and reported by Stalin S. that have an assigned CVE ID.",
    },
    {
        "key": "advisories",
        "title": "Security Advisories",
        "id_header": "Advisory",
        "icon": "icon-doc.svg",
        "blurb": "Public advisories (GHSA, vendor advisories and similar) that do not have a CVE ID.",
    },
    {
        "key": "patches",
        "title": "Patched",
        "id_header": "CVE",
        "icon": "icon-patch.svg",
        "blurb": "Vulnerabilities where Stalin S. coordinated and applied the fix.",
    },
)

_SEV_RE = re.compile(r"\s*(critical|high|moderate|medium|low|pending)", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(r"\{\{(\w+)\}\}")
_URLISH_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|//|#)")
_ATTR_RE = re.compile(r'\b(href|src)="([^"]*)"')
_TAG_RE = re.compile(r"(<[^>]+>)")
_LINKIFY_RE = re.compile(
    r"(https?://[^\s<>\"')]+[^\s<>\"')\.,;:!?])|([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
)


# --------------------------------------------------------------------------- helpers


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def inline(text: str) -> str:
    """Escape text, turning `code` spans into <code>."""
    out = []
    for part in re.split(r"(`[^`]+`)", text):
        if len(part) > 2 and part.startswith("`") and part.endswith("`"):
            out.append(f"<code>{esc(part[1:-1])}</code>")
        else:
            out.append(esc(part))
    return "".join(out)


def plain(text: str) -> str:
    """Text without Markdown code ticks (for titles, feeds and meta tags)."""
    return " ".join(text.replace("`", "").split())


def slugify(ident: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", ident).strip("-") or "entry"


def sev_class(text: str) -> str:
    m = _SEV_RE.match(text or "")
    return m.group(1).lower() if m else "na"


def fill(template: str, values: dict) -> str:
    """Single-pass {{name}} substitution (substituted text is never re-scanned)."""
    return _PLACEHOLDER_RE.sub(lambda m: str(values.get(m.group(1), "")), template)


def short(text: str, n: int = 160) -> str:
    """Collapse whitespace and truncate. Keeps backtick spans balanced for inline()."""
    text = " ".join(text.split())
    if len(text) > n:
        text = text[: n - 1].rstrip() + "\u2026"
        if text.count("`") % 2:
            text += "`"
    return text


def pretty_date(iso: str) -> str:
    """2026-12-18 -> December 18, 2026 (empty string if not a date)."""
    try:
        d = date.fromisoformat(iso)
    except ValueError:
        return ""
    return f"{d:%B} {d.day}, {d.year}"


def git_dates(root: Path, rel: str) -> tuple[str, str]:
    """(added, modified) as YYYY-MM-DD from git history, or ("", "") if unavailable."""
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "log", "--follow", "--format=%cs", "--", rel],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return "", ""
    if res.returncode != 0:
        return "", ""
    days = res.stdout.split()
    return (days[-1], days[0]) if days else ("", "")


def linkify(rendered: str) -> str:
    """Turn bare URLs and e-mail addresses in text into real links.

    Text inside <a>, <code>, <pre> and <script> is left alone.
    """
    out, skip = [], 0
    for part in _TAG_RE.split(rendered):
        if part.startswith("<"):
            m = re.match(r"<(/?)(a|code|pre|script)\b", part, re.IGNORECASE)
            if m:
                skip += -1 if m.group(1) else 1
                skip = max(skip, 0)
            out.append(part)
            continue
        if skip:
            out.append(part)
            continue

        def repl(m: re.Match) -> str:
            if m.group(1):
                url = m.group(1)
                return f'<a href="{url}">{url}</a>'
            mail = m.group(2)
            return f'<a href="mailto:{mail}">{mail}</a>'

        out.append(_LINKIFY_RE.sub(repl, part))
    return "".join(out)


def default_site_url(repo: str) -> str:
    """The standard GitHub Pages address for a repository."""
    owner, _, name = repo.partition("/")
    if name.lower() == f"{owner.lower()}.github.io":
        return f"https://{owner}.github.io"
    return f"https://{owner}.github.io/{name}"


# --------------------------------------------------------------------------- context


class Ctx:
    """Build-wide settings and lookups."""

    def __init__(self, repo: str, branch: str, base: str, site_url: str, built: str):
        self.repo = repo
        self.owner = repo.partition("/")[0]
        self.branch = branch
        self.repo_url = f"https://github.com/{repo}"
        self.author_url = f"https://github.com/{self.owner}"
        self.base = base if base.endswith("/") else base + "/"
        self.site_url = (site_url or default_site_url(repo)).rstrip("/")
        self.built = built
        self.pages: dict[str, str] = {}  # "reported/CVE-1.md" -> "reported/CVE-1.html"
        self.slugs: dict[tuple, str] = {}  # (section, id) -> file slug

    def abs(self, path: str) -> str:
        """Absolute URL of a site path. 'index.html' is the site root."""
        if path in ("", "index.html"):
            return self.site_url + "/"
        return f"{self.site_url}/{quote(path)}"

    def is_new(self, when: str) -> bool:
        try:
            age = date.fromisoformat(self.built) - date.fromisoformat(when)
        except ValueError:
            return False
        return 0 <= age.days <= NEW_DAYS


# --------------------------------------------------------------------------- markdown


def render_markdown(text: str, src_dir: str, root: str, ctx: Ctx) -> str:
    """Render Markdown to HTML and fix relative links.

    Links to other report files become site links; other relative links point at
    the file on GitHub, because the site only publishes rendered reports.
    """
    md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists", "nl2br"])
    rendered = linkify(md.convert(text))

    def fix(m: re.Match) -> str:
        attr, value = m.group(1), html.unescape(m.group(2))
        if not value or _URLISH_RE.match(value):
            return m.group(0)
        path, _, frag = value.partition("#")
        resolved = posixpath.normpath(posixpath.join(src_dir, path))
        if resolved.startswith(".."):
            return m.group(0)
        if attr == "href" and resolved in ctx.pages:
            new = root + quote(ctx.pages[resolved]) + (f"#{frag}" if frag else "")
        elif attr == "href":
            new = f"{ctx.repo_url}/blob/{ctx.branch}/{quote(resolved)}"
        else:
            new = f"{ctx.repo_url}/raw/{ctx.branch}/{quote(resolved)}"
        return f'{attr}="{esc(new)}"'

    return _ATTR_RE.sub(fix, rendered)


def readme_intro(readme: str) -> str:
    """The introductory text between the README title and its first rule."""
    lines = readme.splitlines()
    i = next((n for n, line in enumerate(lines) if line.startswith("# ")), -1)
    out = []
    for line in lines[i + 1 :]:
        if line.strip() == "---":
            break
        if "![" in line or "generated automatically" in line:
            continue
        out.append(line)
    return "\n".join(out).strip()


# --------------------------------------------------------------------------- head / SEO


def ld_script(obj: dict) -> str:
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/ld+json">{data}</script>'


def person_ld(ctx: Ctx) -> dict:
    return {"@type": "Person", "name": AUTHOR_NAME, "alternateName": ctx.owner, "url": ctx.author_url, "sameAs": [ctx.author_url]}


def website_ld(ctx: Ctx) -> dict:
    return {
        "@type": "WebSite",
        "@id": ctx.abs("") + "#website",
        "name": SITE_NAME,
        "url": ctx.abs(""),
        "description": SITE_DESCRIPTION,
        "inLanguage": "en",
        "publisher": person_ld(ctx),
    }


def breadcrumb_ld(ctx: Ctx, crumbs: list[tuple[str, str]]) -> dict:
    return {
        "@type": "BreadcrumbList",
        "itemListElement": [
            {"@type": "ListItem", "position": i, "name": name, "item": ctx.abs(path)}
            for i, (name, path) in enumerate(crumbs, 1)
        ],
    }


def head_extra(ctx: Ctx, *, path: str, title: str, description: str, og_type: str, ld: list[dict], robots: str) -> str:
    url = ctx.abs(path)
    image = ctx.abs(OG_IMAGE)
    alt = f"{SITE_NAME}: {TAGLINE}"
    parts = []
    if robots.startswith("index"):
        parts.append(f'<link rel="canonical" href="{esc(url)}">')
    parts += [
        f'<meta name="robots" content="{robots}">',
        f'<meta name="author" content="{esc(AUTHOR_NAME)}">',
        '<meta name="theme-color" content="#4d4d4d">',
        f'<meta property="og:site_name" content="{esc(SITE_NAME)}">',
        '<meta property="og:locale" content="en_US">',
        f'<meta property="og:type" content="{og_type}">',
        f'<meta property="og:title" content="{esc(title)}">',
        f'<meta property="og:description" content="{esc(description)}">',
        f'<meta property="og:url" content="{esc(url)}">',
        f'<meta property="og:image" content="{esc(image)}">',
        '<meta property="og:image:width" content="1200">',
        '<meta property="og:image:height" content="630">',
        f'<meta property="og:image:alt" content="{esc(alt)}">',
        '<meta name="twitter:card" content="summary_large_image">',
        f'<meta name="twitter:title" content="{esc(title)}">',
        f'<meta name="twitter:description" content="{esc(description)}">',
        f'<meta name="twitter:image" content="{esc(image)}">',
        f'<link rel="alternate" type="application/rss+xml" title="{esc(SITE_NAME)} (RSS)" href="{esc(ctx.abs("feed.xml"))}">',
        f'<link rel="alternate" type="application/feed+json" title="{esc(SITE_NAME)} (JSON Feed)" href="{esc(ctx.abs("feed.json"))}">',
    ]
    for obj in ld:
        parts.append(ld_script({"@context": "https://schema.org", **obj}))
    return "\n".join(parts)


# --------------------------------------------------------------------------- page pieces


def img(root: str, name: str, w: int, h: int, alt: str = "", cls: str = "", extra: str = "") -> str:
    c = f' class="{cls}"' if cls else ""
    return f'<img{c} src="{root}static/img/{name}" width="{w}" height="{h}" alt="{esc(alt)}"{extra}>'


def nav_html(root: str, current: str) -> str:
    items = [
        ("index.html", "Home", "home"),
        ("reported/index.html", "Reported CVEs", "reported"),
        ("advisories/index.html", "Security Advisories", "advisories"),
        ("patches/index.html", "Patched", "patches"),
        ("security.html", "Security Policy", "security"),
        ("content-removal.html", "Content Removal", "removal"),
    ]
    out = []
    for href, label, key in items:
        cur = ' aria-current="page"' if key == current else ""
        out.append(f'<li><a href="{root}{href}"{cur}>{label}</a></li>')
    return "".join(out)


def side_menu(root: str, ctx: Ctx, current: str) -> str:
    rows = []
    for s in SECTIONS:
        cur = ' aria-current="page"' if s["key"] == current else ""
        rows.append(
            f'<li><a href="{root}{s["key"]}/index.html"{cur}><span class="pm-label">{esc(s["title"])}</span>'
            f'{img(root, s["icon"], 32, 32)}</a></li>'
        )
    cur = ' aria-current="page"' if current == "security" else ""
    rows.append(
        f'<li><a href="{root}security.html"{cur}><span class="pm-label">Security Policy</span>'
        f'{img(root, "icon-lock.svg", 32, 32)}</a></li>'
    )
    text = (
        f'<li><a href="{root}content-removal.html">Content removal</a></li>'
        f'<li><a href="{root}sitemap.html">Sitemap</a></li>'
        f'<li><a href="{esc(ctx.repo_url)}">Source on GitHub</a></li>'
        f'<li><a href="{root}feed.xml">RSS feed</a></li>'
        f'<li><a href="{root}feed.json">JSON feed</a></li>'
    )
    return (
        '<aside class="side" aria-label="Site menu"><ul class="picmenu">'
        + "".join(rows)
        + f'</ul><ul class="textmenu">{text}</ul></aside>'
    )


def when_label(e: dict) -> str:
    return pretty_date(e["when"])


def alerts_list(entries: list, section: str, root: str, ctx: Ctx, limit: int = 5) -> str:
    items = []
    for e in entries[:limit]:
        href = f"{root}{section}/{quote(ctx.slugs[(section, e['id'])])}.html"
        new = img(root, "new.svg", 30, 12, "New", "newtag") if ctx.is_new(e["when"]) else ""
        dt = f' <span class="adate">({esc(when_label(e))})</span>' if e["when"] else ""
        items.append(
            f'<li><a class="aid" href="{href}">{esc(e["id"])}</a> {new}{dt}'
            f'<span class="adesc">{inline(short(e["description"], 120))}</span></li>'
        )
    return f'<ul class="alerts">{"".join(items)}</ul>'


def more_link(section: dict, root: str) -> str:
    return (
        f'<p class="more"><a href="{root}{section["key"]}/index.html">'
        f'{img(root, "more.svg", 44, 16, "More " + section["title"].lower())}</a></p>'
    )


def sev_cell(severity: str) -> str:
    return f'<span class="sev-{sev_class(severity)}">{esc(severity)}</span>'


def wrap_page(
    ctx: Ctx, *, title: str, description: str, root: str, current: str, body: str,
    path: str, og_type: str = "website", ld: list[dict] | None = None, robots: str = "index,follow,max-image-preview:large",
) -> str:
    base = (SITE_SRC / "templates" / "base.html").read_text(encoding="utf-8")
    description = short(plain(description))
    return fill(
        base,
        {
            "title": esc(title),
            "description": esc(description),
            "head_extra": head_extra(
                ctx, path=path, title=title, description=description, og_type=og_type, ld=ld or [], robots=robots
            ),
            "root": root,
            "repo_url": esc(ctx.repo_url),
            "nav": nav_html(root, current),
            "body": body,
            "built": ctx.built,
            "contact": CONTACT_EMAIL,
        },
    )


# --------------------------------------------------------------------------- pages


def build_home(ctx: Ctx, data: dict, readme: str) -> str:
    root = ""
    intro = render_markdown(readme_intro(readme), "", root, ctx)
    by = {s["key"]: s for s in SECTIONS}

    def block(key: str, heading: str, limit: int = 5) -> str:
        s = by[key]
        body = alerts_list(data[key], key, root, ctx, limit) if data[key] else '<p class="empty">No entries yet.</p>'
        return (
            f'<section><h2 class="sect">{img(root, s["icon"], 32, 32)}<span>{esc(heading)}</span></h2>'
            f"{body}{more_link(s, root)}</section>"
        )

    main = (
        f'<h1 class="welcome">{img(root, "icon-shield.svg", 32, 32)}<span>Welcome to {SITE_NAME}</span></h1>'
        f'<div class="intro">{intro}</div>'
        f'<div class="twocol"><div>{block("reported", "Latest Reported CVEs")}</div>'
        f'<div>{block("advisories", "Latest Security Advisories")}{block("patches", "Latest Patches", 3)}</div></div>'
        '<div class="twocol actions">'
        '<section><h2 class="sect">' + img(root, "icon-lock.svg", 32, 32) + "<span>Report a vulnerability</span></h2>"
        "<p>Found a security issue in one of my projects? The security policy has the contact e-mail address and PGP key.</p>"
        f'<p><a href="{root}security.html">{img(root, "button-report.svg", 196, 38, "Report a vulnerability")}</a></p></section>'
        '<section><h2 class="sect">' + img(root, "icon-doc.svg", 32, 32) + "<span>Subscribe</span></h2>"
        "<p>New entries are published as a feed. Add one of these to your feed reader.</p>"
        f'<p class="feedbtns"><a href="{root}feed.xml">{img(root, "feed-rss.svg", 62, 20, "RSS feed")}</a> '
        f'<a href="{root}feed.json">{img(root, "feed-json.svg", 62, 20, "JSON feed")}</a></p></section></div>'
    )
    body = f'<div class="cols">{side_menu(root, ctx, "home")}<main id="content" tabindex="-1">{main}</main></div>'
    title = f"{SITE_NAME}: vulnerability disclosures and security advisories"
    return wrap_page(
        ctx, title=title, description=SITE_DESCRIPTION, root=root, current="home", body=body, path="index.html",
        ld=[website_ld(ctx), {**person_ld(ctx), "@id": ctx.author_url + "#person"}],
    )


def build_list(ctx: Ctx, data: dict, section: dict) -> str:
    key = section["key"]
    root = "../"
    entries = data[key]
    sevs = sorted({sev_class(e["severity"]) for e in entries})
    options = "".join(f'<option value="{s}">{s.capitalize() if s != "na" else "N/A"}</option>' for s in sevs)
    if entries:
        rows = []
        for e in entries:
            slug = quote(ctx.slugs[(key, e["id"])])
            new = " " + img(root, "new.svg", 30, 12, "New", "newtag") if ctx.is_new(e["when"]) else ""
            rows.append(
                f'<tr data-sev="{sev_class(e["severity"])}"><td class="id"><a href="{slug}.html">{esc(e["id"])}</a>{new}</td>'
                f'<td>{inline(e["description"])}</td><td class="date">{esc(when_label(e))}</td>'
                f'<td class="sev">{sev_cell(e["severity"])}</td></tr>'
            )
        table = (
            '<div class="tablewrap"><table class="data"><thead><tr>'
            f'<th scope="col">{esc(section["id_header"])}</th><th scope="col">Description</th>'
            '<th scope="col">Date</th><th scope="col">Severity</th></tr></thead><tbody>'
            + "".join(rows)
            + "</tbody></table></div>"
            '<p id="filter-empty" class="empty" hidden>No entries match your search.</p>'
            '<p class="note">Date is the publication date when the entry states one, otherwise the day it was added to this archive.</p>'
        )
        toolbar = (
            '<div class="filterbar">'
            '<label for="filter-q">Search:</label>'
            '<input id="filter-q" type="search" autocomplete="off">'
            f'<label for="filter-sev">Severity:</label><select id="filter-sev"><option value="">All</option>{options}</select>'
            '<button type="button" id="filter-reset">Reset</button>'
            '<span id="filter-count" class="count" aria-live="polite"></span></div>'
        )
    else:
        table = '<p class="empty">No entries yet.</p>'
        toolbar = ""
    body = (
        f'<div class="cols">{side_menu(root, ctx, key)}<main id="content" tabindex="-1">'
        f'<p class="crumbs">You are here: <a href="../index.html">Home</a> &gt; {esc(section["title"])}</p>'
        f'<h1 class="welcome">{img(root, section["icon"], 32, 32)}<span>{esc(section["title"])}</span></h1>'
        f'<p class="page-lead">{esc(section["blurb"])}</p>{toolbar}{table}</main></div>'
    )
    path = f"{key}/index.html"
    item_list = {
        "@type": "ItemList",
        "numberOfItems": len(entries),
        "itemListElement": [
            {"@type": "ListItem", "position": i, "name": plain(f'{e["id"]}: {e["description"]}'),
             "url": ctx.abs(f'{key}/{ctx.slugs[(key, e["id"])]}.html')}
            for i, e in enumerate(entries, 1)
        ],
    }
    return wrap_page(
        ctx,
        title=f'{section["title"]} | {SITE_NAME}',
        description=section["blurb"],
        root=root, current=key, body=body, path=path,
        ld=[
            {"@type": "CollectionPage", "name": section["title"], "url": ctx.abs(path),
             "description": section["blurb"], "isPartOf": {"@id": ctx.abs("") + "#website"}, "mainEntity": item_list},
            breadcrumb_ld(ctx, [("Home", ""), (section["title"], path)]),
        ],
    )


def build_detail(ctx: Ctx, data: dict, section: dict, entry: dict, source: Path) -> str:
    key = section["key"]
    root = "../"
    text = source.read_text(encoding="utf-8")
    content = render_markdown(text, key, root, ctx)
    src_url = f"{ctx.repo_url}/blob/{ctx.branch}/{key}/{quote(source.name)}"
    meta = [
        (section["id_header"] if key != "advisories" else "Advisory", esc(entry["id"])),
        ("Severity", sev_cell(entry["severity"])),
    ]
    if entry["when"]:
        label = "Published" if entry["date"] else "Added to archive"
        meta.append((label, esc(when_label(entry))))
    meta.append(("Source file", f'<a href="{esc(src_url)}">View on GitHub</a>'))
    rows = "".join(f'<tr><th scope="row">{k}</th><td>{v}</td></tr>' for k, v in meta)
    slug = ctx.slugs[(key, entry["id"])]
    path = f"{key}/{slug}.html"
    body = (
        f'<div class="cols">{side_menu(root, ctx, key)}<main id="content" tabindex="-1">'
        f'<p class="crumbs">You are here: <a href="../index.html">Home</a> &gt; '
        f'<a href="index.html">{esc(section["title"])}</a> &gt; {esc(entry["id"])}</p>'
        f'<table class="meta"><tbody>{rows}</tbody></table><article class="prose">{content}</article></main></div>'
    )
    title = f'{entry["id"]}: {plain(short(entry["description"], 50))} | {SITE_NAME}'
    article = {
        "@type": "TechArticle",
        "headline": plain(f'{entry["id"]}: {entry["description"]}')[:110],
        "description": plain(entry["description"]),
        "url": ctx.abs(path),
        "mainEntityOfPage": ctx.abs(path),
        "inLanguage": "en",
        "author": person_ld(ctx),
        "publisher": person_ld(ctx),
        "isPartOf": {"@id": ctx.abs("") + "#website"},
        "image": ctx.abs(OG_IMAGE),
        "articleSection": section["title"],
    }
    if entry["date"]:
        article["datePublished"] = entry["date"]
    if entry["modified"]:
        article["dateModified"] = entry["modified"]
    return wrap_page(
        ctx, title=title, description=f'{entry["id"]}: {entry["description"]}. Severity: {entry["severity"]}.',
        root=root, current=key, body=body, path=path, og_type="article",
        ld=[article, breadcrumb_ld(ctx, [("Home", ""), (section["title"], f"{key}/index.html"), (entry["id"], path)])],
    )


def build_security(ctx: Ctx, data: dict, text: str) -> str:
    root = ""
    # The page supplies its own h1, so take the file's leading heading (if any) and use it as that h1.
    m = re.match(r"\A\s*#{1,2}[ \t]*(.+?)[ \t]*\n", text)
    heading = m.group(1) if m else "Security Policy"
    if m:
        text = text[m.end():]
    body = (
        f'<div class="cols">{side_menu(root, ctx, "security")}<main id="content" tabindex="-1">'
        '<p class="crumbs">You are here: <a href="index.html">Home</a> &gt; Security Policy</p>'
        f'<h1 class="welcome">{img(root, "icon-lock.svg", 32, 32)}<span>{esc(heading)}</span></h1>'
        f'<article class="prose">{render_markdown(text, "", root, ctx)}{removal_policy_html(ctx)}</article></main></div>'
    )
    return wrap_page(
        ctx, title=f"Security Policy | {SITE_NAME}", description="How to report a vulnerability responsibly: contact e-mail address and PGP key.",
        root=root, current="security", body=body, path="security.html",
        ld=[{"@type": "WebPage", "name": "Security Policy", "url": ctx.abs("security.html"),
             "isPartOf": {"@id": ctx.abs("") + "#website"}},
            breadcrumb_ld(ctx, [("Home", ""), ("Security Policy", "security.html")])],
    )


def removal_policy_html(ctx: Ctx, level: str = "h2") -> str:
    """Content removal policy text, shared by its own page and the Security Policy page.

    It points to the contact address shown in the page footer instead of repeating it.
    """
    return (
        f'<{level} id="content-removal">Content removal requests</{level}>'
        "<p>This site is a personal archive of vulnerability disclosures, security advisories and patches published by "
        f"{esc(AUTHOR_NAME)}. If you are named in an entry, or you maintain an affected product, you can ask for an entry to be "
        "corrected or removed.</p>"
        "<p>Send an e-mail to the contact address shown in the footer of every page and include:</p>"
        "<ul><li>the address (URL) of the page;</li>"
        "<li>what you want changed or removed;</li>"
        "<li>the reason, for example inaccurate details, a fix that makes the entry outdated, or a privacy concern;</li>"
        "<li>how to reach you, and your connection to the product or entry.</li></ul>"
        "<p>Each request is read and reviewed by the site owner. An entry is corrected, updated or removed when the request "
        "is justified. Entries are generated from the files in the "
        f'<a href="{esc(ctx.repo_url)}">source repository</a>, so the change is made there and the site rebuilds itself.</p>'
    )


def build_removal(ctx: Ctx, data: dict) -> str:
    root = ""
    body = (
        f'<div class="cols">{side_menu(root, ctx, "removal")}<main id="content" tabindex="-1">'
        '<p class="crumbs">You are here: <a href="index.html">Home</a> &gt; Content Removal</p>'
        f'<h1 class="welcome">{img(root, "icon-doc.svg", 32, 32)}<span>Content Removal Policy</span></h1>'
        f'<article class="prose">{removal_policy_html(ctx)}'
        '<p>To report a security problem in one of my projects, use the <a href="security.html">Security Policy</a> instead.</p>'
        "</article></main></div>"
    )
    return wrap_page(
        ctx, title=f"Content Removal Policy | {SITE_NAME}",
        description="How to ask for an entry on this site to be corrected or removed, and what to include in the request.",
        root=root, current="removal", body=body, path="content-removal.html",
        ld=[{"@type": "WebPage", "name": "Content Removal Policy", "url": ctx.abs("content-removal.html"),
             "isPartOf": {"@id": ctx.abs("") + "#website"}},
            breadcrumb_ld(ctx, [("Home", ""), ("Content Removal Policy", "content-removal.html")])],
    )


def build_sitemap_page(ctx: Ctx, data: dict) -> str:
    root = ""
    groups = []
    for s in SECTIONS:
        links = "".join(
            f'<li><a href="{s["key"]}/{quote(ctx.slugs[(s["key"], e["id"])])}.html">{esc(e["id"])}</a> '
            f'- {inline(short(e["description"], 100))}</li>'
            for e in data[s["key"]]
        )
        groups.append(f'<h2><a href="{s["key"]}/index.html">{esc(s["title"])}</a></h2><ul>{links}</ul>')
    body = (
        f'<div class="cols">{side_menu(root, ctx, "sitemap")}<main id="content" tabindex="-1">'
        '<p class="crumbs">You are here: <a href="index.html">Home</a> &gt; Sitemap</p>'
        '<h1 class="welcome"><span>Sitemap</span></h1>'
        '<p><a href="security.html">Security Policy</a> | <a href="content-removal.html">Content Removal Policy</a></p>'
        '<p>Machine-readable versions: <a href="sitemap.xml">sitemap.xml</a>, <a href="feed.xml">RSS feed</a>, '
        '<a href="feed.json">JSON feed</a>.</p>'
        f'<article class="prose">{"".join(groups)}</article></main></div>'
    )
    return wrap_page(
        ctx, title=f"Sitemap | {SITE_NAME}", description="Every page on this site.",
        root=root, current="sitemap", body=body, path="sitemap.html",
    )


def build_404(ctx: Ctx, data: dict) -> str:
    root = ctx.base  # 404 is served from any path, so use absolute links
    body = (
        '<div class="cols one"><main id="content" tabindex="-1"><h1 class="welcome"><span>Page not found</span></h1>'
        '<p>The page you requested does not exist or has moved.</p>'
        f'<p><a href="{root}index.html">Go to the home page</a> or '
        f'<a href="{root}sitemap.html">browse the sitemap</a>.</p></main></div>'
    )
    return wrap_page(
        ctx, title=f"Page not found | {SITE_NAME}", description="Page not found.",
        root=root, current="", body=body, path="404.html", robots="noindex,follow",
    )


# --------------------------------------------------------------------------- feeds & sitemap


def feed_items(ctx: Ctx, data: dict) -> list[dict]:
    items = []
    for s in SECTIONS:
        for e in data[s["key"]]:
            path = f'{s["key"]}/{ctx.slugs[(s["key"], e["id"])]}.html'
            items.append(
                {
                    "id": e["id"],
                    "url": ctx.abs(path),
                    "title": plain(f'{e["id"]}: {e["description"]}'),
                    "summary": plain(f'{e["description"]} Severity: {e["severity"]}.'),
                    "section": s["title"],
                    "severity": e["severity"],
                    "when": e["when"],
                    "modified": e["modified"],
                }
            )
    items.sort(key=lambda i: (i["when"], i["id"]), reverse=True)
    return items[:FEED_LIMIT]


def rfc822(day: str) -> str:
    d = date.fromisoformat(day)
    return format_datetime(datetime(d.year, d.month, d.day, tzinfo=timezone.utc), usegmt=True)


def build_rss(ctx: Ctx, items: list[dict]) -> str:
    x = xml_escape
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
        "<channel>",
        f"<title>{x(SITE_NAME)}</title>",
        f"<link>{x(ctx.abs(''))}</link>",
        f"<description>{x(SITE_DESCRIPTION)}</description>",
        "<language>en</language>",
        f"<lastBuildDate>{rfc822(ctx.built)}</lastBuildDate>",
        "<generator>scripts/build_site.py</generator>",
        f'<atom:link href="{x(ctx.abs("feed.xml"))}" rel="self" type="application/rss+xml"/>',
    ]
    for i in items:
        out.append("<item>")
        out.append(f"<title>{x(i['title'])}</title>")
        out.append(f"<link>{x(i['url'])}</link>")
        out.append(f'<guid isPermaLink="true">{x(i["url"])}</guid>')
        if i["when"]:
            out.append(f"<pubDate>{rfc822(i['when'])}</pubDate>")
        out.append(f"<category>{x(i['section'])}</category>")
        out.append(f"<description>{x(i['summary'])}</description>")
        out.append("</item>")
    out += ["</channel>", "</rss>", ""]
    return "\n".join(out)


def build_json_feed(ctx: Ctx, items: list[dict]) -> str:
    feed = {
        "version": "https://jsonfeed.org/version/1.1",
        "title": SITE_NAME,
        "home_page_url": ctx.abs(""),
        "feed_url": ctx.abs("feed.json"),
        "description": SITE_DESCRIPTION,
        "language": "en",
        "authors": [{"name": AUTHOR_NAME, "url": ctx.author_url}],
        "items": [],
    }
    for i in items:
        item = {
            "id": i["url"],
            "url": i["url"],
            "title": i["title"],
            "summary": i["summary"],
            "content_text": i["summary"],
            "tags": [i["section"], i["severity"]],
        }
        if i["when"]:
            item["date_published"] = f'{i["when"]}T00:00:00Z'
        if i["modified"]:
            item["date_modified"] = f'{i["modified"]}T00:00:00Z'
        feed["items"].append(item)
    return json.dumps(feed, ensure_ascii=False, indent=2) + "\n"


def build_sitemap_xml(ctx: Ctx, pages: list[tuple[str, str]]) -> str:
    urls = []
    for path, lastmod in pages:
        lm = f"<lastmod>{lastmod}</lastmod>" if lastmod else ""
        urls.append(f"<url><loc>{xml_escape(ctx.abs(path))}</loc>{lm}</url>")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + "".join(urls) + "</urlset>\n"
    )


# --------------------------------------------------------------------------- build


def prepare_out(out: Path) -> None:
    if out.exists():
        if not (out / MARKER).exists() and any(out.iterdir()):
            raise SystemExit(f"Refusing to clear {out}: not a previous site build (no {MARKER}).")
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / MARKER).write_text("generated by scripts/build_site.py\n", encoding="utf-8")


def write(out: Path, rel: str, content: str) -> None:
    target = out / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")


def build(root_dir: Path, out: Path, ctx: Ctx) -> dict:
    """Build the whole site. Returns {section: [entries]} for callers/tests."""
    data: dict[str, list] = {}
    sources: dict[tuple, Path] = {}
    ctx.slugs, ctx.pages = {}, {}
    for s in SECTIONS:
        folder = root_dir / s["key"]
        data[s["key"]] = ur.collect_entries(folder)
        used: set[str] = set()
        for e in data[s["key"]]:
            slug = base = slugify(e["id"])
            n = 2
            while slug.lower() in used:
                slug, n = f"{base}-{n}", n + 1
            used.add(slug.lower())
            ctx.slugs[(s["key"], e["id"])] = slug
            ctx.pages[f'{s["key"]}/{e["id"]}.md'] = f'{s["key"]}/{slug}.html'
            src = next(p for p in folder.iterdir() if p.is_file() and p.stem == e["id"] and p.suffix.lower() == ".md")
            sources[(s["key"], e["id"])] = src
            e["added"], e["modified"] = git_dates(root_dir, f'{s["key"]}/{src.name}')
            e["when"] = e["date"] or e["added"]
        # Newest first by real date; entries without any date keep the README order.
        data[s["key"]].sort(key=lambda e: e["when"], reverse=True)

    prepare_out(out)
    shutil.copytree(SITE_SRC / "static", out / "static")
    shutil.copy2(SITE_SRC / "static" / "favicon.ico", out / "favicon.ico")

    readme = (root_dir / "README.md").read_text(encoding="utf-8") if (root_dir / "README.md").exists() else ""
    security = (
        (root_dir / "SECURITY.md").read_text(encoding="utf-8")
        if (root_dir / "SECURITY.md").exists()
        else "# Security Policy\n"
    )

    newest = max((e["when"] for v in data.values() for e in v), default="")
    _, sec_mod = git_dates(root_dir, "SECURITY.md")
    pages: list[tuple[str, str]] = [("index.html", newest), ("security.html", sec_mod), ("sitemap.html", newest), ("content-removal.html", "")]
    write(out, "index.html", build_home(ctx, data, readme))
    write(out, "security.html", build_security(ctx, data, security))
    write(out, "sitemap.html", build_sitemap_page(ctx, data))
    write(out, "content-removal.html", build_removal(ctx, data))
    write(out, "404.html", build_404(ctx, data))
    for s in SECTIONS:
        entries = data[s["key"]]
        write(out, f'{s["key"]}/index.html', build_list(ctx, data, s))
        pages.append((f'{s["key"]}/index.html', max((e["when"] for e in entries), default="")))
        for e in entries:
            rel = f'{s["key"]}/{ctx.slugs[(s["key"], e["id"])]}.html'
            write(out, rel, build_detail(ctx, data, s, e, sources[(s["key"], e["id"])]))
            pages.append((rel, e["modified"] or e["when"]))

    items = feed_items(ctx, data)
    write(out, "feed.xml", build_rss(ctx, items))
    write(out, "feed.json", build_json_feed(ctx, items))
    write(out, "sitemap.xml", build_sitemap_xml(ctx, pages))
    write(out, "robots.txt", f"User-agent: *\nAllow: /\n\nSitemap: {ctx.abs('sitemap.xml')}\n")
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root")
    p.add_argument("--out", type=Path, default=None, help="output directory (default: <root>/_site)")
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO), help="owner/name")
    p.add_argument("--branch", default="main")
    p.add_argument("--base", default=os.environ.get("SITE_BASE", "/"), help="URL path prefix (used by 404.html)")
    p.add_argument("--site-url", default=os.environ.get("SITE_URL", ""), help="absolute site URL (default: the repo's github.io address)")
    args = p.parse_args(argv)

    out = args.out or (args.root / "_site")
    built = os.environ.get("BUILD_DATE") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    ctx = Ctx(args.repo, args.branch, args.base, args.site_url, built)
    data = build(args.root, out, ctx)
    counts = ", ".join(f"{len(v)} {k}" for k, v in data.items())
    print(f"Built site in {out} ({counts}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
