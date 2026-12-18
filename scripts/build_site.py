#!/usr/bin/env python3
"""Build the static GitHub Pages site from the repository content.

Sources (nothing is hardcoded; files are discovered dynamically):
    reported/*.md     -> Reported CVEs
    advisories/*.md   -> Security Advisories
    patches/*.md      -> Patched
    README.md         -> intro text on the home page
    SECURITY.md       -> security policy / contact page
    site/             -> templates and static assets

Output goes to _site/ (git-ignored) and is deployed by
.github/workflows/pages.yml.

Usage:
    python scripts/build_site.py
    python scripts/build_site.py --out _site --repo owner/name --site-url https://owner.github.io/name
"""

from __future__ import annotations

import argparse
import html
import os
import posixpath
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import markdown

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_readme as ur  # noqa: E402  (shared discovery + sorting logic)

REPO_ROOT = ur.REPO_ROOT
SITE_SRC = REPO_ROOT / "site"
DEFAULT_REPO = "0x5t4l1n/CVE"
MARKER = ".cve-site-build"

SECTIONS = (
    {
        "key": "reported",
        "title": "Reported CVEs",
        "id_header": "CVE",
        "blurb": "Vulnerabilities discovered and reported by Stalin S. that have an assigned CVE ID.",
    },
    {
        "key": "advisories",
        "title": "Security Advisories",
        "id_header": "Advisory",
        "blurb": "Public advisories (GHSA, vendor advisories and similar) that do not have a CVE ID.",
    },
    {
        "key": "patches",
        "title": "Patched",
        "id_header": "CVE",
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


# --------------------------------------------------------------------------- markdown


class Ctx:
    """Build-wide settings and lookups."""

    def __init__(self, repo: str, branch: str, base: str, site_url: str, built: str):
        self.repo = repo
        self.branch = branch
        self.repo_url = f"https://github.com/{repo}"
        self.base = base if base.endswith("/") else base + "/"
        self.site_url = site_url.rstrip("/")
        self.built = built
        self.pages: dict[str, str] = {}  # "reported/CVE-1.md" -> "reported/CVE-1.html"
        self.slugs: dict[tuple, str] = {}  # (section, id) -> file slug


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


# --------------------------------------------------------------------------- pages


def nav_html(root: str, current: str) -> str:
    items = [
        ("index.html", "Home", "home"),
        ("reported/index.html", "Reported CVEs", "reported"),
        ("advisories/index.html", "Security Advisories", "advisories"),
        ("patches/index.html", "Patched", "patches"),
        ("security.html", "Security Policy", "security"),
    ]
    out = []
    for href, label, key in items:
        cur = ' aria-current="page"' if key == current else ""
        out.append(f'<li><a href="{root}{href}"{cur}>{label}</a></li>')
    return "".join(out)


def quick_links(root: str, ctx: Ctx, current: str) -> str:
    def li(href: str, label: str, key: str = "") -> str:
        cur = ' aria-current="page"' if key and key == current else ""
        return f'<li><a href="{href}"{cur}>{esc(label)}</a></li>'

    items = [li(f"{root}index.html", "Home", "home")]
    items += [li(f"{root}{s['key']}/index.html", s["title"], s["key"]) for s in SECTIONS]
    items += [
        li(f"{root}security.html", "Security policy", "security"),
        li(f"{root}sitemap.html", "Sitemap", "sitemap"),
        li(ctx.repo_url, "Source on GitHub"),
    ]
    return (
        '<aside aria-label="Quick links"><div class="box"><h2>Quick Links</h2>'
        f'<ul class="menu">{"".join(items)}</ul></div></aside>'
    )


def latest_box(title: str, entries: list, section: str, root: str, ctx: Ctx, limit: int = 5) -> str:
    if not entries:
        return f'<div class="box"><h2>{esc(title)}</h2><div class="box-body">No entries yet.</div></div>'
    items = []
    for e in entries[:limit]:
        href = f"{root}{section}/{quote(ctx.slugs[(section, e['id'])])}.html"
        date = f" ({esc(e['date'])})" if e["date"] else ""
        items.append(
            f'<li><a href="{href}">{esc(e["id"])}</a>{date}'
            f'<span class="desc">{inline(short(e["description"], 110))}</span></li>'
        )
    return (
        f'<div class="box"><h2>{esc(title)}</h2><ul class="newlist">{"".join(items)}</ul>'
        f'<div class="more"><a href="{root}{section}/index.html">More...</a></div></div>'
    )


def wrap_page(ctx: Ctx, *, title: str, description: str, root: str, current: str, body: str) -> str:
    base = (SITE_SRC / "templates" / "base.html").read_text(encoding="utf-8")
    return fill(
        base,
        {
            "title": esc(title),
            "description": esc(short(description.replace("`", ""))),
            "root": root,
            "repo_url": ctx.repo_url,
            "nav": nav_html(root, current),
            "body": body,
            "built": ctx.built,
        },
    )


def sev_cell(severity: str) -> str:
    return f'<span class="sev-{sev_class(severity)}">{esc(severity)}</span>'


def build_home(ctx: Ctx, data: dict, readme: str) -> str:
    root = ""
    intro = render_markdown(readme_intro(readme), "", root, ctx)
    glance = "".join(
        f'<tr><td><a href="{s["key"]}/index.html">{esc(s["title"])}</a></td><td>{len(data[s["key"]])}</td></tr>'
        for s in SECTIONS
    )
    center = (
        '<section class="box" aria-labelledby="about"><h2 id="about">About this site</h2>'
        f'<div class="box-body prose-inline">{intro}</div></section>'
        '<section class="box" aria-labelledby="glance"><h2 id="glance">Contents at a glance</h2>'
        '<div class="box-body"><table class="data"><thead><tr><th scope="col">Section</th>'
        f'<th scope="col">Entries</th></tr></thead><tbody>{glance}</tbody></table></div></section>'
        '<section class="box" aria-labelledby="report"><h2 id="report">Report a vulnerability</h2><div class="box-body">'
        "<p>Found a security issue in one of my projects? Please report it responsibly. "
        'The <a href="security.html">security policy</a> has the contact e-mail address and PGP key.</p></div></section>'
    )
    right = (
        latest_box("Latest Reported CVEs", data["reported"], "reported", root, ctx)
        + latest_box("Latest Security Advisories", data["advisories"], "advisories", root, ctx)
        + latest_box("Latest Patches", data["patches"], "patches", root, ctx)
    )
    body = (
        '<div class="cols">'
        + quick_links(root, ctx, "home")
        + f'<main id="content" tabindex="-1">{center}</main>'
        + f'<aside aria-label="Latest entries">{right}</aside></div>'
    )
    return wrap_page(
        ctx,
        title="CVE Research: vulnerability disclosures and security advisories",
        description="CVE disclosures, security advisories and patches by Stalin S.",
        root=root,
        current="home",
        body=body,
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
            date = f'<td>{esc(e["date"])}</td>' if key == "advisories" else ""
            rows.append(
                f'<tr data-sev="{sev_class(e["severity"])}"><td class="id"><a href="{slug}.html">{esc(e["id"])}</a></td>'
                f'<td>{inline(e["description"])}</td>{date}<td class="sev">{sev_cell(e["severity"])}</td></tr>'
            )
        head_date = '<th scope="col">Published</th>' if key == "advisories" else ""
        table = (
            '<div class="tablewrap"><table class="data"><thead><tr>'
            f'<th scope="col">{esc(section["id_header"])}</th><th scope="col">Description</th>{head_date}'
            '<th scope="col">Severity</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table></div>"
            '<p id="filter-empty" class="empty" hidden>No entries match your search.</p>'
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
        '<div class="cols two">'
        + quick_links(root, ctx, key)
        + '<main id="content" tabindex="-1">'
        f'<p class="crumbs">You are here: <a href="../index.html">Home</a> &gt; {esc(section["title"])}</p>'
        f'<h1 class="page-title">{esc(section["title"])}</h1><p class="page-lead">{esc(section["blurb"])}</p>'
        f"{toolbar}{table}</main></div>"
    )
    return wrap_page(
        ctx,
        title=f'{section["title"]}: CVE Research',
        description=section["blurb"],
        root=root,
        current=key,
        body=body,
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
    if entry["date"]:
        meta.append(("Published", esc(entry["date"])))
    meta.append(("Source file", f'<a href="{esc(src_url)}">View on GitHub</a>'))
    rows = "".join(f'<tr><th scope="row">{k}</th><td>{v}</td></tr>' for k, v in meta)
    body = (
        '<div class="cols two">'
        + quick_links(root, ctx, key)
        + '<main id="content" tabindex="-1">'
        f'<p class="crumbs">You are here: <a href="../index.html">Home</a> &gt; '
        f'<a href="index.html">{esc(section["title"])}</a> &gt; {esc(entry["id"])}</p>'
        f'<table class="meta"><tbody>{rows}</tbody></table><article class="prose">{content}</article></main></div>'
    )
    return wrap_page(
        ctx,
        title=f'{entry["id"]}: {entry["description"]}'.replace("`", ""),
        description=entry["description"],
        root=root,
        current=key,
        body=body,
    )


def build_security(ctx: Ctx, data: dict, text: str) -> str:
    root = ""
    body = (
        '<div class="cols two">'
        + quick_links(root, ctx, "security")
        + '<main id="content" tabindex="-1">'
        '<p class="crumbs">You are here: <a href="index.html">Home</a> &gt; Security Policy</p>'
        f'<article class="prose">{render_markdown(text, "", root, ctx)}</article></main></div>'
    )
    return wrap_page(
        ctx,
        title="Security Policy: CVE Research",
        description="How to report a vulnerability responsibly.",
        root=root,
        current="security",
        body=body,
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
        '<div class="cols two">'
        + quick_links(root, ctx, "sitemap")
        + '<main id="content" tabindex="-1"><h1 class="page-title">Sitemap</h1>'
        f'<article class="prose">{"".join(groups)}</article></main></div>'
    )
    return wrap_page(
        ctx, title="Sitemap: CVE Research", description="All pages on this site.",
        root=root, current="sitemap", body=body,
    )


def build_404(ctx: Ctx, data: dict) -> str:
    root = ctx.base  # 404 is served from any path, so use absolute links
    body = (
        '<div class="cols one"><main id="content" tabindex="-1"><div class="box">'
        '<h2>Page not found</h2><div class="box-body"><p>The page you requested does not exist or has moved.</p>'
        f'<p><a href="{root}index.html">Go to the home page</a></p></div></div></main></div>'
    )
    return wrap_page(
        ctx, title="Page not found: CVE Research", description="Page not found.",
        root=root, current="", body=body,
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
            sources[(s["key"], e["id"])] = next(
                p for p in folder.iterdir() if p.is_file() and p.stem == e["id"] and p.suffix.lower() == ".md"
            )

    prepare_out(out)
    shutil.copytree(SITE_SRC / "static", out / "static")

    readme = (root_dir / "README.md").read_text(encoding="utf-8") if (root_dir / "README.md").exists() else ""
    security = (
        (root_dir / "SECURITY.md").read_text(encoding="utf-8")
        if (root_dir / "SECURITY.md").exists()
        else "# Security Policy\n"
    )

    write(out, "index.html", build_home(ctx, data, readme))
    write(out, "security.html", build_security(ctx, data, security))
    write(out, "sitemap.html", build_sitemap_page(ctx, data))
    write(out, "404.html", build_404(ctx, data))
    pages = ["index.html", "security.html", "sitemap.html"]
    for s in SECTIONS:
        write(out, f'{s["key"]}/index.html', build_list(ctx, data, s))
        pages.append(f'{s["key"]}/index.html')
        for e in data[s["key"]]:
            rel = f'{s["key"]}/{ctx.slugs[(s["key"], e["id"])]}.html'
            write(out, rel, build_detail(ctx, data, s, e, sources[(s["key"], e["id"])]))
            pages.append(rel)

    if ctx.site_url:
        urls = "".join(f"<url><loc>{esc(ctx.site_url + '/' + quote(p))}</loc></url>" for p in pages)
        write(
            out,
            "sitemap.xml",
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>\n',
        )
        write(out, "robots.txt", f"User-agent: *\nAllow: /\nSitemap: {ctx.site_url}/sitemap.xml\n")
    else:
        write(out, "robots.txt", "User-agent: *\nAllow: /\n")
    return data


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root")
    p.add_argument("--out", type=Path, default=None, help="output directory (default: <root>/_site)")
    p.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO), help="owner/name")
    p.add_argument("--branch", default="main")
    p.add_argument("--base", default=os.environ.get("SITE_BASE", "/"), help="URL path prefix (used by 404.html)")
    p.add_argument("--site-url", default=os.environ.get("SITE_URL", ""), help="absolute site URL (enables sitemap.xml)")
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
