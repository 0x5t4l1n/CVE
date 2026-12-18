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
    rendered = md.convert(text)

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
        li(ctx.repo_url, "Source repository"),
        li("https://github.com/0x5t4l1n", "GitHub profile"),
    ]
    return (
        '<aside aria-label="Quick links"><div class="panel"><h2>Quick links</h2>'
        f'<ul class="linklist">{"".join(items)}</ul></div></aside>'
    )


def latest_panel(title: str, entries: list, section: str, root: str, ctx: Ctx, limit: int = 5) -> str:
    if not entries:
        return f'<div class="panel"><h2>{esc(title)}</h2><div class="panel-body empty">No entries yet.</div></div>'
    items = []
    for e in entries[:limit]:
        href = f"{root}{section}/{quote(ctx.slugs[(section, e['id'])])}.html"
        items.append(
            f'<li><a class="id" href="{href}">{esc(e["id"])}</a>'
            f'<span class="desc">{inline(short(e["description"], 110))}</span></li>'
        )
    return (
        f'<div class="panel"><h2>{esc(title)}</h2><ul class="latest">{"".join(items)}</ul>'
        f'<div class="more"><a href="{root}{section}/index.html">[More &raquo;]</a></div></div>'
    )


def wrap_page(ctx: Ctx, *, title: str, description: str, root: str, current: str, body: str, ticker: str) -> str:
    base = (SITE_SRC / "templates" / "base.html").read_text(encoding="utf-8")
    return fill(
        base,
        {
            "title": esc(title),
            "description": esc(short(description.replace("`", ""))),
            "root": root,
            "repo_url": ctx.repo_url,
            "nav": nav_html(root, current),
            "ticker": ticker,
            "body": body,
            "built": ctx.built,
        },
    )


def ticker_html(data: dict, ctx: Ctx) -> str:
    parts = []
    for section in ("advisories", "reported"):
        if data[section]:
            e = data[section][0]
            href = f"{ctx.slugs[(section, e['id'])]}.html"
            parts.append(
                f'<a href="{section}/{quote(href)}">{esc(e["id"])}</a> &mdash; {inline(short(e["description"], 90))}'
            )
    # The ticker lives on every page, so links are made absolute to the site base.
    text = " &nbsp;|&nbsp; ".join(parts) or "Welcome to CVE Research."
    return text.replace('href="', f'href="{ctx.base}')


def recent_table(data: dict, ctx: Ctx, limit: int = 6) -> str:
    entries = data["reported"][:limit]
    if not entries:
        return ""
    rows = "".join(
        f'<tr><td class="id"><a href="reported/{quote(ctx.slugs[("reported", e["id"])])}.html">{esc(e["id"])}</a></td>'
        f'<td>{inline(e["description"])}</td>'
        f'<td class="sev"><span class="badge sev-{sev_class(e["severity"])}">{esc(e["severity"])}</span></td></tr>'
        for e in entries
    )
    return (
        '<section class="panel" aria-labelledby="recent"><h2 id="recent">Recent disclosures</h2>'
        '<div class="tablewrap"><table class="data"><thead><tr><th scope="col">CVE</th>'
        '<th scope="col">Description</th><th scope="col">Severity</th></tr></thead>'
        f"<tbody>{rows}</tbody></table></div>"
        '<div class="more"><a href="reported/index.html">[More &raquo;]</a></div></section>'
    )


def build_home(ctx: Ctx, data: dict, readme: str) -> str:
    root = ""
    intro = render_markdown(readme_intro(readme), "", root, ctx)
    stats = "".join(
        f'<a class="stat" href="{s["key"]}/index.html"><b>{len(data[s["key"]])}</b><span>{esc(s["title"])}</span></a>'
        for s in SECTIONS
    )
    center = (
        f'<div class="stats">{stats}</div>'
        '<section class="panel" aria-labelledby="about"><h2 id="about">About this site</h2>'
        f'<div class="panel-body prose-inline">{intro}</div></section>'
        + recent_table(data, ctx)
        + '<section class="panel"><h2>Report a vulnerability</h2><div class="panel-body">'
        "<p>Found a security issue in one of my projects? Please report it responsibly. "
        f'See the <a href="security.html">security policy</a> for the contact address and PGP key.</p></div></section>'
    )
    right = (
        latest_panel("Latest reported CVEs", data["reported"], "reported", root, ctx)
        + latest_panel("Latest security advisories", data["advisories"], "advisories", root, ctx)
        + latest_panel("Latest patches", data["patches"], "patches", root, ctx)
    )
    body = (
        '<div class="wrap layout">'
        + quick_links(root, ctx, "home")
        + f'<main id="content" tabindex="-1">{center}</main>'
        + f'<aside aria-label="Latest">{right}</aside></div>'
    )
    return wrap_page(
        ctx,
        title="CVE Research \u2014 Vulnerability disclosures & security advisories",
        description="CVE disclosures, security advisories and patches by Stalin S.",
        root=root,
        current="home",
        body=body,
        ticker=ticker_html(data, ctx),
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
            sc = sev_class(e["severity"])
            date = f'<td>{esc(e["date"])}</td>' if key == "advisories" else ""
            rows.append(
                f'<tr data-sev="{sc}"><td class="id"><a href="{slug}.html">{esc(e["id"])}</a></td>'
                f'<td>{inline(e["description"])}</td>{date}'
                f'<td class="sev"><span class="badge sev-{sc}">{esc(e["severity"])}</span></td></tr>'
            )
        head_date = "<th scope=\"col\">Published</th>" if key == "advisories" else ""
        table = (
            '<div class="tablewrap"><table class="data"><thead><tr>'
            f'<th scope="col">{esc(section["id_header"])}</th><th scope="col">Description</th>{head_date}'
            '<th scope="col">Severity</th></tr></thead><tbody>' + "".join(rows) + "</tbody></table>"
            '<div id="filter-empty" class="empty" hidden>No entries match your filter.</div></div>'
        )
        toolbar = (
            '<div class="toolbar">'
            '<input id="filter-q" type="search" aria-label="Filter entries" placeholder="Filter by ID, product or keyword" autocomplete="off">'
            f'<select id="filter-sev" aria-label="Severity"><option value="">All severities</option>{options}</select>'
            '<span id="filter-count" class="count" aria-live="polite"></span></div>'
        )
    else:
        table = '<div class="panel"><div class="panel-body empty">No entries yet.</div></div>'
        toolbar = ""
    body = (
        '<div class="wrap layout two">'
        + quick_links(root, ctx, key)
        + '<main id="content" tabindex="-1">'
        f'<p class="breadcrumb"><a href="../index.html">Home</a><span aria-hidden="true">/</span>{esc(section["title"])}</p>'
        f'<h1 class="page-title">{esc(section["title"])}</h1><p class="page-lead">{esc(section["blurb"])}</p>'
        f"{toolbar}{table}</main></div>"
    )
    return wrap_page(
        ctx,
        title=f'{section["title"]} \u2014 CVE Research',
        description=section["blurb"],
        root=root,
        current=key,
        body=body,
        ticker=ticker_html(data, ctx),
    )


def build_detail(ctx: Ctx, data: dict, section: dict, entry: dict, source: Path) -> str:
    key = section["key"]
    root = "../"
    sc = sev_class(entry["severity"])
    text = source.read_text(encoding="utf-8")
    content = render_markdown(text, key, root, ctx)
    src_url = f"{ctx.repo_url}/blob/{ctx.branch}/{key}/{quote(source.name)}"
    meta = [
        (section["id_header"] if key != "advisories" else "Advisory", esc(entry["id"])),
        ("Severity", f'<span class="badge sev-{sc}">{esc(entry["severity"])}</span>'),
    ]
    if entry["date"]:
        meta.append(("Published", esc(entry["date"])))
    meta.append(("Source", f'<a href="{esc(src_url)}">View on GitHub</a>'))
    dl = "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in meta)
    body = (
        '<div class="wrap layout two">'
        + quick_links(root, ctx, key)
        + '<main id="content" tabindex="-1">'
        f'<p class="breadcrumb"><a href="../index.html">Home</a><span aria-hidden="true">/</span>'
        f'<a href="index.html">{esc(section["title"])}</a><span aria-hidden="true">/</span>{esc(entry["id"])}</p>'
        f'<dl class="meta">{dl}</dl><article class="prose">{content}</article></main></div>'
    )
    return wrap_page(
        ctx,
        title=f'{entry["id"]} \u2014 {entry["description"]}'.replace("`", ""),
        description=entry["description"],
        root=root,
        current=key,
        body=body,
        ticker=ticker_html(data, ctx),
    )


def build_security(ctx: Ctx, data: dict, text: str) -> str:
    root = ""
    body = (
        '<div class="wrap layout two">'
        + quick_links(root, ctx, "security")
        + '<main id="content" tabindex="-1">'
        '<p class="breadcrumb"><a href="index.html">Home</a><span aria-hidden="true">/</span>Security Policy</p>'
        f'<article class="prose">{render_markdown(text, "", root, ctx)}</article></main></div>'
    )
    return wrap_page(
        ctx,
        title="Security Policy \u2014 CVE Research",
        description="How to report a vulnerability responsibly.",
        root=root,
        current="security",
        body=body,
        ticker=ticker_html(data, ctx),
    )


def build_sitemap_page(ctx: Ctx, data: dict) -> str:
    root = ""
    groups = []
    for s in SECTIONS:
        links = "".join(
            f'<li><a href="{s["key"]}/{quote(ctx.slugs[(s["key"], e["id"])])}.html">{esc(e["id"])}</a> '
            f'&mdash; {inline(short(e["description"], 100))}</li>'
            for e in data[s["key"]]
        )
        groups.append(f'<h2><a href="{s["key"]}/index.html">{esc(s["title"])}</a></h2><ul>{links}</ul>')
    body = (
        '<div class="wrap layout two">'
        + quick_links(root, ctx, "sitemap")
        + '<main id="content" tabindex="-1"><h1 class="page-title">Sitemap</h1>'
        f'<article class="prose">{"".join(groups)}</article></main></div>'
    )
    return wrap_page(
        ctx, title="Sitemap \u2014 CVE Research", description="All pages on this site.",
        root=root, current="sitemap", body=body, ticker=ticker_html(data, ctx),
    )


def build_404(ctx: Ctx, data: dict) -> str:
    root = ctx.base  # 404 is served from any path, so use absolute links
    body = (
        '<div class="wrap layout one"><main id="content" tabindex="-1"><div class="panel">'
        '<h2>Page not found</h2><div class="panel-body"><p>The page you requested does not exist or has moved.</p>'
        f'<p><a class="btn" href="{root}index.html">Go to the home page</a></p></div></div></main></div>'
    )
    return wrap_page(
        ctx, title="Page not found \u2014 CVE Research", description="Page not found.",
        root=root, current="", body=body, ticker=ticker_html(data, ctx),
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
    security = (root_dir / "SECURITY.md").read_text(encoding="utf-8") if (root_dir / "SECURITY.md").exists() else "# Security Policy\n"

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
