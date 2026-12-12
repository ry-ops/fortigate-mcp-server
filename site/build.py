"""Build the GitHub Pages site: python3 site/build.py [OUTDIR] (default: _site).

Two pages and the files search and answer engines read:

- index.html: the landing page. Its words come from README.md (summary, what makes it different,
  see it work, quick start, free license, several FortiGates, zero to firewall, safety model,
  field notes, compatibility, FAQ), its numbers from the tool registry and its prompts and
  resources from fortigate_mcp/extras.py, so the site can't drift from the repository.
- tools/index.html: every tool, searchable, generated from the registry like the README catalog.
- JSON-LD (one @graph per page), llms.txt, llms-full.txt, tools.json, sitemap.xml, robots.txt,
  site.webmanifest, 404.html, the ry-ops mark as favicon and the social card (site/og.png).

python3 site/build.py --og redraws site/og.png from site/art.py (needs rsvg-convert) and stamps
site/og.json with the counts on it; tests/test_site.py fails when the stamp is out of date.
The .github/workflows/pages.yml workflow runs the build and deploys the result.
site/PLAYBOOK.md says how the site is put together and what each new ry-ops site must match.
"""

from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _p in (ROOT, ROOT / "scripts", HERE):
    sys.path.insert(0, str(_p))

import art  # noqa: E402
import gen_tool_catalog as G  # noqa: E402

from fortigate_mcp import __version__, extras, registry  # noqa: E402

SITE = "https://ry-ops.github.io/fortigate-mcp-server/"
REPO = "https://github.com/ry-ops/fortigate-mcp-server"
BLOB = REPO + "/blob/main/"
RAW = "https://raw.githubusercontent.com/ry-ops/fortigate-mcp-server/main/"
NAME = "fortigate-mcp-server"
SLUG = "ry-ops/fortigate-mcp-server"
BRAND = "ry-ops"
BRAND_URL = "https://ry-ops.dev"
TITLE = "fortigate-mcp-server: audit, troubleshoot and run a FortiGate from Claude"
PROXMOX = "https://github.com/ry-ops/proxmox-mcp-server"
STAR = (
    '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
    '<path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9z"/></svg>'
)
PRESET = ["firewall", "nat", "logs"]  # the README's FORTIGATE_TOOLSETS example

# README anchors that have a home on this page; any other #anchor links to the README.
ANCHORS = {
    "quick-start": "quick-start", "see-it-work": "audit", "tools": "tools", "safety-model": "safety",
    "faq": "faq", "zero-to-firewall": "zero", "fortios-76-field-notes": "notes",
    "built-for-the-free-license": "license", "several-fortigates": "devices", "running-over-http": "http",
    "compatibility": "compat", "1-create-an-api-token-on-the-fortigate": "step-1",
    "2-add-it-to-claude-code": "step-2",
}  # fmt: skip


def version() -> str:
    m = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M)
    assert m and m.group(1) == __version__, "pyproject.toml and fortigate_mcp.__version__ disagree"
    return m.group(1)


# --- README sections ---------------------------------------------------------------------------


def section(readme: str, heading: str) -> str:
    """The body of the ## section whose heading contains heading, up to the next ## heading."""
    m = re.search(rf"^## [^\n]*{re.escape(heading)}[^\n]*\n(.*?)(?=^## |\Z)", readme, re.M | re.S)
    assert m, f"README has no section {heading!r}"
    return m.group(1)


def subsection(readme: str, heading: str) -> str:
    """The body of the ### section whose heading contains heading, up to the next ## or ###."""
    m = re.search(rf"^### [^\n]*{re.escape(heading)}[^\n]*\n(.*?)(?=^###? |\Z)", readme, re.M | re.S)
    assert m, f"README has no subsection {heading!r}"
    return m.group(1)


def no_images(md: str) -> str:
    """Drop the README's centred image paragraphs: the site draws its own art."""
    return re.sub(r'^<p align="center"><img [^\n]*</p>\n?', "", md, flags=re.M)


def summary(readme: str) -> tuple[str, str]:
    """The README's opening: the bold sentence and the line under it."""
    m = re.search(r'<p align="center"><b>(.+?)</b><br>\s*(.+?)</p>', readme, re.S)
    assert m, "README lost its opening sentence"
    return re.sub(r"\s+", " ", m.group(1)).strip(), re.sub(r"\s+", " ", m.group(2)).strip()


def about(readme: str) -> str:
    """The README's first prose paragraph, which says what the server is and does."""
    m = re.search(r"^\*\*fortigate-mcp-server\*\* is an open-source .+$", readme, re.M)
    assert m, "README lost its opening paragraph"
    return m.group(0)


def faq(readme: str) -> list[tuple[str, str]]:
    items = re.findall(r"^### (.+?)\n(.*?)(?=^### |\Z)", section(readme, "FAQ"), re.M | re.S)
    out = [(q.strip(), a.strip()) for q, a in items]
    assert out, "README FAQ is empty"
    return out


def table(md: str) -> list[list[str]]:
    """The rows of the first Markdown table in md, header row first, separator dropped."""
    rows: list[list[str]] = []
    for line in md.splitlines():
        if not line.startswith("|"):
            if rows:
                break
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
        if not all(re.fullmatch(r":?-+:?", c) for c in cells):
            rows.append([c.replace("\\|", "|") for c in cells])
    assert len(rows) > 1, "no table found"
    return rows


def bullets(md: str) -> list[tuple[str, str]]:
    """Top-level '- **Title.** text' bullets, as (title, text)."""
    out = [(m.group(1), m.group(2)) for m in re.finditer(r"^- \*\*(.+?)\.\*\*\s*(.+)$", md, re.M)]
    assert out, "no bullets found"
    return out


def items(md: str) -> list[str]:
    """Every top-level '- ' bullet, whole."""
    out = re.findall(r"^- (.+)$", md, re.M)
    assert out, "no list found"
    return out


def asks(readme: str) -> list[str]:
    """The example questions under 'Quick start > 3. Ask'."""
    out = re.findall(r'^- \*"(.+?)"\*', subsection(readme, "3. Ask"), re.M)
    assert out, "README lost its example questions"
    return out


def zero_steps(readme: str) -> list[tuple[str, str]]:
    out = re.findall(r"^\d\. \*\*(.+?)\.\*\* (.+)$", section(readme, "Zero to firewall"), re.M)
    assert len(out) == 5, "README zero to firewall lost its five steps"
    return out


def readme_alt(readme: str, name: str) -> str:
    m = re.search(rf'<img src="docs/{re.escape(name)}\.svg" alt="([^"]*)"', readme)
    assert m, f"README has no image docs/{name}.svg"
    return html.unescape(m.group(1))


# --- Markdown: the parts the README uses ---------------------------------------------------------

ITALIC = r"(?<![*\w])\*(?![\s*])(.+?)(?<![\s*])\*(?![*\w])"


def _link(url: str, depth: int = 0) -> str:
    if url.startswith(("http://", "https://")):
        return url
    if url.startswith("#"):
        home = ANCHORS.get(url[1:])
        return "../" * depth + "#" + home if home else REPO + url
    if url.endswith("/") or "." not in url.rsplit("/", 1)[-1]:
        return REPO + "/tree/main/" + url.rstrip("/")
    return BLOB + url


def inline(md: str, depth: int = 0) -> str:
    """Inline Markdown to HTML: code spans, bold, italics and links. Everything else is escaped."""
    codes: list[str] = []

    def stash(m: re.Match) -> str:
        codes.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00{len(codes) - 1}\x00"

    s = re.sub(r"`([^`]+)`", stash, md)
    s = html.escape(s, quote=False)
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(ITALIC, r"<em>\1</em>", s)
    s = re.sub(
        r"\[([^\]]+)\]\(([^)\s]+)\)",
        lambda m: f'<a href="{html.escape(_link(html.unescape(m.group(2)), depth))}">{m.group(1)}</a>',
        s,
    )
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], s)


def plain(md: str) -> str:
    """Markdown to plain text, for JSON-LD, llms.txt and meta tags."""
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", md)
    s = s.replace("**", "").replace("`", "")
    s = re.sub(ITALIC, r"\1", s)
    return re.sub(r"\s+", " ", s).strip()


def blocks(md: str) -> str:
    """Block Markdown to HTML: paragraphs, lists, fenced code, quotes and <details> blocks."""
    lines, out, i = md.strip("\n").split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith("```"):
            lang, j = line[3:].strip(), i + 1
            while not lines[j].startswith("```"):
                j += 1
            code = html.escape("\n".join(lines[i + 1 : j]))
            cls = f' class="language-{lang}"' if lang else ""
            out.append(f"<pre><code{cls}>{code}</code></pre>")
            i = j + 1
        elif line.startswith("<details"):
            m = re.match(r"<details><summary>(?:<b>)?(.+?)(?:</b>)?</summary>\s*$", line)
            assert m, f"details block without a summary: {line!r}"
            j = i + 1
            while not lines[j].startswith("</details>"):
                j += 1
            out.append(
                f'<details class="opt"><summary>{inline(m.group(1))}</summary>'
                f"<div>{blocks(chr(10).join(lines[i + 1 : j]))}</div></details>"
            )
            i = j + 1
        elif line.startswith("> "):
            j = i
            while j < len(lines) and lines[j].startswith(">"):
                j += 1
            text = " ".join(x[1:].strip() for x in lines[i:j])
            out.append(f'<blockquote class="note"><p>{inline(text)}</p></blockquote>')
            i = j
        elif line.startswith("- "):
            j, lis = i, []
            while j < len(lines) and (lines[j].startswith("- ") or lines[j].startswith("  ")):
                if lines[j].startswith("- "):
                    lis.append(lines[j][2:])
                else:
                    lis[-1] += " " + lines[j].strip()
                j += 1
            out.append('<ul class="ul">' + "".join(f"<li>{inline(x)}</li>" for x in lis) + "</ul>")
            i = j
        else:
            j = i
            while (
                j < len(lines)
                and lines[j].strip()
                and not lines[j].startswith(("```", "<details", "> ", "- "))
            ):
                j += 1
            out.append(f"<p>{inline(' '.join(lines[i:j]))}</p>")
            i = j
    return "\n".join(out)


def quick_start(readme: str) -> tuple[str, list[tuple[str, str, str]]]:
    """The quick start as (intro html, [(step title, step html, step plain text)])."""
    body = section(readme, "Quick start")
    parts = re.split(r"^### (\d)\. (.+)\n", body, flags=re.M)
    steps = []
    for k in range(1, len(parts), 3):
        title, md = parts[k + 1].strip(), parts[k + 2]
        if title == "Ask":
            # The example questions get their own list; keep the lines around them.
            md = re.sub(r'^- \*"(.+?)"\*(.*)$', "", md, flags=re.M)
            qs = "".join(f"<li>{html.escape(q)}</li>" for q in asks(readme))
            head, _, tail = md.strip().partition("\n\n")
            html_ = f'{blocks(head)}<ul class="asks">{qs}</ul>{blocks(tail)}'
        else:
            html_ = blocks(md)
        first = plain(md.strip().split("\n\n")[0])
        steps.append((title, html_, first))
    assert len(steps) == 3, "README quick start lost its numbered steps"
    return blocks(parts[0]), steps


# --- Data from the registry ----------------------------------------------------------------------

AREA_ORDER = list(G.TITLES)  # catalog order


def title_of(ts: str) -> str:
    return plain(G.TITLES[ts])


def tools() -> list[dict]:
    out = []
    for ts in AREA_ORDER:
        for t in registry.TOOLSETS[ts].TOOLS:
            k = registry.kind(t["name"], t["inputSchema"])
            ann = registry.annotations(t["name"], t["inputSchema"])
            out.append(
                {
                    "name": t["name"],
                    "toolset": ts,
                    "area": title_of(ts),
                    "kind": k,
                    "destructive": bool(ann.destructive_hint) and k != "read",
                    "listed_read_only": k != "write",
                    "optional": ts in registry.OPTIONAL,
                    "required": list(t["inputSchema"].get("required", [])),
                    "summary": G.first_sentence(t["description"]).replace("\\|", "|"),
                }
            )
    return out


ROWS = tools()
BY_NAME = {r["name"]: r for r in ROWS}
TOTAL = len(ROWS)
AREAS = len(AREA_ORDER)
READ_ONLY = sum(r["listed_read_only"] for r in ROWS)
PRESET_N = sum(r["toolset"] in PRESET for r in ROWS)
PER_SET = {ts: sum(r["toolset"] == ts for r in ROWS) for ts in AREA_ORDER}
PER_SET_RO = {ts: sum(r["toolset"] == ts and r["listed_read_only"] for r in ROWS) for ts in AREA_ORDER}
RESOURCES = extras.RESOURCES
PROMPTS = [p for p, _ in extras.PROMPTS.values()]

KINDS = {
    "read": ("read", "read"),
    "local": ("local file", "local"),
    "dry_run": ("dry run", "dry"),
    "write": ("write", "write"),
}


def kind(name: str) -> str:
    """A tool's label, from the same registry that gives the client its annotations."""
    r = BY_NAME[name]
    label, cls = KINDS[r["kind"]]
    tag = f'<span class="k {cls}">{label}</span>'
    if r["destructive"]:
        tag += '<span class="k destructive">destructive</span>'
    return tag


def call(name: str) -> str:
    assert name in BY_NAME, f"no tool {name}"
    return f'<span class="call"><code>{name}</code>{kind(name)}</span>'


# --- Shared page parts --------------------------------------------------------------------------

FONT = "fonts/schibsted-grotesk-latin-wght-normal.woff2"
ORG_ID = SITE + "#ry-ops"
ORG = {
    "@type": "Organization", "@id": ORG_ID, "name": BRAND, "url": BRAND_URL,
    "logo": {"@type": "ImageObject", "url": SITE + "ry-ops.png", "width": 512, "height": 512},
    "sameAs": ["https://github.com/ry-ops"],
}  # fmt: skip


def page_css() -> str:
    """style.css plus the diagrams' keyframes. Call after the art is drawn."""
    return (HERE / "style.css").read_text() + art.css()


def ld_script(graph: list[dict]) -> str:
    blob = json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False)
    # "</" can't appear inside a script element; JSON allows "<\/" for it.
    return '<script type="application/ld+json">' + blob.replace("</", "<\\/") + "</script>"


def head(
    *, title: str, desc: str, url: str, depth: int, graph: list[dict], og_alt: str, css: str, robots: str = ""
) -> str:
    up = "../" * depth
    css = css.replace("url(fonts/", f"url({up}fonts/")
    robots = robots or "index, follow, max-image-preview:large, max-snippet:-1"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}">
<link rel="canonical" href="{url}">
<meta name="robots" content="{robots}">
<meta name="author" content="{BRAND}">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f2f0e9">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#181715">
<meta property="og:type" content="website">
<meta property="og:site_name" content="{NAME} by {BRAND}">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="{html.escape(title)}">
<meta property="og:description" content="{html.escape(desc)}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}og.png">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="{html.escape(og_alt)}">
<meta property="og:logo" content="{SITE}ry-ops.png">
<meta property="article:author" content="{BRAND_URL}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{html.escape(title)}">
<meta name="twitter:description" content="{html.escape(desc)}">
<meta name="twitter:image" content="{SITE}og.png">
<meta name="twitter:image:alt" content="{html.escape(og_alt)}">
<link rel="icon" href="{up}favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="{up}ry-ops.png">
<link rel="manifest" href="{up}site.webmanifest">
<link rel="author" href="{BRAND_URL}">
<link rel="alternate" type="text/plain" title="llms.txt" href="{up}llms.txt">
<link rel="alternate" type="application/json" title="Every tool, as JSON" href="{up}tools.json">
<link rel="preload" href="{up}{FONT}" as="font" type="font/woff2" crossorigin>
<script>try{{var t=localStorage.getItem("theme");if(t)document.documentElement.dataset.theme=t;if(localStorage.getItem("motion")==="off")document.documentElement.classList.add("still")}}catch(e){{}}document.documentElement.classList.add("js")</script>
{ld_script(graph)}
<style>{css}</style>
<script src="{up}site.js" defer></script>
</head>"""


def header(depth: int) -> str:
    links = [
        ("#ask", "Ask it", True),
        ("#safety", "Safety", False),
        ("#license", "Free license", True),
        ("tools/", "Tools", False),
        ("#quick-start", "Install", False),
        ("#faq", "FAQ", True),
    ]
    out = []
    for href, label, opt in links:
        cur = ""
        if depth:
            href, cur = ("./", ' aria-current="page"') if href == "tools/" else ("../" + href, "")
        out.append(f'<li{" class=opt" if opt else ""}><a href="{href}"{cur}>{label}</a></li>')
    home = "../" if depth else "./"
    return f"""<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
<div class="wrap">
<a class="by" href="{BRAND_URL}" title="ry-ops.dev">{art.ryops("mark", "ry-ops")}</a>
<span class="sep" aria-hidden="true">/</span>
<a class="brand" href="{home}">{NAME}</a>
<nav aria-label="Main"><ul>
{chr(10).join(out)}
</ul></nav>
<a class="star" href="{REPO}" title="Star {NAME} on GitHub">{STAR}<span class="w">Star</span><span class="n" data-stars="{SLUG}"></span></a>
<button class="toggle" type="button" aria-label="Dark theme" aria-pressed="false">{art.SUN}{art.MOON}</button>
</div>
</header>"""


def share(url: str, text: str) -> str:
    """Plain share-intent links: no third-party scripts, nothing loads until someone clicks."""
    u, t = quote(url, safe=""), quote(text, safe="")
    links = [
        ("X", f"https://x.com/intent/tweet?text={t}&url={u}"),
        ("LinkedIn", f"https://www.linkedin.com/sharing/share-offsite/?url={u}"),
        ("Bluesky", f"https://bsky.app/intent/compose?text={t}%20{u}"),
        ("Hacker News", f"https://news.ycombinator.com/submitlink?u={u}&t={t}"),
        ("Reddit", f"https://www.reddit.com/submit?url={u}&title={t}"),
    ]
    a = "".join(
        f'<a href="{html.escape(h)}" target="_blank" rel="noopener noreferrer">{n}<span class="sr"> (opens in a new tab)</span></a>'
        for n, h in links
    )
    return (
        f'<aside class="share" aria-label="Share this page"><span class="lbl">Share</span>{a}'
        f'<button class="copylink" type="button" data-url="{url}">Copy link</button>'
        f'<button class="native" type="button" data-url="{url}">Share…</button>'
        f'<a class="star" href="{REPO}">{STAR}Star on GitHub<span class="n" data-stars="{SLUG}"></span></a></aside>'
    )


def footer(ver: str, depth: int, url: str = SITE, text: str = TITLE) -> str:
    up = "../" * depth
    docs = [
        ("Configuration", REPO + "#configuration"),
        ("Safety model", up + "#safety"),
        ("Checking an advisory", BLOB + "docs/threat-hunting.md"),
        ("Running over HTTP", up + "#http"),
        ("Architecture decisions", REPO + "/tree/main/docs/adr"),
        ("Tool catalog", REPO + "#tools"),
    ]
    project = [
        ("Releases", REPO + "/releases"),
        ("Changelog", BLOB + "CHANGELOG.md"),
        ("Security policy", BLOB + "SECURITY.md"),
        ("Roadmap", BLOB + "ROADMAP.md"),
        ("proxmox-mcp-server", PROXMOX),
    ]
    machine = [
        ("Every tool", up + "tools/" if depth == 0 else "./"),
        ("llms.txt", up + "llms.txt"),
        ("llms-full.txt", up + "llms-full.txt"),
        ("tools.json", up + "tools.json"),
        ("sitemap.xml", up + "sitemap.xml"),
    ]

    def col(title: str, links: list[tuple[str, str]]) -> str:
        lis = "".join(f'<li><a href="{h}">{t}</a></li>' for t, h in links)
        return f"<div><h2>{title}</h2><ul>{lis}</ul></div>"

    return f"""<footer>
<div class="wrap">
{share(url, text)}
<div class="cols">
<div class="me">
<a class="by big" href="{BRAND_URL}">{art.ryops("mark")}<span>ry-ops</span></a>
<p>Hi, I'm Ryan, and ry-ops is the name I make things under. I build small tools for the computers and gadgets I use and share them openly, so anyone can see how they work. {NAME} lets an AI assistant like Claude check and manage a FortiGate firewall, the box that guards a network, from security checkups to firewall rules. Fortinet makes FortiGate, but it doesn't make {NAME}. You'll find more of my work at <a href="{BRAND_URL}">ry-ops.dev</a>.</p>
<p>This page rebuilds itself from {NAME}'s own instructions and code every time I make a change, so it always matches the latest version. You're looking at version {ver}. It's free for anyone to use under the MIT license.</p>
</div>
{col("Docs", docs)}
{col("Project", project)}
{col("For machines", machine)}
</div>
<p class="legal"><a href="{BRAND_URL}">ry-ops.dev</a> · <a href="{REPO}">Source on GitHub</a> · Fortinet, FortiGate, FortiOS, FortiGuard, FortiCare and FortiCloud are trademarks of Fortinet, Inc. This project is independent and not affiliated with or endorsed by Fortinet.</p>
</div>
</footer>
</body>
</html>
"""


def site_nodes(desc: str) -> list[dict]:
    return [
        {"@type": "WebSite", "@id": SITE + "#website", "url": SITE, "name": NAME, "description": desc, "inLanguage": "en", "publisher": {"@id": ORG_ID}},
        ORG,
    ]  # fmt: skip


def fig(wide: str, narrow: str, cap: str = "", cls: str = "fig") -> str:
    c = f"<figcaption>{cap}</figcaption>" if cap else ""
    return f'<figure class="{cls}">{wide}{narrow}{c}</figure>'


# --- Landing page ----------------------------------------------------------------------------

DIFF_ICONS = {
    "A security review in one call": "audit",
    "Every FortiOS setting, not just the common ones": "schema",
    "Built for the free FortiGate-VM": "license",
    "It knows FortiOS 7.6's traps": "trap",
    "It speaks your infrastructure": "infra",
    "Safe by default": "shield",
    "Day-two operations with a safety net": "revisions",
    "One server, many FortiGates, local or remote": "devices",
    "Load only what you need": "toolsets",
    "Errors that explain": "error",
    "Tested against a real FortiGate": "tested",
}

# Five of the README's example questions, with the tools that answer them.
CHAT = [
    (
        "What's the license status, and how many policies can I still add?",
        ["get_license_status", "get_license_limits"],
    ),
    (
        "Show the firewall policies and how often each one is hit.",
        ["list_firewall_policies", "get_policy_stats"],
    ),
    ("Who is using the most bandwidth right now?", ["get_top_traffic"]),
    (
        "Would 10.0.0.5 reach 8.8.8.8 on port 443? Which policy and route would it use?",
        ["policy_lookup", "route_lookup"],
    ),
    (
        "What changed since the last saved config revision?",
        ["list_config_revisions", "diff_config_revisions"],
    ),
]


def tile_size(n: int) -> str:
    return "xl" if n >= 20 else "l" if n >= 12 else "m" if n >= 5 else "s"


def tool_map() -> str:
    tiles = []
    for ts in sorted(AREA_ORDER, key=lambda s: -PER_SET[s]):
        n, ro = PER_SET[ts], PER_SET_RO[ts]
        tiles.append(
            f'<a class="{tile_size(n)}" href="tools/#{ts}" data-set="{ts}" data-n="{n}" data-ro="{ro}">'
            f"<b>{n}</b><span>{html.escape(title_of(ts))}</span><small>{ts}</small></a>"
        )
    preset = ",".join(PRESET)
    chips = [
        ("Everything", 'data-sets=""', TOTAL, "default: every toolset", True),
        (preset, f'data-sets="{preset}"', PRESET_N, f"FORTIGATE_TOOLSETS={preset}", False),
        ("Read-only", 'data-sets="" data-ro', READ_ONLY, "FORTIGATE_READ_ONLY=true", False),
    ]
    buttons = "".join(
        f'<button class="chip" type="button" {a} data-total="{t}" data-env="{html.escape(e)}" '
        f'aria-pressed="{str(on).lower()}">{html.escape(label)}</button>'
        for label, a, t, e, on in chips
    )
    return f"""<div class="toolbar" role="group" aria-label="Preview FORTIGATE_TOOLSETS and read-only mode">
<span class="lbl">Load</span>{buttons}
<p class="sum" aria-live="polite"><b>{TOTAL}</b> tools · <span class="env">default: every toolset</span></p>
</div>
<nav class="map" aria-label="Tools by toolset">
{chr(10).join(tiles)}
</nav>"""


def landing(readme: str, ver: str) -> str:
    lede_b, lede_2 = summary(readme)
    desc = (
        f"Open-source MCP server that lets Claude and other AI assistants audit, troubleshoot and manage Fortinet "
        f"FortiGate firewalls: {TOTAL} tools for the FortiOS 7.6 REST API, a read-only mode, dry runs and checks "
        "before every write. Built on the free FortiGate-VM license."
    )
    diffs = bullets(section(readme, "What makes it different"))
    for t, _ in diffs:
        assert t in DIFF_ICONS, f"no icon for {t!r}"
    # The README talks about itself; on the site it's "the README".
    diffs = [(t, d.replace("this README says", "the README says")) for t, d in diffs]
    see = section(readme, "See it work")
    audit_txt = no_images(subsection(readme, "A security review in one call")).strip()
    audit_txt = re.sub(r'^\*"[^"]+"\*\s*', "", audit_txt).replace(
        " Above is a real run against the lab FortiGate.",
        " The diagram replays a real run against my lab FortiGate.",
    )
    assert see and "audit_hardening" in audit_txt
    trace_txt = no_images(subsection(readme, "Why is this traffic allowed")).strip()
    rails_txt = no_images(subsection(readme, "Guard rails before every write")).strip()
    rails_txt = rails_txt.replace(" See the [safety model](#safety-model).", "")
    safety = table(section(readme, "Safety model"))
    lic = no_images(section(readme, "Built for the free license"))
    lic_intro = lic.strip().split("\n\n")[0]
    lic_rows = table(lic)
    licensed = subsection(readme, "On a licensed FortiGate")
    licensed_intro = licensed.strip().split("\n\n")[0]
    licensed_items = items(licensed)
    licensed_note = re.search(r"^> .+$", licensed, re.M)
    assert licensed_note, "README lost its licensed-unit note"
    devices = no_images(section(readme, "Several FortiGates"))
    http = section(readme, "Running over HTTP")
    zero = no_images(section(readme, "Zero to firewall"))
    zero_intro = re.search(r"^With \[proxmox-mcp-server\].+$", zero, re.M)
    assert zero_intro, "README lost its zero to firewall intro"
    zsteps = zero_steps(readme)
    notes = items(section(readme, "FortiOS 7.6 field notes"))
    compat = table(section(readme, "Compatibility"))
    res = table(section(readme, "Resources and prompts"))
    qs_intro, steps = quick_start(readme)
    faqs = faq(readme)

    app_id, page_id = SITE + "#app", SITE + "#webpage"
    graph = [
        *site_nodes(desc),
        {
            "@type": "WebPage", "@id": page_id, "url": SITE, "name": TITLE, "description": desc, "inLanguage": "en",
            "isPartOf": {"@id": SITE + "#website"}, "about": {"@id": app_id}, "mainEntity": {"@id": app_id},
            "author": {"@id": ORG_ID}, "publisher": {"@id": ORG_ID},
            "primaryImageOfPage": {"@type": "ImageObject", "url": SITE + "og.png", "width": 1200, "height": 630},
            "dateModified": date.today().isoformat(),
            "speakable": {"@type": "SpeakableSpecification", "cssSelector": ["#top-h", ".hero .lede", ".what"]},
            "mentions": [
                {"@type": "Thing", "name": "Fortinet FortiGate", "sameAs": "https://en.wikipedia.org/wiki/Fortinet"},
                {"@type": "Thing", "name": "Model Context Protocol", "sameAs": "https://modelcontextprotocol.io"},
                {"@type": "SoftwareApplication", "name": "proxmox-mcp-server", "url": PROXMOX},
            ],
            "breadcrumb": {"@type": "BreadcrumbList", "itemListElement": [{"@type": "ListItem", "position": 1, "name": NAME, "item": SITE}]},
        },
        {
            "@type": "SoftwareApplication", "@id": app_id, "name": NAME, "alternateName": "FortiGate MCP Server",
            "description": plain(about(readme)), "url": SITE,
            "applicationCategory": "DeveloperApplication", "applicationSubCategory": "Model Context Protocol server",
            "operatingSystem": "Linux, macOS, Windows", "softwareVersion": ver,
            "softwareRequirements": "Python 3.10+ with uv; a FortiGate on FortiOS 7.6 and a REST API token",
            "license": "https://opensource.org/licenses/MIT", "isAccessibleForFree": True,
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            "downloadUrl": REPO + "/releases/latest", "installUrl": SITE + "#quick-start",
            "releaseNotes": BLOB + "CHANGELOG.md",
            "softwareHelp": {"@type": "CreativeWork", "url": REPO + "#configuration"},
            "image": SITE + "og.png", "screenshot": SITE + "og.png", "sameAs": [REPO],
            "author": {"@id": ORG_ID}, "publisher": {"@id": ORG_ID},
            "featureList": [
                f"{TOTAL} tools in {AREAS} toolsets for the FortiOS 7.6 REST API",
                f"{len(RESOURCES)} MCP resources and {len(PROMPTS)} prompts",
                *[f"{t}: {plain(d)}" for t, d in diffs],
            ],
            "keywords": "FortiGate, Fortinet, FortiOS, firewall, MCP, Model Context Protocol, Claude, AI assistant, "
            "network security, hardening audit, homelab",
        },
        {
            "@type": "SoftwareSourceCode", "@id": SITE + "#source", "name": NAME, "codeRepository": REPO,
            "programmingLanguage": {"@type": "ComputerLanguage", "name": "Python"}, "runtimePlatform": "Python 3.10+",
            "license": "https://opensource.org/licenses/MIT", "targetProduct": {"@id": app_id},
            "author": {"@id": ORG_ID}, "version": ver,
        },
        {
            "@type": "FAQPage", "@id": SITE + "#faq", "isPartOf": {"@id": page_id},
            "mainEntity": [
                {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": plain(a)}}
                for q, a in faqs
            ],
        },
        {
            "@type": "HowTo", "@id": SITE + "#quick-start", "name": "How to connect Claude to a FortiGate with fortigate-mcp-server",
            "description": "Create a REST API token on the FortiGate, add the server to Claude Code, and ask.",
            "tool": [{"@type": "HowToTool", "name": "Python 3.10+ with uv"}, {"@type": "HowToTool", "name": "A FortiGate on FortiOS 7.6"}],
            "step": [
                {"@type": "HowToStep", "position": i, "name": t, "text": p, "url": f"{SITE}#step-{i}"}
                for i, (t, _, p) in enumerate(steps, 1)
            ],
        },
        {
            "@type": "HowTo", "@id": SITE + "#zero", "name": "How to go from an empty Proxmox host to a working FortiGate firewall with Claude",
            "description": plain(zero_intro.group(0)),
            "step": [
                {"@type": "HowToStep", "position": i, "name": t, "text": plain(d), "url": f"{SITE}#zero-{i}"}
                for i, (t, d) in enumerate(zsteps, 1)
            ],
        },
    ]  # fmt: skip

    facts = [
        (TOTAL, "MCP tools"),
        (AREAS, "toolsets"),
        (READ_ONLY, "tools in read-only mode"),
        (len(RESOURCES), "resources"),
        (len(PROMPTS), "prompts"),
    ]
    fact_lis = "".join(f'<li><b data-count="{n}">{n}</b><span>{w}</span></li>' for n, w in facts)
    fact_lis += f"<li><b>v{ver}</b><span>latest release, MIT</span></li>"

    chat = "".join(
        f'<li><p class="q">{html.escape(q)}</p><div class="calls">{"".join(call(n) for n in names)}</div>'
        f'<p class="a">{html.escape(BY_NAME[names[0]]["summary"])}</p></li>'
        for q, names in CHAT
    )
    for q, _ in CHAT:
        assert q in asks(readme), f"chat question not in the README: {q}"
    questions = asks(readme)
    ticker = "".join(f"<li>{html.escape(a)}</li>" for a in questions)
    ticker += "".join(f'<li aria-hidden="true">{html.escape(a)}</li>' for a in questions)
    cards = "".join(
        f'<li><span class="n">{i:02d}</span>{art.icon(DIFF_ICONS[t])}<h3>{html.escape(t)}</h3><p>{inline(d)}</p></li>'
        for i, (t, d) in enumerate(diffs, 1)
    )
    safety_rows = "".join(
        f'<tr><th scope="row">{inline(a)}</th><td>{inline(b)}</td></tr>' for a, b in safety[1:]
    )
    lic_rows_html = "".join(
        f'<tr><th scope="row">{inline(a)}</th><td>{inline(b)}</td></tr>' for a, b in lic_rows[1:]
    )
    licensed_lis = "".join(f"<li>{inline(x)}</li>" for x in licensed_items)
    zero_lis = "".join(
        f'<li id="zero-{i}"><h3>{html.escape(t)}</h3><p>{inline(d)}</p></li>'
        for i, (t, d) in enumerate(zsteps, 1)
    )
    note_lis = "".join(f"<li>{inline(x)}</li>" for x in notes)
    compat_rows = "".join(
        f'<tr><th scope="row">{inline(a)}</th><td>{inline(b)}</td><td>{inline(c)}</td></tr>'
        for a, b, c in compat[1:]
    )
    res_rows = "".join(f'<tr><th scope="row">{inline(a)}</th><td>{inline(b)}</td></tr>' for a, b in res[1:])
    prompt_rows = "".join(
        f'<tr><th scope="row"><code>{html.escape(p.name)}</code></th><td>{html.escape(p.description or "")}</td></tr>'
        for p in PROMPTS
    )
    step_lis = "".join(
        f'<li id="step-{i}"><div><h3>{html.escape(t)}</h3>{b}</div></li>'
        for i, (t, b, _) in enumerate(steps, 1)
    )
    faq_items = "".join(f"<div><h3>{html.escape(q)}</h3><p>{inline(a)}</p></div>" for q, a in faqs)
    og_alt = (
        f"fortigate-mcp-server by ry-ops: audit, troubleshoot and run a FortiGate from Claude. {TOTAL} MCP tools in "
        f"{AREAS} toolsets, {READ_ONLY} of them in read-only mode, beside a hardening audit of a lab FortiGate-VM."
    )
    devices_blocks = blocks(devices.split("Every tool then takes")[0])
    devices_after = blocks("Every tool then takes" + devices.split("Every tool then takes")[1])
    css = None  # filled in once every diagram below is drawn

    body = f"""{{HEAD}}
{header(0)}
<main id="main">

<section class="hero" aria-labelledby="top-h">
<div class="wrap">
<span class="run"><b>000</b> / <a href="{BRAND_URL}">ry-ops</a> / {NAME} / v{ver}</span>
<h1 id="top-h">Let Claude audit and run your FortiGate, <em>with guard rails before every write.</em></h1>
<p class="lede">{html.escape(lede_b)} {html.escape(lede_2)}</p>
<ul class="cta">
<li><a class="btn on" href="#quick-start">Install it</a></li>
<li><a class="btn" href="{REPO}">{STAR}Star on GitHub<span class="n" data-stars="{SLUG}"></span></a></li>
<li><a class="btn" href="tools/">Browse all {TOTAL} tools</a></li>
</ul>
<figure class="heroart" id="audit">
{art.audit_wide()}
{art.audit_narrow()}
<button class="motion" type="button" aria-pressed="false">Pause motion</button>
</figure>
<p class="what">{inline(audit_txt)}</p>
<ul class="facts">{fact_lis}</ul>
<p class="what">{inline(about(readme))}</p>
</div>
</section>

<section class="band" id="ask" aria-labelledby="ask-h">
<div class="wrap">
<span class="run"><b>001</b> / Ask your firewall</span>
<div class="split">
<div>
<h2 id="ask-h">What can you ask it?</h2>
<p class="intro">Anything the FortiOS REST API can answer or change, in plain English. The assistant picks the tools. Each one is labelled read, local file, dry run or write, and flagged when it is destructive, so your client can auto-approve reads and ask you before changes.</p>
</div>
<ol class="chat" data-reveal aria-label="Five questions and the tools that answer them">{chat}</ol>
</div>
</div>
<div class="ticker"><ul aria-label="More things to ask">{ticker}</ul></div>
</section>

<section class="band alt" id="different" aria-labelledby="diff-h">
<div class="wrap">
<span class="run"><b>002</b> / What makes it different</span>
<h2 id="diff-h">Why this FortiGate MCP server?</h2>
<p class="intro">I built it against a real FortiGate-VM on the free license, so it knows where FortiOS 7.6 bites and checks before it writes. These are the {len(diffs)} things that set it apart.</p>
<ul class="cards" data-reveal>{cards}</ul>
</div>
</section>

<section class="band" id="trace" aria-labelledby="trace-h">
<div class="wrap">
<span class="run"><b>003</b> / Troubleshoot a flow</span>
<h2 id="trace-h">Why is this traffic allowed, or blocked?</h2>
<p class="intro">{inline(trace_txt)}</p>
{fig(art.trace_wide(), art.trace_narrow())}
</div>
</section>

<section class="band alt" id="safety" aria-labelledby="safety-h">
<div class="wrap">
<span class="run"><b>004</b> / Guard rails</span>
<h2 id="safety-h">How does it keep your firewall safe?</h2>
<p class="intro">{inline(rails_txt)}</p>
{fig(art.rails_wide(), art.rails_narrow())}
<h3 class="sub">The safety model, guard by guard</h3>
<table class="tbl stack">
<thead><tr><th scope="col">Guard</th><th scope="col">What it does</th></tr></thead>
<tbody>{safety_rows}</tbody>
</table>
<p style="margin-top:18px"><a href="{BLOB}SECURITY.md">Security policy</a></p>
</div>
</section>

<section class="band" id="license" aria-labelledby="lic-h">
<div class="wrap">
<span class="run"><b>005</b> / Built for the free license</span>
<h2 id="lic-h">Does it work on the free FortiGate-VM license?</h2>
<p class="intro">{inline(lic_intro)}</p>
{fig(art.meters_wide(), art.meters_narrow(), cls="fig bare")}
<table class="tbl stack">
<thead><tr><th scope="col">Limit</th><th scope="col">What the tools do</th></tr></thead>
<tbody>{lic_rows_html}</tbody>
</table>
<h3 class="sub">On a licensed FortiGate</h3>
<p class="intro" style="margin-top:14px">{inline(licensed_intro)}</p>
<ul class="ul">{licensed_lis}</ul>
<blockquote class="note"><p>{inline(licensed_note.group(0)[2:])}</p></blockquote>
</div>
</section>

<section class="band alt" id="tools" aria-labelledby="tools-h">
<div class="wrap">
<span class="run"><b>006</b> / {TOTAL} tools, {AREAS} toolsets</span>
<h2 id="tools-h">Which parts of FortiOS can it reach?</h2>
<p class="intro">Policies and objects, NAT, application control and profiles, routing, VLANs and zones, DNS and DHCP, IPsec and SD-WAN, admins and certificates, logs and live traffic, revisions and firmware, and any other setting through the schema-driven tools. Load only what you need with <code>FORTIGATE_TOOLSETS</code>, or turn on read-only mode and watch which tools stay.</p>
{tool_map()}
<p style="margin-top:22px"><a href="tools/">Search every tool</a> · <a href="tools.json">tools.json</a></p>
<h3 class="sub">Resources and prompts</h3>
<div class="split even">
<table class="tbl stack"><caption>{len(RESOURCES)} resources a client can attach without a tool call</caption><thead><tr><th scope="col">URI</th><th scope="col">What</th></tr></thead><tbody>{res_rows}</tbody></table>
<table class="tbl stack"><caption>{len(PROMPTS)} prompts for the common workflows</caption><thead><tr><th scope="col">Prompt</th><th scope="col">What it does</th></tr></thead><tbody>{prompt_rows}</tbody></table>
</div>
</div>
</section>

<section class="band" id="devices" aria-labelledby="dev-h">
<div class="wrap">
<span class="run"><b>007</b> / Several FortiGates</span>
<h2 id="dev-h">Can one server manage several FortiGates?</h2>
<div class="intro">{devices_blocks}</div>
{fig(art.fleet_wide(), art.fleet_narrow())}
<div class="intro" style="margin-top:26px">{devices_after}</div>
<h3 class="sub" id="http">Local or remote</h3>
<div class="intro" style="margin-top:14px">{blocks(http)}</div>
</div>
</section>

<section class="band alt" id="zero" aria-labelledby="zero-h">
<div class="wrap">
<span class="run"><b>008</b> / Zero to firewall</span>
<h2 id="zero-h">Can Claude build the firewall from nothing?</h2>
<p class="intro">{inline(zero_intro.group(0))}</p>
{fig(art.zero_wide(), art.zero_narrow(), cls="fig bare")}
<ol class="zsteps">{zero_lis}</ol>
</div>
</section>

<section class="band" id="notes" aria-labelledby="notes-h">
<div class="wrap">
<span class="run"><b>009</b> / FortiOS 7.6 field notes</span>
<h2 id="notes-h">What does FortiOS 7.6 get wrong?</h2>
<p class="intro">Things the server handles because they bit me on a real FortiGate-VM. Each one is checked before a request is sent, or handled for you.</p>
<ol class="notes">{note_lis}</ol>
</div>
</section>

<section class="band alt" id="quick-start" aria-labelledby="qs-h">
<div class="wrap">
<span class="run"><b>010</b> / Quick start</span>
<h2 id="qs-h">How do you install it?</h2>
<div class="intro">{qs_intro}</div>
<ol class="steps">{step_lis}</ol>
<h3 class="sub" id="compat">Compatibility</h3>
<table class="tbl stack">
<thead><tr><th scope="col"><span class="sr">Component</span></th><th scope="col">{inline(compat[0][1])}</th><th scope="col">{inline(compat[0][2])}</th></tr></thead>
<tbody>{compat_rows}</tbody>
</table>
</div>
</section>

<section class="band" id="faq" aria-labelledby="faq-h">
<div class="wrap">
<span class="run"><b>011</b> / FAQ</span>
<h2 id="faq-h">Questions people ask</h2>
<div class="faq">{faq_items}</div>
</div>
</section>

</main>
{footer(ver, 0)}"""
    css = page_css()
    return body.replace(
        "{HEAD}", head(title=TITLE, desc=desc, url=SITE, depth=0, graph=graph, og_alt=og_alt, css=css), 1
    )


# --- Tools page ------------------------------------------------------------------------------


def tools_page(ver: str, css: str) -> str:
    url = SITE + "tools/"
    title = f"All {TOTAL} fortigate-mcp-server tools, by FortiOS area"
    desc = (
        f"Search every tool in fortigate-mcp-server: {TOTAL} tools in {AREAS} toolsets for the FortiOS 7.6 REST API. "
        "What each one does, whether it reads, writes a local file, dry-runs or writes, whether it is destructive, "
        "and its required inputs."
    )
    by_set = {ts: [r for r in ROWS if r["toolset"] == ts] for ts in AREA_ORDER}
    graph = [
        *site_nodes(desc),
        {
            "@type": "CollectionPage", "@id": url + "#webpage", "url": url, "name": title, "description": desc,
            "inLanguage": "en", "isPartOf": {"@id": SITE + "#website"}, "about": {"@id": SITE + "#app"},
            "author": {"@id": ORG_ID}, "publisher": {"@id": ORG_ID},
            "breadcrumb": {"@type": "BreadcrumbList", "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": NAME, "item": SITE},
                {"@type": "ListItem", "position": 2, "name": "Tools", "item": url},
            ]},
            "mainEntity": {
                "@type": "ItemList", "numberOfItems": TOTAL,
                "itemListElement": [
                    {"@type": "ListItem", "position": i, "name": r["name"], "url": f"{url}#{r['name']}", "description": r["summary"]}
                    for i, r in enumerate(ROWS, 1)
                ],
            },
        },
    ]  # fmt: skip
    idx = "".join(
        f'<li><a href="#{ts}">{html.escape(title_of(ts))} <span>{PER_SET[ts]}</span></a></li>'
        for ts in AREA_ORDER
    )
    sections = []
    for ts in AREA_ORDER:
        trs = []
        for r in by_set[ts]:
            k = (
                KINDS[r["kind"]][1]
                + (" destructive" if r["destructive"] else "")
                + (" listed" if r["listed_read_only"] else "")
            )
            text = " ".join([r["name"], r["summary"], r["area"], ts, *r["required"]]).lower()
            req = " ".join(f"<code>{html.escape(x)}</code>" for x in r["required"])
            ro = "yes" if r["listed_read_only"] else "hidden"
            trs.append(
                f'<tr id="{r["name"]}" data-k="{k}" data-text="{html.escape(text)}">'
                f'<th scope="row"><a href="#{r["name"]}"><code>{r["name"]}</code></a></th><td>{kind(r["name"])}</td>'
                f'<td>{html.escape(r["summary"])}</td><td class="req">{req}</td><td class="off">{ro}</td></tr>'
            )
        opt = " · optional" if ts in registry.OPTIONAL else ""
        sections.append(
            f'<section class="area" id="{ts}" aria-labelledby="h-{ts}"><h2 id="h-{ts}">{html.escape(title_of(ts))} '
            f"<small>{ts} · {len(by_set[ts])} tools{opt}</small></h2>"
            '<table class="tbl stack tools"><thead><tr><th scope="col">Tool</th><th scope="col">Kind</th>'
            '<th scope="col">What it does</th><th scope="col">Required inputs</th><th scope="col">Read-only mode</th></tr></thead>'
            f"<tbody>{''.join(trs)}</tbody></table></section>"
        )
    reads = sum(r["kind"] == "read" for r in ROWS)
    destr = sum(r["destructive"] for r in ROWS)
    og_alt = f"fortigate-mcp-server by ry-ops: {TOTAL} MCP tools for FortiGate firewalls in {AREAS} toolsets."
    return f"""{head(title=title, desc=desc, url=url, depth=1, graph=graph, og_alt=og_alt, css=css)}
{header(1)}
<main id="main">
<section class="hero slim" aria-labelledby="top-h">
<div class="wrap">
<span class="run"><b>006</b> / <a href="../">{NAME}</a> / tools</span>
<h1 id="top-h">Every tool, <em>all {TOTAL} of them.</em></h1>
<p class="lede">{TOTAL} tools in {AREAS} toolsets. {reads} only read; {destr} change or remove something that exists. With <code>FORTIGATE_READ_ONLY=true</code> the server lists {READ_ONLY} of them and hides the rest. I generate this list from the same registry your MCP client sees.</p>
<ul class="legend" aria-label="Kinds">
<li><span class="k read">read</span>reads only</li>
<li><span class="k local">local file</span>writes a file on your machine, never the FortiGate</li>
<li><span class="k dry">dry run</span>shows its plan unless <code>dry_run=false</code></li>
<li><span class="k write">write</span>changes the FortiGate</li>
<li><span class="k destructive">destructive</span>changes or removes something that exists</li>
</ul>
<ul class="areaidx">{idx}</ul>
</div>
</section>
<div class="wrap">
<div class="filters" role="search">
<label class="sr" for="q">Search tools</label>
<input id="q" type="search" placeholder="Search: policy, vip, dhcp, ipsec…" autocomplete="off" spellcheck="false">
<div class="kinds" role="group" aria-label="Kind">
<button class="chip" type="button" data-kind="" aria-pressed="true">All</button>
<button class="chip" type="button" data-kind="listed" aria-pressed="false">Read-only mode</button>
<button class="chip" type="button" data-kind="read" aria-pressed="false">Reads</button>
<button class="chip" type="button" data-kind="dry" aria-pressed="false">Dry run</button>
<button class="chip" type="button" data-kind="write" aria-pressed="false">Writes</button>
<button class="chip" type="button" data-kind="destructive" aria-pressed="false">Destructive</button>
</div>
<p class="count" aria-live="polite">{TOTAL} tools</p>
</div>
{"".join(sections)}
<p class="none">No tool matches. Try fewer words.</p>
</div>
</main>
{footer(ver, 1, url, title)}"""


# --- Text files for answer engines --------------------------------------------------------------

DOCS = [
    ("README", "README.md", "quick start, configuration, safety model, field notes, FAQ"),
    ("Checking a FortiGate against a security advisory", "docs/threat-hunting.md", "hunting a published campaign with read-only tools"),
    ("Architecture", "docs/adr/0001-architecture.md", "how the server is put together"),
    ("License-aware tooling", "docs/adr/0002-license-aware-tooling.md", "evaluation and licensed FortiGates"),
    ("Changelog", "CHANGELOG.md", "what changed in each release"),
    ("Security policy", "SECURITY.md", "reporting vulnerabilities"),
]  # fmt: skip


def llms_txt(readme: str) -> str:
    b, line2 = summary(readme)
    lines = [
        f"# {NAME}",
        "",
        f"> {b} {line2}",
        "",
        plain(about(readme)),
        "",
        f"Made by ry-ops: {BRAND_URL}",
        "",
    ]
    lines += [
        "## Site",
        "",
        f"- [Landing page]({SITE}): what it does, the hardening audit, troubleshooting, guard rails, the free license, install steps, FAQ",
        f"- [Every tool]({SITE}tools/): searchable list of all {TOTAL} tools by toolset",
        f"- [tools.json]({SITE}tools.json): the same list as JSON",
        f"- [llms-full.txt]({SITE}llms-full.txt): differences, safety model, field notes, install steps, FAQ and every tool in one file",
        "",
        "## Docs",
        "",
    ]
    lines += [f"- [{t}]({RAW}{p}): {d}" for t, p, d in DOCS]
    lines += ["", "## FAQ", ""]
    lines += [f"- {q} {plain(a)}" for q, a in faq(readme)]
    lines += [
        "",
        "## Optional",
        "",
        f"- [proxmox-mcp-server]({PROXMOX}): deploys the FortiGate-VM this server manages",
        f"- [ry-ops.dev]({BRAND_URL}): the author's site",
        "",
    ]
    return "\n".join(lines)


def llms_full(readme: str, ver: str) -> str:
    b, line2 = summary(readme)
    out = [f"# {NAME} {ver}", "", f"> {b} {line2}", "", plain(about(readme)), ""]
    out += [f"Site: {SITE}", f"Source: {REPO}", f"Author: ry-ops, {BRAND_URL}", ""]
    out += ["## What makes it different", ""]
    out += [f"- {t}: {plain(d)}" for t, d in bullets(section(readme, "What makes it different"))]
    out += ["", "## Safety model", ""]
    out += [f"- {plain(a)}: {plain(c)}" for a, c in table(section(readme, "Safety model"))[1:]]
    out += ["", "## Free FortiGate-VM license", ""]
    out += [f"- {plain(a)}: {plain(c)}" for a, c in table(section(readme, "Built for the free license"))[1:]]
    out += ["", "## FortiOS 7.6 field notes", ""]
    out += [f"- {plain(x)}" for x in items(section(readme, "FortiOS 7.6 field notes"))]
    out += ["", "## Install", ""]
    _, steps = quick_start(readme)
    out += [f"{i}. {t}: {p}" for i, (t, _, p) in enumerate(steps, 1)]
    out += ["", "## Zero to firewall", ""]
    out += [f"{i}. {t}: {plain(d)}" for i, (t, d) in enumerate(zero_steps(readme), 1)]
    out += ["", "## FAQ", ""]
    for q, a in faq(readme):
        out += [f"### {q}", "", plain(a), ""]
    out += [
        "## Tools",
        "",
        "Kind is read, local (writes a local file), dry_run (shows its plan unless dry_run=false) or write. "
        "Hidden in read-only mode means FORTIGATE_READ_ONLY=true doesn't list the tool.",
        "",
    ]
    for ts in AREA_ORDER:
        mine = [r for r in ROWS if r["toolset"] == ts]
        out += [f"### {title_of(ts)} ({ts}, {len(mine)})", ""]
        for r in mine:
            extra = (", destructive" if r["destructive"] else "") + (
                "" if r["listed_read_only"] else ", hidden in read-only mode"
            )
            out.append(f"- {r['name']} ({r['kind']}{extra}): {r['summary']}")
        out.append("")
    return "\n".join(out)


def page_404(css: str) -> str:
    base = "/fortigate-mcp-server/"
    top = head(
        title=f"Not found · {NAME}", desc="This page doesn't exist.", url=SITE + "404.html", depth=0,
        graph=site_nodes("Not found"), og_alt=NAME, css=css, robots="noindex",
    )  # fmt: skip
    # GitHub serves 404.html for any missing path, so its links must not be relative.
    top = re.sub(r'(href|src)="(?!https?:|#|/)([^"]+)"', lambda m: f'{m.group(1)}="{base}{m.group(2)}"', top)
    top = top.replace("url(fonts/", f"url({base}fonts/")
    return f"""{top}
<body>
<main id="main" class="hero"><div class="wrap">
<span class="run"><b>404</b> / <a href="{BRAND_URL}">ry-ops</a> / {NAME}</span>
<h1>That page isn't here.</h1>
<p class="lede">Try the <a href="{base}">home page</a>, the <a href="{base}tools/">tool list</a> or the <a href="{REPO}">repository</a>.</p>
</div></main>
</body>
</html>
"""


def manifest() -> str:
    return json.dumps(
        {
            "name": NAME,
            "short_name": "fortigate-mcp",
            "description": "Audit, troubleshoot and run a FortiGate from Claude.",
            "start_url": SITE,
            "scope": SITE,
            "display": "browser",
            "background_color": "#f2f0e9",
            "theme_color": "#f2f0e9",
            "icons": [
                {"src": "ry-ops.png", "sizes": "512x512", "type": "image/png"},
                {"src": "favicon.svg", "sizes": "any", "type": "image/svg+xml"},
            ],
        },
        indent=1,
    )


# --- Social card ---------------------------------------------------------------------------------


def og_stamp() -> dict:
    return {"tools": TOTAL, "toolsets": AREAS, "read_only": READ_ONLY}


def draw_og() -> None:
    """Redraw site/og.png from the social card SVG. Needs rsvg-convert (librsvg2-bin)."""
    rsvg = shutil.which("rsvg-convert")
    assert rsvg, "install rsvg-convert (librsvg2-bin) to draw the social card"
    s = og_stamp()
    svg = art.social_card(s["tools"], s["toolsets"], s["read_only"])
    subprocess.run(
        [rsvg, "-w", "1200", "-h", "630", "-o", str(HERE / "og.png")], input=svg.encode(), check=True
    )
    (HERE / "og.json").write_text(json.dumps(s) + "\n")


# --- Build ---------------------------------------------------------------------------------------


def build(out: Path) -> None:
    readme = (ROOT / "README.md").read_text()
    ver = version()
    if out.exists():
        shutil.rmtree(out)
    (out / "tools").mkdir(parents=True)
    shutil.copytree(HERE / "fonts", out / "fonts")
    for name in ("site.js", "og.png", "ry-ops.png"):
        shutil.copy(HERE / name, out / name)
    shutil.copy(HERE / "ry-ops.svg", out / "favicon.svg")
    (out / "index.html").write_text(landing(readme, ver))
    css = page_css()
    (out / "tools" / "index.html").write_text(tools_page(ver, css))
    (out / "404.html").write_text(page_404(css))
    (out / "tools.json").write_text(
        json.dumps({"name": NAME, "version": ver, "site": SITE, "tools": ROWS}, indent=1) + "\n"
    )
    (out / "llms.txt").write_text(llms_txt(readme))
    (out / "llms-full.txt").write_text(llms_full(readme, ver))
    (out / "site.webmanifest").write_text(manifest() + "\n")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: {SITE}sitemap.xml\n")
    today = date.today().isoformat()
    urls = "".join(
        f"  <url><loc>{u}</loc><lastmod>{today}</lastmod></url>\n" for u in (SITE, SITE + "tools/")
    )
    (out / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n'
    )
    (out / ".nojekyll").write_text("")


if __name__ == "__main__":
    if sys.argv[1:] == ["--og"]:
        draw_og()
        print("drew", HERE / "og.png")
    else:
        target = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "_site"
        build(target)
        print("built", target)
