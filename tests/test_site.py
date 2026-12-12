"""The Pages site builds, and what it tells people, search engines and answer engines matches the
repository: version, summary, FAQ, quick-start steps, tool counts, resources and prompts."""

import html
import json
import pathlib
import re
import runpy
import xml.etree.ElementTree as ET

import pytest

from fortigate_mcp import extras, registry

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def site():
    return runpy.run_path(str(ROOT / "site" / "build.py"))


@pytest.fixture(scope="module")
def built(site, tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    site["build"](out)
    return out


def _graph(page: str) -> dict[str, list[dict]]:
    blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', page, re.S)
    assert len(blocks) == 1, "one JSON-LD graph per page"
    nodes: dict[str, list[dict]] = {}
    for node in json.loads(blocks[0])["@graph"]:
        nodes.setdefault(node["@type"], []).append(node)
    return nodes


def _links_resolve(page: str, out: pathlib.Path, here: pathlib.Path) -> None:
    for anchor in re.findall(r'href="#([^"]+)"', page):
        assert f'id="{anchor}"' in page, anchor
    for ref in re.findall(r'(?:href|src)="((?!https?:|#|mailto:)[^"]+)"', page):
        path, _, anchor = ref.partition("#")
        target = (here / path).resolve()
        assert target == out.resolve() or target.is_relative_to(out.resolve()), ref
        assert target.exists(), ref
        if anchor:
            linked = target / "index.html" if target.is_dir() else target
            assert f'id="{anchor}"' in linked.read_text(), ref


def test_landing_page_matches_the_readme(site, built):
    page = (built / "index.html").read_text()
    readme = (ROOT / "README.md").read_text()
    g = _graph(page)
    (app,), (faq,), (org,) = g["SoftwareApplication"], g["FAQPage"], g["Organization"]
    assert app["softwareVersion"] == site["version"]()
    assert app["description"] == site["plain"](site["about"](readme))
    assert org["url"] == "https://ry-ops.dev" and app["author"] == {"@id": org["@id"]}
    assert org["logo"]["url"].endswith("/ry-ops.png")

    questions = re.findall(r"^### (.+)$", site["section"](readme, "FAQ"), re.M)
    assert [q["name"] for q in faq["mainEntity"]] == questions
    assert all(q["acceptedAnswer"]["text"] for q in faq["mainEntity"])
    for q in questions:  # what engines read is also on the page for people
        assert f"<h3>{q}</h3>" in page.replace("&#x27;", "'"), q

    howtos = {h["@id"].split("#")[1]: h for h in g["HowTo"]}
    assert set(howtos) == {"quick-start", "zero"}
    for prefix, h in (("step", howtos["quick-start"]), ("zero", howtos["zero"])):
        ids = [s["url"].split("#")[1] for s in h["step"]]
        assert ids == [f"{prefix}-{i}" for i in range(1, len(ids) + 1)]
        assert all(f'id="{i}"' in page for i in ids)

    lede, _ = site["summary"](readme)
    assert lede in page
    assert f'data-count="{site["TOTAL"]}"' in page and f'data-count="{site["READ_ONLY"]}"' in page
    for p, _ in extras.PROMPTS.values():
        assert f"<code>{p.name}</code>" in page
    for r in extras.RESOURCES:
        assert str(r.uri) in page

    og = re.search(r'<meta property="og:image" content="([^"]+)">', page).group(1)
    assert (built / og.rsplit("/", 1)[1]).exists()
    assert 'href="https://ry-ops.dev"' in page
    assert 'data-stars="ry-ops/fortigate-mcp-server"' in page
    assert "<script src=" not in page.replace('<script src="site.js" defer>', "")  # no third-party scripts
    _links_resolve(page, built, built)


def test_counts_come_from_the_registry(site, monkeypatch):
    for name in registry.OPTIONAL:  # count the optional integrations as configured, like the README does
        monkeypatch.setitem(registry.OPTIONAL, name, lambda: True)
    every = list(registry.TOOLSETS)
    listed, _, _ = registry.build(read_only=False, toolsets=every)
    assert site["TOTAL"] == len(listed) and site["AREAS"] == len(every)
    read_only, _, _ = registry.build(read_only=True, toolsets=every)
    assert site["READ_ONLY"] == len(read_only)
    assert {t.name for t in read_only} == {n for n, r in site["BY_NAME"].items() if r["listed_read_only"]}
    preset, _, _ = registry.build(read_only=False, toolsets=site["PRESET"])
    assert site["PRESET_N"] == len(preset)


def test_tools_page_and_machine_files(site, built):
    tools_page = (built / "tools" / "index.html").read_text()
    (lst,) = _graph(tools_page)["CollectionPage"]
    _links_resolve(tools_page, built, built / "tools")
    data = json.loads((built / "tools.json").read_text())
    names = [t["name"] for t in data["tools"]]
    assert len(names) == len(set(names)) == site["TOTAL"] == lst["mainEntity"]["numberOfItems"]
    for name in names:
        assert f'<tr id="{name}"' in tools_page, name

    urls = [
        u.text for u in ET.fromstring((built / "sitemap.xml").read_text()).iter() if u.tag.endswith("loc")
    ]
    assert urls == [site["SITE"], site["SITE"] + "tools/"]
    llms = (built / "llms.txt").read_text()
    assert llms.startswith("# fortigate-mcp-server\n\n> ")
    assert "Made by ry-ops: https://ry-ops.dev" in llms.splitlines()  # a whole line, not a substring
    full = (built / "llms-full.txt").read_text()
    assert all(f"- {n} (" in full for n in names)
    assert json.loads((built / "site.webmanifest").read_text())["start_url"] == site["SITE"]
    assert 'content="noindex"' in (built / "404.html").read_text()
    assert (built / ".nojekyll").exists() and (built / "favicon.svg").exists()


def test_social_card_shows_current_counts(site):
    """site/og.png is drawn once and committed; its stamp says which counts it shows.
    If this fails, run: uv run python site/build.py --og (needs rsvg-convert)."""
    stamp = json.loads((ROOT / "site" / "og.json").read_text())
    assert stamp == site["og_stamp"]()


def test_footer_about_is_plain(built):
    """The footer's about text names Ryan and reads for people who don't write code."""
    about = (built / "index.html").read_text().split('<div class="me">', 1)[1].split("</div>", 1)[0]
    text = html.unescape(re.sub(r"<[^>]+>", "", about))
    assert "Hi, I'm Ryan" in text
    assert "ry-ops.dev" in text
    assert "free for anyone to use under the MIT license" in text
    assert "doesn't make fortigate-mcp-server" in text
    for word in (
        "push",
        "main",
        "drift",
        "repository",
        "repo",
        "README",
        "firmware",
        "commit",
        "deploy",
        "in the open",
        "registry",
        "fork",
    ):
        assert not re.search(rf"\b{re.escape(word)}\b", text), f"footer about uses jargon: {word!r}"
