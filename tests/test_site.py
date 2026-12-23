"""Offline checks for the documentation site.

These checks read files only. They do not build the site and need no network.
The build itself is covered by scripts/build_docs.sh.
"""
import re
import struct
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"

BRAND = ("#0a0f11", "#131c20", "#4fd6cf", "#e6ecec")

# Remote font and analytics hosts and snippets. Links to other sites are fine;
# page assets and tracking are not.
REMOTE_ASSET_RE = re.compile(
    r"fonts\.googleapis\.com"
    r"|fonts\.gstatic\.com"
    r"|use\.typekit\.net"
    r"|@font-face\s*\{[^}]*url\(\s*[\"']?https?://"
    r"|google-analytics\.com"
    r"|googletagmanager\.com"
    r"|plausible\.io"
    r"|umami\.is"
    r"|matomo\.js"
    r"|cdn\.segment\.com",
    re.I,
)


def read(path):
    return Path(path).read_text(encoding="utf-8")


def test_mkdocs_config_exists():
    assert (ROOT / "mkdocs.yml").is_file()


def test_mkdocs_directories_and_theme():
    text = read(ROOT / "mkdocs.yml")
    assert re.search(r"^site_name:\s*Photophore\s*$", text, re.M)
    assert re.search(r"^docs_dir:\s*docs\s*$", text, re.M)
    assert re.search(r"^site_dir:\s*site\s*$", text, re.M)
    assert re.search(r"^\s*name:\s*material\s*$", text, re.M)
    assert re.search(r"^\s*font:\s*false\s*$", text, re.M)
    assert re.search(r"^\s*(?:-\s*)?scheme:\s*slate\s*$", text, re.M)


def test_mkdocs_uses_brand_palette():
    text = read(ROOT / "mkdocs.yml")
    for value in BRAND:
        assert value in text, f"mkdocs.yml is missing brand color {value}"
    assert "extra_css" in text
    assert "stylesheets/extra.css" in text


def test_mkdocs_has_no_analytics_or_remote_assets():
    text = read(ROOT / "mkdocs.yml")
    assert not REMOTE_ASSET_RE.search(text)


def test_css_uses_brand_palette_and_no_remote_assets():
    text = read(ROOT / "docs" / "stylesheets" / "extra.css")
    for value in BRAND:
        assert value in text, f"extra.css is missing brand color {value}"
    assert not REMOTE_ASSET_RE.search(text)
    assert "http://" not in text
    assert "https://" not in text


def test_logo_and_favicon_are_local():
    text = read(ROOT / "mkdocs.yml")
    for name in ("logo", "favicon"):
        match = re.search(rf"^\s*{name}:\s*(\S+)\s*$", text, re.M)
        assert match, f"theme has no {name}"
        target = match.group(1)
        assert not target.startswith(("http://", "https://"))
        assert (ROOT / "docs" / target).is_file(), f"missing {target}"


def test_index_shows_the_quick_check():
    text = read(ROOT / "docs" / "index.md")
    assert 'src="brand/check.svg"' in text
    assert "https://photophore.dev/check.py" in text
    # The website copy is the same file.
    assert read(ROOT / "docs/brand/check.svg") == read(ROOT / "web/assets/check.svg")


def test_no_two_docs_differ_only_in_case():
    """Such a pair breaks a clone on macOS and Windows."""
    names = [str(p.relative_to(ROOT)).lower() for p in (ROOT / "docs").rglob("*")]
    assert len(names) == len(set(names))


def test_social_preview_assets():
    for base in (ROOT / "web" / "assets", ROOT / "docs" / "brand"):
        svg = read(base / "social-card.svg")
        assert "PHOTOPHORE" in svg and "#4fd6cf" in svg
        data = (base / "social-card.png").read_bytes()
        assert data.startswith(b"\x89PNG\r\n\x1a\n")
        width, height = struct.unpack(">II", data[16:24])
        assert (width, height) == (1280, 640)


def test_social_preview_metadata():
    web = read(ROOT / "web" / "index.html")
    assert 'property="og:image"' in web
    assert "https://photophore.dev/assets/social-card.png" in web
    assert 'name="twitter:card" content="summary_large_image"' in web
    docs = read(ROOT / "overrides" / "main.html")
    assert "https://docs.photophore.dev/brand/social-card.png" in docs
    assert 'name="twitter:card" content="summary_large_image"' in docs


# site/ is build output and not in git. The CI docs job builds it, then runs
# these.
built = pytest.mark.skipif(not SITE.is_dir(), reason="site/ is not built; run scripts/build_docs.sh")


@built
def test_built_index_exists():
    index = SITE / "index.html"
    assert index.is_file(), "site/index.html is missing; run scripts/build_docs.sh"
    text = read(index)
    assert "Photophore" in text


@built
def test_built_site_has_no_remote_fonts_or_analytics():
    html = list(SITE.rglob("*.html"))
    assert html, "site/ has no HTML"
    for page in html:
        text = read(page)
        hit = REMOTE_ASSET_RE.search(text)
        assert not hit, f"{page.relative_to(ROOT)} references {hit.group(0)}"


@built
def test_built_site_ships_only_our_two_open_fonts():
    fonts = {p.name for pattern in ("*.woff", "*.woff2") for p in SITE.rglob(pattern)}
    assert fonts == {"SpaceGrotesk-latin-var.woff2", "GeistMono-latin-var.woff2"}
    assert len(list((SITE / "fonts").glob("OFL-*.txt"))) == 2
