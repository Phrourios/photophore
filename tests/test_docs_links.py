"""Offline checks over the tracked markdown files.

The checks need no network and no third-party parser. They cover the rules a
public repository has to keep: links resolve inside the repository, docs use
plain prose, examples use safe addresses, and docs do not load remote images,
fonts or styles.

Code fences, inline code and URLs are ignored where the rule is about prose.
"""
import ipaddress
import re
import subprocess
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parent.parent

AI_WORDS = (
    "delve",
    "leverage",
    "seamless",
    "robust",
    "pivotal",
    "crucial",
    "landscape",
    "tapestry",
    "testament",
    "underscore",
)

# Addresses allowed in examples. The last three are the IPv4 documentation
# ranges from RFC 5737. 0.0.0.0 is a wildcard bind in prose, not a host.
ALLOWED_NETWORKS = [
    ipaddress.ip_network("192.168.1.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

# The docs directory and the sensor READMEs must not load remote assets.
# README.md keeps its shields.io badges, which are links, not page assets.
DOC_ASSET_FILES = ("docs", "sensors")

FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$", re.M | re.S)
INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
URL_RE = re.compile(r"https?://\S+")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'][^\"']*[\"'])?\s*\)")
REF_LINK_RE = re.compile(r"^[ \t]{0,3}\[[^\]]+\]:\s*<?([^\s>]+)>", re.M)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
REMOTE_ASSET_RE = re.compile(
    r"!\[[^\]]*\]\(\s*<?https?://"
    r"|<img\b[^>]*\bsrc\s*=\s*[\"']https?://"
    r"|<(?:link|script)\b[^>]*\b(?:href|src)\s*=\s*[\"']https?://"
    r"|@import\s+(?:url\()?\s*[\"']?https?://"
    r"|@font-face\b[^}]*https?://",
    re.I,
)


def tracked_markdown():
    """Return repository-relative paths of every tracked markdown file."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "*.md"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        paths = [part for part in out.split("\0") if part]
    except (OSError, subprocess.CalledProcessError):
        paths = [
            str(p.relative_to(ROOT))
            for p in ROOT.rglob("*.md")
            if ".git" not in p.parts
        ]
    return sorted(Path(p) for p in paths)


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def strip_fences(text):
    return FENCE_RE.sub("", text)


def prose_only(text):
    """Remove fenced code, inline code and URLs before a prose rule."""
    text = strip_fences(text)
    text = INLINE_CODE_RE.sub(" ", text)
    return URL_RE.sub(" ", text)


def line_of(text, index):
    return text.count("\n", 0, index) + 1


def is_doc_asset_file(rel):
    parts = rel.parts
    return bool(parts) and parts[0] in DOC_ASSET_FILES


MARKDOWN = tracked_markdown()


@pytest.mark.parametrize("rel", MARKDOWN, ids=str)
def test_relative_link_targets_exist(rel):
    text = strip_fences(read(rel))
    matches = list(LINK_RE.finditer(text)) + list(REF_LINK_RE.finditer(text))
    broken = []
    for match in matches:
        target = match.group(1).strip()
        if not target or target.startswith(("#", "/")):
            continue
        if re.match(r"^(?:https?|mailto|tel):", target):
            continue
        path = unquote(target.split("#", 1)[0].split("?", 1)[0])
        if not path:
            continue
        if not (ROOT / rel).parent.joinpath(path).exists():
            broken.append(f"{target} (line {line_of(text, match.start())})")
    assert not broken, f"{rel} has broken relative links: {', '.join(broken)}"


@pytest.mark.parametrize("rel", MARKDOWN, ids=str)
def test_no_em_dashes(rel):
    text = prose_only(read(rel))
    assert "\u2014" not in text, f"{rel} has an em dash"


@pytest.mark.parametrize("rel", MARKDOWN, ids=str)
def test_no_ai_vocabulary(rel):
    text = prose_only(read(rel)).lower()
    hits = [word for word in AI_WORDS if re.search(rf"\b{word}\b", text)]
    assert not hits, f"{rel} uses {', '.join(hits)}"


@pytest.mark.parametrize("rel", MARKDOWN, ids=str)
def test_example_addresses_are_in_allowed_ranges(rel):
    text = read(rel)
    bad = []
    for match in IPV4_RE.finditer(text):
        value = match.group(0)
        if value.startswith("0.0.0.0"):
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        address = network.network_address
        if not any(address in allowed for allowed in ALLOWED_NETWORKS):
            bad.append(f"{value} (line {line_of(text, match.start())})")
    assert not bad, f"{rel} uses addresses outside the example ranges: {', '.join(bad)}"


@pytest.mark.parametrize(
    "rel", [p for p in MARKDOWN if is_doc_asset_file(p)], ids=str
)
def test_docs_load_no_remote_assets(rel):
    hits = [m.group(0) for m in REMOTE_ASSET_RE.finditer(read(rel))]
    assert not hits, f"{rel} loads a remote image, font or stylesheet: {hits[0]}"
