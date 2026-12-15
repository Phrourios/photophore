"""Plain-text message rendering and per-channel escaping.

Finding titles and targets can carry attacker text. Every channel gets
plain text with control characters removed and a fixed length cap. Slack and
Teams get HTML or markup escaping; Discord and Matrix get plain bodies with
mentions disabled or absent; Telegram gets no parse_mode; ntfy and email get
plain text.
"""
import html
import re

MAX_TITLE = 200
MAX_TEXT = 500
MAX_NOTE = 200

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACE_RE = re.compile(r"\s+")
_TEAMS_MD_RE = re.compile(r"([\\`*_~\[\]()#|>+\-.!])")


def clean(value, limit: int) -> str:
    """Strip control characters, fold whitespace and cap the length."""
    text = _CONTROL_RE.sub(" ", str(value or ""))
    text = _SPACE_RE.sub(" ", text).strip()
    return text[:limit]


def slack_escape(text: str) -> str:
    """Escape Slack markup so a title cannot make a mention or a link."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def teams_escape(text: str) -> str:
    """Escape HTML and markdown for a Teams Adaptive Card text block."""
    escaped = html.escape(text, quote=True)
    return _TEAMS_MD_RE.sub(r"\\\1", escaped)


def ascii_header(text: str, limit: int = 120) -> str:
    """A single-line ASCII value safe for an HTTP header."""
    return clean(text, limit).encode("ascii", "replace").decode("ascii")


def newlines_to_space(text: str) -> str:
    return _CONTROL_RE.sub(" ", text)
