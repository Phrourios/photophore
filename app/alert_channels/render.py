"""Plain-text message rendering and per-channel escaping.

Finding titles and targets can carry attacker text. Every channel gets
plain text with control characters removed and a fixed length cap. Slack and
Teams get HTML or markup escaping; Matrix gets plain bodies; Telegram gets no
parse_mode; ntfy and email get plain text. A webhook body template fills
placeholders with JSON-encoded values.
"""
import html
import json
import re

MAX_TITLE = 200
MAX_TEXT = 500
MAX_NOTE = 200
MAX_TEMPLATE = 16384
TEMPLATE_FIELDS = ("text", "title", "severity", "target", "kind")

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SPACE_RE = re.compile(r"\s+")
_TEAMS_MD_RE = re.compile(r"([\\`*_~\[\]()#|>+\-.!])")
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z_]+)\}\}")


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


def render_template(template: str, values: dict) -> bytes:
    """Fill {{name}} placeholders inside JSON strings with escaped values."""
    def replace(match):
        key = match.group(1)
        if key not in TEMPLATE_FIELDS:
            raise ValueError(f"unknown template field {key}")
        return json.dumps(str(values.get(key, "")), ensure_ascii=True)[1:-1]

    return _PLACEHOLDER_RE.sub(replace, template).encode("utf-8")


def template_error(template: str) -> str | None:
    """Why a JSON body template is invalid, or None when it is usable."""
    if len(template.encode("utf-8")) > MAX_TEMPLATE:
        return f"is larger than {MAX_TEMPLATE} bytes"
    keys = [match.group(1) for match in _PLACEHOLDER_RE.finditer(template)]
    unknown = sorted(set(keys) - set(TEMPLATE_FIELDS))
    if unknown:
        return "uses unknown placeholder(s): " + ", ".join("{{" + key + "}}" for key in unknown)
    dummy = {key: "x" for key in TEMPLATE_FIELDS}
    try:
        json.loads(render_template(template, dummy).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return "is not valid JSON after placeholders are filled"
    return None
