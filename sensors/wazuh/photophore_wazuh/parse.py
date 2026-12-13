"""Pure mapping from a Wazuh alert to one Photophore ext.finding.

Wazuh alert JSON is hostile input: a rule description or an agent name can
carry control characters, any length, or any type. This module reads a fixed
set of fields, strips control characters, caps every string and never copies
`full_log` or any other raw alert field into the result.

No network and no clock here. The caller passes the time, so tests are
deterministic.
"""
import errno
import json
import os
import unicodedata
from pathlib import Path

MAX_ALERT_BYTES = 1024 * 1024
MAX_TARGET = 256
MAX_TITLE = 200
MAX_DESCRIPTION = 160
MAX_RULE = 48
MAX_AGENT = 64
MAX_KEY = 200
MAX_GROUPS = 32
MAX_GROUP = 64

TITLE_PREFIX = "Wazuh: "
FIX = ("Review Wazuh rule {rule} at level {level} for this agent in the Wazuh "
       "dashboard, then confirm or dismiss the alert there.")

# Cc (C0, DEL, C1), Cf (zero-width and bidi) and the line and paragraph
# separators. A rule description could otherwise hide or reorder text in the
# hub UI, or split one title across lines.
_DROP = frozenset(("Cc", "Cf", "Zl", "Zp"))
_SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-")


class AlertError(ValueError):
    """The alert is missing, too large, not UTF-8 or not a JSON object."""


def _text(value, limit: int) -> str:
    """A bounded, control-free string. Never stringifies a dict or a list."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return ""
    text = "".join(ch for ch in str(value) if unicodedata.category(ch) not in _DROP)
    return text.strip()[:limit]


def clean(value, limit: int = MAX_TARGET) -> str:
    """Public bounded, control-free text for operator input."""
    return _text(value, limit)


def rule_text(value) -> str:
    """A rule id safe for a finding code and a state key."""
    text = _text(value, MAX_RULE * 2)
    return "".join(ch for ch in text if ch in _SAFE)[:MAX_RULE]


def _level(rule: dict):
    value = rule.get("level")
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _groups(rule: dict) -> tuple:
    value = rule.get("groups")
    if not isinstance(value, list):
        return ()
    out = []
    for item in value[:MAX_GROUPS]:
        text = _text(item, MAX_GROUP)
        if text:
            out.append(text)
    return tuple(out)


def load_alert(raw: bytes) -> dict:
    """Parse alert bytes under a hard size cap. Raises AlertError."""
    if not isinstance(raw, (bytes, bytearray)):
        raise AlertError("alert is not bytes")
    if len(raw) > MAX_ALERT_BYTES:
        raise AlertError(f"alert larger than {MAX_ALERT_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise AlertError("alert is not UTF-8") from None
    try:
        value = json.loads(text)
    except RecursionError:
        raise AlertError("alert JSON is nested too deeply") from None
    except ValueError:
        raise AlertError("alert is not valid JSON") from None
    if not isinstance(value, dict):
        raise AlertError("alert is not a JSON object")
    return value


def read_alert_file(path) -> bytes:
    """Read at most MAX_ALERT_BYTES plus one without following a symlink."""
    try:
        fd = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AlertError(f"alert file {path} is a symlink") from None
        raise AlertError(f"alert file could not be read ({exc.strerror})") from None
    chunks, remaining = [], MAX_ALERT_BYTES + 1
    try:
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError as exc:
        raise AlertError(f"alert file could not be read ({exc.strerror})") from None
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_ALERT_BYTES:
        raise AlertError(f"alert larger than {MAX_ALERT_BYTES} bytes")
    return raw


def _agent(alert: dict) -> tuple:
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    agent_id = _text(agent.get("id"), MAX_AGENT)
    name = _text(agent.get("name"), 128)
    ip = _text(agent.get("ip"), 64)
    return agent_id, name, ip


def target_for(agent_id: str, name: str, ip: str) -> tuple:
    """(target, agent key). The key prefers the stable agent id. Manager
    alerts carry no name or IP, so they get a fixed target, not a drop."""
    key = agent_id or name or ip
    if name:
        return name, key
    if ip:
        return ip, key
    if agent_id == "000":
        return "wazuh-manager", key
    if agent_id:
        return f"wazuh-agent-{agent_id}"[:MAX_TARGET], key
    return "", ""


def map_alert(cfg, alert: dict) -> tuple:
    """Return (finding fields, "") or (None, reason). Pure."""
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    level = _level(rule)
    if level is None:
        return None, "alert has no rule level"
    if level < cfg.min_level:
        return None, "below min_level"

    rule_id = rule_text(rule.get("id"))
    if not rule_id:
        return None, "alert has no rule id"
    if cfg.include_rules and rule_id not in cfg.include_rules:
        return None, "rule not included"

    agent_id, name, ip = _agent(alert)
    target, agent_key = target_for(agent_id, name, ip)
    if not target:
        return None, "alert has no agent"
    candidates = {value for value in (agent_id, name) if value}
    if cfg.include_agents and not (candidates & set(cfg.include_agents)):
        return None, "agent not included"
    if candidates & set(cfg.exclude_agents):
        return None, "agent excluded"

    groups = _groups(rule)
    if cfg.include_groups and not (set(groups) & set(cfg.include_groups)):
        return None, "group not included"
    if set(groups) & set(cfg.exclude_groups):
        return None, "group excluded"

    severity = "high" if level >= cfg.high_level else "medium"
    description = _text(rule.get("description"), MAX_DESCRIPTION) or "rule matched"
    title = (TITLE_PREFIX + description)[:MAX_TITLE]
    code = f"wazuh-{rule_id}"[:64]
    fix = FIX.format(rule=rule_id, level=level)
    key = f"{agent_key}|{rule_id}"[:MAX_KEY]
    return {
        "key": key,
        "agent": agent_key,
        "agent_name": name,
        "rule": rule_id,
        "code": code,
        "target": target,
        "title": title,
        "fix": fix,
        "severity": severity,
        "level": level,
    }, ""


def expired(data: dict, now: float, ttl_s: int, keep: str = "") -> list:
    """Open entries whose last send is at or past the TTL. Pure."""
    out = []
    if ttl_s <= 0:
        return out
    for key, entry in list(data.get("open", {}).items()):
        if key == keep or not isinstance(entry, dict):
            continue
        try:
            last = float(entry.get("last_sent"))
        except (TypeError, ValueError):
            continue
        if now - last >= ttl_s:
            out.append((key, entry))
    return out


def entry_for(mapped: dict, now: float, sent_at) -> dict:
    """The state row kept for an open finding."""
    return {
        "agent": mapped["agent"],
        "agent_name": mapped["agent_name"],
        "rule": mapped["rule"],
        "code": mapped["code"],
        "target": mapped["target"],
        "first_seen": sent_at,
        "last_sent": now,
    }
