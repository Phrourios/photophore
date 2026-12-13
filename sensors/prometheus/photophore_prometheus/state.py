"""Bridge state in one JSON file, written atomically.

State is untrusted input on load: a hand-edited or truncated file must never
crash a pass or un-clear a finding. `normalise` drops anything that does not
match the expected shape.
"""
import itertools
import json
import math
import os
import re
import stat
from pathlib import Path

STATE_NAME = "prometheus-state.json"
OUTBOX_NAME = "prometheus.outbox.jsonl"
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_STATE_TARGETS = 10_000
MAX_STATE_CHECKS = 50
MAX_IDENTITIES = 100
_IDENTITY_RE = re.compile(r"^[0-9a-f]{12}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def initial() -> dict:
    return {"version": 1, "baseline": False, "source_down": False,
            "targets": {}, "checks": {}}


def _int(value, default: int = 0, high: int = 1_000_000) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(0, min(number, high))


def _float(value) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return number if math.isfinite(number) and number > 0 else 0.0


def _key(value) -> str:
    if not isinstance(value, str):
        return ""
    text = _CTRL_RE.sub("", value).strip()
    return text if 0 < len(text) <= 256 else ""


def normalise(raw) -> dict:
    state = initial()
    if not isinstance(raw, dict):
        return state
    state["baseline"] = raw.get("baseline") is True
    state["source_down"] = raw.get("source_down") is True

    targets = raw.get("targets")
    if isinstance(targets, dict):
        for name, row in itertools.islice(targets.items(), MAX_STATE_TARGETS):
            key = _key(name)
            if not key or not isinstance(row, dict):
                continue
            health = row.get("health")
            state["targets"][key] = {
                "failures": _int(row.get("failures")),
                "alerting": row.get("alerting") is True,
                "last_seen": _float(row.get("last_seen")),
                "health": health if health in ("up", "down", "unknown") else "unknown",
            }

    checks = raw.get("checks")
    if isinstance(checks, dict):
        for name, identities in itertools.islice(checks.items(), MAX_STATE_CHECKS):
            if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9-]{1,40}", name):
                continue
            if not isinstance(identities, list):
                continue
            kept = []
            for identity in identities[:MAX_IDENTITIES]:
                if isinstance(identity, str) and _IDENTITY_RE.match(identity):
                    kept.append(identity)
            state["checks"][name] = sorted(set(kept))
    return state


def load(path) -> dict:
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return initial()
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except OSError:
        os.close(fd)
        return initial()
    if not regular:
        os.close(fd)
        return initial()
    try:
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(MAX_STATE_BYTES + 1)
    except OSError:
        return initial()
    if len(data) > MAX_STATE_BYTES:
        return initial()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return initial()
    try:
        raw = json.loads(text)
    except (ValueError, RecursionError):
        return initial()
    return normalise(raw)


def atomic_write(path, text: str) -> None:
    """Write a file through an exclusive temp file in the same directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def save(path, value: dict) -> None:
    atomic_write(path, json.dumps(value, sort_keys=True, separators=(",", ":")))
