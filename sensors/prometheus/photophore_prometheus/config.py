"""Prometheus bridge config: one TOML file. See prometheus.example.toml.

The hub key stays in its file; the SDK reads it when it signs. The optional
Prometheus bearer token is read here and held for the process lifetime, and
it is excluded from the dataclass repr, so a debug print cannot leak it.
Both secret files must be mode 0600 or stricter.
"""
import os
import re
import stat
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

try:
    from photophore_sdk import tlsclient
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import tlsclient

SENSOR_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")
CHECK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
SEVERITIES = ("info", "low", "medium", "high")
MAX_CHECKS = 50
MAX_KEY_BYTES = 8192
MAX_TOKEN_BYTES = 4096
MAX_URL = 512
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")


@dataclass
class Check:
    """One fixed PromQL query. A result identity opens one finding."""

    name: str
    query: str
    title: str
    fix: str
    severity: str = "medium"


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key_file: Path
    base_url: str
    state_dir: Path
    token: str | None = field(default=None, repr=False)
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    interval_s: int = 300
    max_outbox: int = 20_000
    timeout_s: float = 10.0
    min_failures: int = 3
    stale_after_s: int = 3600
    checks: tuple[Check, ...] = ()


def _absolute(value, name: str) -> Path:
    path = Path(str(value))
    if not path.is_absolute():
        raise ValueError(f"{name} must be an absolute path")
    return path


def _read_secret(value, name: str, limit: int) -> str:
    path = _absolute(value, name)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise ValueError(f"{name} {path} cannot be read ({exc.strerror or exc})") from None
    try:
        mode = os.fstat(fd).st_mode
    except OSError as exc:
        os.close(fd)
        raise ValueError(f"{name} {path} cannot be read ({exc.strerror or exc})") from None
    if not stat.S_ISREG(mode):
        os.close(fd)
        raise ValueError(f"{name} {path} is not a regular file")
    if stat.S_IMODE(mode) & 0o077:
        os.close(fd)
        raise ValueError(f"{name} {path} must not be readable by group or others "
                         "(mode 600 or stricter)")
    try:
        with os.fdopen(fd, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise ValueError(f"{name} {path} cannot be read ({exc.strerror or exc})") from None
    if len(data) > limit:
        raise ValueError(f"{name} {path} is larger than {limit} bytes")
    try:
        text = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ValueError(f"{name} {path} is not UTF-8 text") from None
    if not text:
        raise ValueError(f"{name} {path} is empty")
    return text


def _base_url(value, name: str) -> str:
    text = str(value or "").rstrip("/")
    if len(text) > MAX_URL:
        raise ValueError(f"{name} must be at most {MAX_URL} characters")
    parts = urlsplit(text)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError(f"{name} must be an http or https URL")
    if parts.username or parts.password:
        raise ValueError(f"{name} must not carry credentials")
    if parts.query or parts.fragment:
        raise ValueError(f"{name} must not carry a query or fragment")
    return text


def _loopback(hostname) -> bool:
    return (hostname or "").lower() in LOOPBACK_HOSTS


def _bounded_int(value, name: str, low: int, high: int, unit: str = "") -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a whole number") from None
    if not low <= number <= high:
        suffix = f" {unit}" if unit else ""
        raise ValueError(f"{name} must be {low} to {high}{suffix}")
    return number


def _bounded_float(value, name: str, low: float, high: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number") from None
    if not low <= number <= high:
        raise ValueError(f"{name} must be {low:g} to {high:g} seconds")
    return number


def _checks(entries) -> tuple[Check, ...]:
    if not isinstance(entries, list):
        # One error type for every config fault, so main reports it the same way.
        raise ValueError("[[check]] must be a list of tables")  # noqa: TRY004
    if len(entries) > MAX_CHECKS:
        raise ValueError(f"at most {MAX_CHECKS} [[check]] entries are allowed")
    checks: list[Check] = []
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each [[check]] must be a table")  # noqa: TRY004
        name = str(entry.get("name", "")).strip()
        if not CHECK_NAME_RE.match(name):
            raise ValueError("[[check]].name must be 1 to 40 of a-z, 0-9 and -, "
                             "starting with a letter or digit")
        if name in names:
            raise ValueError(f"check names must be unique ({name})")
        names.add(name)
        query = entry.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ValueError(f"[[check]].query for {name} must be a PromQL query")
        if len(query) > 4096:
            raise ValueError(f"[[check]].query for {name} must be at most 4096 characters")
        title = str(entry.get("title", "")).strip()
        if not title or len(title) > 120:
            raise ValueError(f"[[check]].title for {name} must be 1 to 120 characters")
        fix = str(entry.get("fix", "")).strip()
        if not fix or len(fix) > 500:
            raise ValueError(f"[[check]].fix for {name} must be 1 to 500 characters")
        severity = str(entry.get("severity", "medium")).strip().lower()
        if severity not in SEVERITIES:
            raise ValueError(f"[[check]].severity for {name} must be one of "
                             + ", ".join(SEVERITIES))
        checks.append(Check(name=name, query=query, title=title, fix=fix,
                            severity=severity))
    return tuple(checks)


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    sensor, prom = data.get("sensor", {}), data.get("prometheus", {})
    if not isinstance(sensor, dict) or not isinstance(prom, dict):
        raise ValueError("[sensor] and [prometheus] must be tables")  # noqa: TRY004

    name = str(sensor.get("name", "")).strip()
    if not SENSOR_NAME_RE.match(name):
        raise ValueError("sensor.name must be 3 to 32 of a-z, 0-9 and -, "
                         "starting with a letter or digit")
    if not sensor.get("key_file"):
        raise ValueError("sensor.key_file is required")
    key_file = _absolute(sensor["key_file"], "sensor.key_file")
    _read_secret(key_file, "sensor.key_file", MAX_KEY_BYTES)

    base_url = _base_url(prom.get("base_url"), "prometheus.base_url")
    base_parts = urlsplit(base_url)

    token = None
    token_file = prom.get("token_file")
    if token_file:
        token = _read_secret(token_file, "prometheus.token_file", MAX_TOKEN_BYTES)
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in token):
            raise ValueError("prometheus.token_file must hold one token without "
                             "control characters")
        if base_parts.scheme != "https" and not _loopback(base_parts.hostname):
            raise ValueError("prometheus.base_url must be https when token_file is "
                             "set, except on a loopback host")

    hub_url = _base_url(sensor.get("hub_url"), "sensor.hub_url")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    tlsclient.check_hub_url(hub_url, allow_plaintext)

    return Config(
        sensor_name=name,
        hub_url=hub_url,
        key_file=key_file,
        base_url=base_url,
        state_dir=_absolute(sensor.get("state_dir", "/var/lib/photophore-prometheus"),
                            "sensor.state_dir"),
        token=token,
        hub_ca_file=_absolute(sensor["ca_file"], "sensor.ca_file") if sensor.get("ca_file") else None,
        allow_plaintext=allow_plaintext,
        interval_s=_bounded_int(sensor.get("interval_s", 300),
                                "sensor.interval_s", 30, 86_400, "seconds"),
        max_outbox=_bounded_int(sensor.get("max_outbox", 20_000),
                                "sensor.max_outbox", 1, 1_000_000),
        timeout_s=_bounded_float(prom.get("timeout_s", 10.0),
                                 "prometheus.timeout_s", 1.0, 60.0),
        min_failures=_bounded_int(prom.get("min_failures", 3),
                                  "prometheus.min_failures", 1, 100),
        stale_after_s=_bounded_int(prom.get("stale_after_s", 3600),
                                   "prometheus.stale_after_s", 60, 604_800),
        checks=_checks(data.get("check", [])),
    )
