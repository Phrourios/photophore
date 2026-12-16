"""Operator alert channel config loaded from a TOML file.

The file is named by PHOTOPHORE_ALERT_CHANNELS (default unset). It is
operator-only: the hub never edits it and the web UI never shows secrets.
The file must be mode 0640 or stricter: group or other write is refused,
and so is any access by other users. Secret values never live in the TOML.
Each secret is named by a `*_file` key and read with the sensor secret-file
checks (owner-only mode 0600, regular file, no symlink).

A channel host joins the egress allowlist from this config only. Nothing a
browser sends can add a host.
"""
from __future__ import annotations

import errno
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .. import config
from .render import template_error
from .secretfile import SecretFileError, read_secret_file

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
MAX_CONFIG_BYTES = 65536
MAX_SECRET_BYTES = 8192
MAX_RATE_LIMIT = 1000
MAX_RATE_WINDOW = 86400

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,47}$")
_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")

# type -> {field: required}. Secret values are always *_file fields.
TYPE_FIELDS: dict[str, dict[str, bool]] = {
    "slack": {"url_file": True},
    "msteams": {"url_file": True},
    "telegram": {"token_file": True, "chat_id": True},
    "ntfy": {"server": True, "topic": True, "token_file": False},
    "gotify": {"server": True, "app_token_file": True},
    "pushover": {"user_key_file": True, "app_token_file": True},
    "matrix": {"homeserver": True, "access_token_file": True, "room_id": True},
    "signal": {"api_url": True, "recipients": True, "number": False},
    "webhook": {"url": False, "url_file": False, "secret_file": False,
                "format": False, "body": False},
    "email": {"host": True, "port": True, "from": True, "to": True,
              "username": False, "password_file": False},
}
WEBHOOK_FORMATS = ("json", "text", "template")
COMMON_FIELDS = ("name", "type", "min_severity", "kinds", "rate_limit", "rate_window")


class ChannelConfigError(ValueError):
    """The channel config file or one channel entry is invalid."""


@dataclass(frozen=True)
class Notice:
    """One alert or digest message, already plain and sanitized."""
    text: str
    title: str
    severity: str
    target: str = ""
    kind: str = ""


@dataclass
class Channel:
    name: str
    type: str
    min_severity: str = "medium"
    kinds: tuple[str, ...] = ()
    rate_limit: int = 10
    rate_window: int = 600
    options: dict = field(default_factory=dict)
    hosts: tuple[str, ...] = ()
    target: str = ""

    def allows(self, alert: dict) -> bool:
        rank = SEVERITY_RANK.get(str(alert.get("severity", "")).lower(), -1)
        if rank < SEVERITY_RANK[self.min_severity]:
            return False
        if self.kinds and str(alert.get("kind", "")) not in self.kinds:
            return False
        return True


def _read_config_file(path: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ChannelConfigError(f"alert channels {path} is a symlink") from None
        raise ChannelConfigError(
            f"alert channels {path} cannot be read ({exc.strerror or exc})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ChannelConfigError(f"alert channels {path} is not a regular file")
        if stat.S_IMODE(info.st_mode) & 0o137:
            raise ChannelConfigError(
                f"alert channels {path} must be mode 0640 or stricter: no group or "
                "other write, and no access by others")
        data = os.read(fd, MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ChannelConfigError(
            f"alert channels {path} cannot be read ({exc.strerror or exc})") from None
    finally:
        os.close(fd)
    if len(data) > MAX_CONFIG_BYTES:
        raise ChannelConfigError(f"alert channels {path} is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise ChannelConfigError(f"alert channels {path} is not UTF-8 text") from None


def parse_url(value: str, *, allow_local_http: bool = False):
    """Return (scheme, host, path) or None for a safe base URL.

    https only, except http to a loopback or private address when the caller
    names that exception (the local signal-cli bridge). Userinfo is refused
    so a URL cannot smuggle credentials past the allowlist.
    """
    try:
        parts = urlsplit(str(value))
        port = parts.port
    except ValueError:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    scheme = parts.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http" and allow_local_http:
        pass
    else:
        return None
    if not parts.hostname:
        return None
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    if port:
        host = f"{host}:{port}"
    if scheme == "http":
        from .. import egress
        if not egress.is_local_host(host):
            return None
    path = parts.path or ""
    if path == "/":
        path = ""
    return scheme, host, path


def _require_str(raw: dict, key: str, channel: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ChannelConfigError(f"channel {channel}: {key} must be a non-empty string")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ChannelConfigError(f"channel {channel}: {key} has a control character")
    return value.strip()


def _secret_path(raw: dict, key: str, channel: str) -> str:
    value = _require_str(raw, key, channel)
    if not value.startswith("/"):
        raise ChannelConfigError(f"channel {channel}: {key} must be an absolute path")
    return value


def _read_url_secret(path: str, key: str) -> tuple[str, str]:
    url = read_secret_file(path, key, MAX_SECRET_BYTES)
    parts = config.webhook_parts(url)
    if not parts:
        raise ChannelConfigError(f"{key} {path} must hold an https webhook URL without userinfo")
    return url, parts[0]


def _parse_base_url(raw: dict, key: str, channel: str, *, allow_local_http: bool = False):
    value = _require_str(raw, key, channel)
    parsed = parse_url(value, allow_local_http=allow_local_http)
    if parsed is None:
        rule = "https, or http to a loopback or private address" if allow_local_http else "https"
        raise ChannelConfigError(f"channel {channel}: {key} must be a URL with {rule}, no userinfo")
    return value, parsed


def _address_list(value, key: str, channel: str) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        items = value
    else:
        raise ChannelConfigError(f"channel {channel}: {key} must be a string or a list of strings")
    cleaned = []
    for item in items:
        text = item.strip()
        if not text or any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise ChannelConfigError(f"channel {channel}: {key} has an invalid entry")
        cleaned.append(text)
    return tuple(cleaned)


def _build_channel(raw: dict) -> Channel:
    if not isinstance(raw, dict):
        raise ChannelConfigError("each channel entry must be a table")
    name = raw.get("name")
    ctype = raw.get("type")
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise ChannelConfigError(f"channel name {name!r} must match {_NAME_RE.pattern}")
    if not isinstance(ctype, str) or ctype not in TYPE_FIELDS:
        raise ChannelConfigError(
            f"channel {name}: unknown type {ctype!r}; known types: {', '.join(sorted(TYPE_FIELDS))}")
    fields = TYPE_FIELDS[ctype]
    allowed = set(COMMON_FIELDS) | set(fields)
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ChannelConfigError(
            f"channel {name}: unknown keys {', '.join(unknown)}. Secrets must be named by "
            "*_file keys, never written in the TOML")
    for key, required in fields.items():
        if required and key not in raw:
            raise ChannelConfigError(f"channel {name}: {ctype} needs {key}")

    min_severity = raw.get("min_severity", "medium")
    if min_severity not in SEVERITY_RANK:
        raise ChannelConfigError(
            f"channel {name}: min_severity must be one of {', '.join(SEVERITIES)}")
    kinds = raw.get("kinds", [])
    if not isinstance(kinds, list) or not all(isinstance(k, str) and k.strip() for k in kinds):
        raise ChannelConfigError(f"channel {name}: kinds must be a list of non-empty strings")
    rate_limit = raw.get("rate_limit", 10)
    if not isinstance(rate_limit, int) or isinstance(rate_limit, bool) or not 1 <= rate_limit <= MAX_RATE_LIMIT:
        raise ChannelConfigError(f"channel {name}: rate_limit must be an integer from 1 to {MAX_RATE_LIMIT}")
    rate_window = raw.get("rate_window", 600)
    if not isinstance(rate_window, int) or isinstance(rate_window, bool) or not 1 <= rate_window <= MAX_RATE_WINDOW:
        raise ChannelConfigError(
            f"channel {name}: rate_window must be an integer from 1 to {MAX_RATE_WINDOW} seconds")

    options: dict = {}
    hosts: list[str] = []
    target = ""

    if ctype in ("slack", "msteams"):
        path = _secret_path(raw, "url_file", name)
        _, host = _read_url_secret(path, f"channel {name}: url_file")
        options["url_file"] = path
        hosts.append(host)
        target = f"https://{host}/..."
    elif ctype == "telegram":
        options["token_file"] = _secret_path(raw, "token_file", name)
        chat = raw.get("chat_id")
        if isinstance(chat, bool) or not isinstance(chat, (int, str)) or not str(chat).strip():
            raise ChannelConfigError(f"channel {name}: chat_id must be a string or integer")
        options["chat_id"] = str(chat).strip()
        hosts.append("api.telegram.org")
        target = "api.telegram.org/bot.../sendMessage"
    elif ctype == "ntfy":
        _, (scheme, host, base) = _parse_base_url(raw, "server", name)
        topic = _require_str(raw, "topic", name)
        if not _TOPIC_RE.match(topic):
            raise ChannelConfigError(f"channel {name}: topic must match {_TOPIC_RE.pattern}")
        options["server"] = f"{scheme}://{host}{base}"
        options["topic"] = topic
        if "token_file" in raw:
            options["token_file"] = _secret_path(raw, "token_file", name)
        hosts.append(host)
        target = f"{scheme}://{host}/{topic}"
    elif ctype == "gotify":
        _, (scheme, host, base) = _parse_base_url(raw, "server", name)
        options["server"] = f"{scheme}://{host}{base}"
        options["app_token_file"] = _secret_path(raw, "app_token_file", name)
        hosts.append(host)
        target = f"{scheme}://{host}/message"
    elif ctype == "pushover":
        options["user_key_file"] = _secret_path(raw, "user_key_file", name)
        options["app_token_file"] = _secret_path(raw, "app_token_file", name)
        hosts.append("api.pushover.net")
        target = "api.pushover.net/1/messages.json"
    elif ctype == "matrix":
        _, (scheme, host, base) = _parse_base_url(raw, "homeserver", name)
        options["homeserver"] = f"{scheme}://{host}{base}"
        options["access_token_file"] = _secret_path(raw, "access_token_file", name)
        room = _require_str(raw, "room_id", name)
        options["room_id"] = room
        hosts.append(host)
        target = f"{scheme}://{host}/... room {room}"
    elif ctype == "signal":
        _, (scheme, host, base) = _parse_base_url(raw, "api_url", name, allow_local_http=True)
        options["api_url"] = f"{scheme}://{host}{base}"
        options["recipients"] = _address_list(raw.get("recipients"), "recipients", name)
        if "number" in raw:
            options["number"] = _require_str(raw, "number", name)
        hosts.append(host)
        target = f"{scheme}://{host}/v2/send"
    elif ctype == "webhook":
        has_url = "url" in raw
        has_url_file = "url_file" in raw
        if has_url == has_url_file:
            raise ChannelConfigError(f"channel {name}: webhook needs exactly one of url or url_file")
        if has_url:
            url = _require_str(raw, "url", name)
            parts = config.webhook_parts(url)
            if not parts:
                raise ChannelConfigError(
                    f"channel {name}: url must be an https URL without userinfo")
            options["url"] = url
            host = parts[0]
        else:
            path = _secret_path(raw, "url_file", name)
            url = read_secret_file(path, f"channel {name}: url_file", MAX_SECRET_BYTES).strip()
            parts = config.webhook_parts(url)
            if not parts:
                raise ChannelConfigError(
                    f"channel {name}: url_file is not an https webhook URL without userinfo")
            options["url_file"] = path
            host = parts[0]
        if "secret_file" in raw:
            options["secret_file"] = _secret_path(raw, "secret_file", name)
        fmt = raw.get("format", "json")
        if not isinstance(fmt, str) or fmt not in WEBHOOK_FORMATS:
            raise ChannelConfigError(
                f"channel {name}: format must be one of {', '.join(WEBHOOK_FORMATS)}")
        if fmt == "template":
            body = raw.get("body")
            if not isinstance(body, str) or not body.strip():
                raise ChannelConfigError(f"channel {name}: format template needs body")
            if any(ord(c) < 32 and c not in "\n\r\t" for c in body):
                raise ChannelConfigError(f"channel {name}: body has a control character")
            body = body.strip()
            err = template_error(body)
            if err:
                raise ChannelConfigError(f"channel {name}: body {err}")
            options["body"] = body
        elif "body" in raw:
            raise ChannelConfigError(f"channel {name}: body needs format template")
        options["format"] = fmt
        hosts.append(host)
        target = f"https://{host}/..."
    elif ctype == "email":
        host = _require_str(raw, "host", name)
        if not _HOST_RE.match(host):
            raise ChannelConfigError(
                f"channel {name}: host must be a hostname or IPv4 address without a port")
        port = raw.get("port")
        if isinstance(port, bool) or port not in (465, 587):
            raise ChannelConfigError(f"channel {name}: email port must be 465 (TLS) or 587 (STARTTLS)")
        sender = _require_str(raw, "from", name)
        if not _EMAIL_RE.match(sender):
            raise ChannelConfigError(f"channel {name}: from must be one email address")
        to = _address_list(raw.get("to"), "to", name)
        for address in to:
            if not _EMAIL_RE.match(address):
                raise ChannelConfigError(f"channel {name}: each to entry must be one email address")
        options.update(host=host, port=port, sender=sender, to=to)
        if "username" in raw:
            options["username"] = _require_str(raw, "username", name)
            if "password_file" not in raw:
                raise ChannelConfigError(f"channel {name}: username needs password_file")
        if "password_file" in raw:
            options["password_file"] = _secret_path(raw, "password_file", name)
            if "username" not in raw:
                raise ChannelConfigError(f"channel {name}: password_file needs username")
        hosts.append(host)
        target = f"smtp {host}:{port} to {len(to)} recipient(s)"

    return Channel(
        name=name,
        type=ctype,
        min_severity=min_severity,
        kinds=tuple(kinds),
        rate_limit=rate_limit,
        rate_window=rate_window,
        options=options,
        hosts=tuple(hosts),
        target=target,
    )


def legacy_channel() -> Channel | None:
    """The PHOTOPHORE_ALERT_WEBHOOK variable as one channel named webhook."""
    webhook = config.ALERT_WEBHOOK
    if not webhook:
        return None
    parts = config.webhook_parts(webhook)
    if not parts:
        return None
    host = parts[0]
    return Channel(
        name="webhook",
        type="legacy",
        options={"url": webhook},
        hosts=(host,),
        target=f"https://{host}/...",
    )


def _read_raw_channels(path: str) -> list:
    text = _read_config_file(path)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ChannelConfigError(f"alert channels {path} is not valid TOML") from None
    unknown = sorted(set(data) - {"channels"})
    if unknown:
        raise ChannelConfigError(f"alert channels {path}: unknown top-level keys {', '.join(unknown)}")
    raw_channels = data.get("channels", [])
    if not isinstance(raw_channels, list):
        raise ChannelConfigError(f"alert channels {path}: channels must be an array of tables")
    return raw_channels


def _load_file_channels(path: str, errors: list[str] | None = None) -> list[Channel]:
    raw_channels = _read_raw_channels(path)
    channels: list[Channel] = []
    seen: set[str] = set()
    for raw in raw_channels:
        try:
            channel = _build_channel(raw)
            if channel.name in seen:
                raise ChannelConfigError(f"alert channels {path}: duplicate channel name {channel.name}")
        except (ChannelConfigError, SecretFileError) as exc:
            if errors is None:
                raise
            errors.append(str(exc)[:300])
            continue
        seen.add(channel.name)
        for host in channel.hosts:
            config.EGRESS_ALLOWLIST.setdefault(
                host, f"alert channel {channel.name} ({channel.type})")
        channels.append(channel)
    return channels


def load_channels(path: str | None = None) -> list[Channel]:
    """Load the channels TOML and register its hosts on the egress allowlist."""
    if path is None:
        path = getattr(config, "ALERT_CHANNELS", "") or os.environ.get(
            "PHOTOPHORE_ALERT_CHANNELS", "").strip()
    if not path:
        return []
    return _load_file_channels(path)


def load_all_channels(path: str | None = None) -> tuple[list[Channel], list[str]]:
    """Legacy webhook channel plus file channels, and any config errors.

    A bad channel entry is reported as text and skipped; the other channels
    still load. Error text never includes a secret value.
    """
    channels: list[Channel] = []
    errors: list[str] = []
    legacy = legacy_channel()
    if legacy is not None:
        for host in legacy.hosts:
            config.EGRESS_ALLOWLIST.setdefault(host, "alert webhook (PHOTOPHORE_ALERT_WEBHOOK)")
        channels.append(legacy)
    if path is None:
        path = getattr(config, "ALERT_CHANNELS", "") or os.environ.get(
            "PHOTOPHORE_ALERT_CHANNELS", "").strip()
    if not path:
        return channels, errors
    try:
        file_channels = _load_file_channels(path, errors)
    except (ChannelConfigError, SecretFileError) as exc:
        errors.append(str(exc)[:300])
        return channels, errors
    for channel in file_channels:
        if any(c.name == channel.name for c in channels):
            errors.append(f"channel {channel.name}: name clashes with PHOTOPHORE_ALERT_WEBHOOK channel")
            continue
        channels.append(channel)
    return channels, errors


def has_channels() -> bool:
    channels, _ = load_all_channels()
    return bool(channels)


def mask_target(channel: Channel) -> str:
    """A display target with no secret path, token or query."""
    return channel.target


def find_channel(name: str) -> Channel | None:
    channels, _ = load_all_channels()
    for channel in channels:
        if channel.name == name:
            return channel
    return None
