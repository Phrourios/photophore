"""Wazuh bridge config: one TOML file. See wazuh.example.toml.

The hub key is read once at load to prove it is there and non-empty. The
value is not kept in this object and never goes into state, the outbox or a
log line.
"""
import errno
import os
import stat
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

try:
    from photophore_sdk import tlsclient
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import tlsclient

MAX_LIST = 100
NAME_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


class ConfigError(ValueError):
    """The config file is missing a value or holds a bad one."""


@dataclass(frozen=True)
class Config:
    sensor_name: str
    hub_url: str
    key_file: Path
    state_dir: Path
    max_outbox: int = 20_000
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    min_level: int = 7
    high_level: int = 12
    include_groups: tuple = ()
    exclude_groups: tuple = ()
    include_agents: tuple = ()
    exclude_agents: tuple = ()
    include_rules: tuple = ()
    refresh_s: int = 3600
    clear_after_h: int = 0

    @property
    def state_file(self) -> Path:
        return self.state_dir / "wazuh-state.json"

    @property
    def outbox_file(self) -> Path:
        return self.state_dir / "outbox.jsonl"


def _absolute(value, field: str) -> Path:
    path = Path(str(value))
    if not path.is_absolute():
        raise ConfigError(f"{field} must be an absolute path")
    return path


def _strings(section: dict, key: str) -> tuple:
    value = section.get(key, [])
    if not isinstance(value, list):
        raise ConfigError(f"wazuh.{key} must be a list")
    if any(isinstance(v, bool) or not isinstance(v, (str, int)) for v in value):
        raise ConfigError(f"wazuh.{key} must hold strings")
    items = tuple(str(v).strip() for v in value if str(v).strip())
    if len(items) > MAX_LIST:
        raise ConfigError(f"wazuh.{key} has more than {MAX_LIST} entries")
    return items


def _int(section: dict, key: str, default: int, low: int, high: int) -> int:
    value = section.get(key, default)
    if isinstance(value, bool):
        raise ConfigError(f"wazuh.{key} must be a number")
    try:
        value = int(value)
    except (TypeError, ValueError, OverflowError):
        raise ConfigError(f"wazuh.{key} must be a number") from None
    if not low <= value <= high:
        raise ConfigError(f"wazuh.{key} must be {low} to {high}")
    return value


def _read_key(path: Path) -> bytes:
    """Read the key without keeping it.

    The open refuses a symlink and does not block on a FIFO. Only a regular
    file with owner-only mode is accepted; both checks run on the descriptor.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError(f"key_file {path} is a symlink") from None
        raise ConfigError(f"key_file {path} could not be read ({exc.strerror})") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError(f"key_file {path} is not a regular file")
        if info.st_mode & 0o077:
            raise ConfigError(f"key_file {path} must be mode 0600 or stricter")
        chunks, remaining = [], 4097
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise ConfigError(f"key_file {path} could not be read ({exc.strerror})") from None
    finally:
        os.close(fd)


def _name(value) -> str:
    name = str(value or "").strip()
    if not name or len(name) > 64 or any(ch not in NAME_ALLOWED for ch in name):
        raise ConfigError("sensor.name must be 1 to 64 letters, digits, dot, dash or underscore")
    return name


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    sensor = data.get("sensor")
    wazuh = data.get("wazuh", {})
    if not isinstance(sensor, dict):
        raise ConfigError("[sensor] is required")
    if not isinstance(wazuh, dict):
        raise ConfigError("[wazuh] must be a table")
    for field in ("name", "hub_url", "key_file"):
        if not sensor.get(field):
            raise ConfigError(f"sensor.{field} is required")

    hub_url = str(sensor["hub_url"]).rstrip("/")
    parts = urlsplit(hub_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConfigError("sensor.hub_url must be an http or https URL")
    if parts.username or parts.password:
        raise ConfigError("sensor.hub_url must not carry credentials")
    if parts.query or parts.fragment:
        raise ConfigError("sensor.hub_url must not carry a query or fragment")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    try:
        tlsclient.check_hub_url(hub_url, allow_plaintext)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None

    key_file = _absolute(sensor["key_file"], "sensor.key_file")
    raw = _read_key(key_file)
    if len(raw) > 4096:
        raise ConfigError(f"key_file {key_file} is longer than 4096 bytes")
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise ConfigError(f"key_file {key_file} is not UTF-8") from None
    if not value:
        raise ConfigError(f"key_file {key_file} is empty")
    del value  # never keep a copy of the key in the config object

    max_outbox = _int(sensor, "max_outbox", 20_000, 1, 200_000)
    min_level = _int(wazuh, "min_level", 7, 0, 16)
    high_level = _int(wazuh, "high_level", 12, 0, 16)
    if high_level < min_level:
        raise ConfigError("wazuh.high_level must be at or above min_level")
    refresh_s = _int(wazuh, "refresh_s", 3600, 1, 604_800)
    clear_after_h = _int(wazuh, "clear_after_h", 0, 0, 8760)

    return Config(
        sensor_name=_name(sensor["name"]),
        hub_url=hub_url,
        key_file=key_file,
        state_dir=_absolute(sensor.get("state_dir", "/var/lib/photophore-wazuh"),
                            "sensor.state_dir"),
        max_outbox=max_outbox,
        hub_ca_file=_absolute(sensor["ca_file"], "sensor.ca_file") if sensor.get("ca_file") else None,
        allow_plaintext=allow_plaintext,
        min_level=min_level,
        high_level=high_level,
        include_groups=_strings(wazuh, "include_groups"),
        exclude_groups=_strings(wazuh, "exclude_groups"),
        include_agents=_strings(wazuh, "include_agents"),
        exclude_agents=_strings(wazuh, "exclude_agents"),
        include_rules=_strings(wazuh, "include_rules"),
        refresh_s=refresh_s,
        clear_after_h=clear_after_h,
    )
