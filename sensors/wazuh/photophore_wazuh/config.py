"""Wazuh bridge config: one TOML file. See wazuh.example.toml.

The hub key is read once at load to prove it is there and non-empty. The
value is not kept in this object and never goes into state, the outbox or a
log line.
"""
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_LIST = 100
NAME_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


@dataclass(frozen=True)
class Config:
    sensor_name: str
    hub_url: str
    key_file: Path
    state_dir: Path
    max_outbox: int = 20_000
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
        raise ValueError(f"{field} must be an absolute path")
    return path


def _strings(section: dict, key: str) -> tuple:
    value = section.get(key, [])
    if not isinstance(value, list):
        raise ValueError(f"wazuh.{key} must be a list")
    if any(isinstance(v, bool) or not isinstance(v, (str, int)) for v in value):
        raise ValueError(f"wazuh.{key} must hold strings")
    items = tuple(str(v).strip() for v in value if str(v).strip())
    if len(items) > MAX_LIST:
        raise ValueError(f"wazuh.{key} has more than {MAX_LIST} entries")
    return items


def _int(section: dict, key: str, default: int, low: int, high: int) -> int:
    value = section.get(key, default)
    if isinstance(value, bool):
        raise ValueError(f"wazuh.{key} must be a number")
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"wazuh.{key} must be a number") from None
    if not low <= value <= high:
        raise ValueError(f"wazuh.{key} must be {low} to {high}")
    return value


def _name(value) -> str:
    name = str(value or "").strip()
    if not name or len(name) > 64 or any(ch not in NAME_ALLOWED for ch in name):
        raise ValueError("sensor.name must be 1 to 64 letters, digits, dot, dash or underscore")
    return name


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    sensor = data.get("sensor")
    wazuh = data.get("wazuh", {})
    if not isinstance(sensor, dict):
        raise ValueError("[sensor] is required")
    if not isinstance(wazuh, dict):
        raise ValueError("[wazuh] must be a table")
    for field in ("name", "hub_url", "key_file"):
        if not sensor.get(field):
            raise ValueError(f"sensor.{field} is required")

    hub_url = str(sensor["hub_url"]).rstrip("/")
    parts = urlsplit(hub_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("sensor.hub_url must be an http or https URL")
    if parts.username or parts.password:
        raise ValueError("sensor.hub_url must not carry credentials")
    if parts.query or parts.fragment:
        raise ValueError("sensor.hub_url must not carry a query or fragment")

    key_file = _absolute(sensor["key_file"], "sensor.key_file")
    try:
        with open(key_file, encoding="utf-8") as handle:
            value = handle.read(4096).strip()
    except OSError as exc:
        raise ValueError(f"key_file {key_file} could not be read ({exc.strerror})") from None
    if not value:
        raise ValueError(f"key_file {key_file} is empty")
    del value  # never keep a copy of the key in the config object

    max_outbox = _int(sensor, "max_outbox", 20_000, 1, 200_000)
    min_level = _int(wazuh, "min_level", 7, 0, 16)
    high_level = _int(wazuh, "high_level", 12, 0, 16)
    if high_level < min_level:
        raise ValueError("wazuh.high_level must be at or above min_level")
    refresh_s = _int(wazuh, "refresh_s", 3600, 1, 604_800)
    clear_after_h = _int(wazuh, "clear_after_h", 0, 0, 8760)

    return Config(
        sensor_name=_name(sensor["name"]),
        hub_url=hub_url,
        key_file=key_file,
        state_dir=_absolute(sensor.get("state_dir", "/var/lib/photophore-wazuh"),
                            "sensor.state_dir"),
        max_outbox=max_outbox,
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
