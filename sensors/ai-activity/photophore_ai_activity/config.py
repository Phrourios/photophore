"""AI activity sensor config: one TOML file. See ai-activity.example.toml."""
import re
import socket
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

try:
    from photophore_sdk import tlsclient
    from photophore_sdk.secretfile import read_secret_file
except ImportError:  # running from the repository checkout
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import tlsclient
    from photophore_sdk.secretfile import read_secret_file

MAX_KEY_BYTES = 8192
MAX_SERVICES = 32
ADAPTERS = ("llama-swap",)
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class Service:
    id: str
    kind: str
    port: int
    address: str = "127.0.0.1"
    api_key: str = ""


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    state_dir: Path
    services: tuple[Service, ...]
    host_label: str = ""
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    push_s: int = 15
    health_s: int = 900
    hash_paths: bool = False
    top_n: int = 20
    max_outbox: int = 20_000
    proc_root: Path = Path("/proc")


def _service(raw: dict) -> Service:
    sid, kind = str(raw.get("id", "")), str(raw.get("kind", ""))
    if not _ID_RE.match(sid):
        raise ValueError("service.id: letters, digits, dot, dash and underscore, at most 64")
    if kind not in ADAPTERS:
        raise ValueError(f"service.kind must be one of {', '.join(ADAPTERS)}")
    address = str(raw.get("address", "127.0.0.1"))
    # The sensor runs on the model host. A remote runtime would give request
    # rows with no process evidence behind them.
    if address not in ("127.0.0.1", "::1"):
        raise ValueError("service.address must be 127.0.0.1 or ::1")
    port = int(raw["port"])
    if not 1 <= port <= 65535:
        raise ValueError("service.port must be 1 to 65535")
    key_file = raw.get("api_key_file")
    api_key = read_secret_file(key_file, "service.api_key_file", MAX_KEY_BYTES) if key_file else ""
    return Service(sid, kind, port, address, api_key)


def load(path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    sensor, activity = data.get("sensor", {}), data.get("activity", {})
    services = tuple(_service(s) for s in data.get("service", []))
    if not services:
        raise ValueError("at least one [[service]] is needed")
    if len(services) > MAX_SERVICES or len({s.id for s in services}) != len(services):
        raise ValueError(f"at most {MAX_SERVICES} services, each with its own id")
    hub_url = str(sensor["hub_url"]).rstrip("/")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    tlsclient.check_hub_url(hub_url, allow_plaintext)
    ca_file = sensor.get("ca_file")
    if ca_file and not Path(str(ca_file)).is_absolute():
        raise ValueError("sensor.ca_file must be an absolute path")
    push_s, health_s = int(activity.get("push_s", 15)), int(activity.get("health_s", 900))
    if not 5 <= push_s <= 300 or not 60 <= health_s <= 86400:
        raise ValueError("push_s must be 5 to 300 and health_s 60 to 86400 seconds")
    top_n = int(activity.get("top_n", 20))
    if not 1 <= top_n <= 100:
        raise ValueError("top_n must be 1 to 100")
    return Config(
        sensor_name=sensor["name"], hub_url=hub_url,
        key=read_secret_file(sensor["key_file"], "sensor.key_file", MAX_KEY_BYTES),
        state_dir=Path(sensor.get("state_dir", "/var/lib/photophore-ai-activity")),
        services=services,
        host_label=str(activity.get("host_label") or socket.gethostname())[:253],
        hub_ca_file=Path(str(ca_file)) if ca_file else None,
        allow_plaintext=allow_plaintext, push_s=push_s, health_s=health_s,
        hash_paths=bool(activity.get("hash_paths", False)), top_n=top_n,
        max_outbox=int(sensor.get("max_outbox", 20_000)),
    )
