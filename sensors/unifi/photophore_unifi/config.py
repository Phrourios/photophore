"""UniFi sensor config: one TOML file. See unifi.example.toml.

The device API key is read from its own file and stays in this process. It is
never written to state, SQLite or a log line. Both secret files must be mode
0600 or stricter; the SDK helper enforces that on every read.
"""
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

try:
    from photophore_sdk import tlsclient
    from photophore_sdk.secretfile import read_secret_file
except ImportError:  # SDK not on the path; use the copy this repo ships
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "sdk"))
    from photophore_sdk import tlsclient
    from photophore_sdk.secretfile import read_secret_file

MAX_KEY_BYTES = 8192


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    api_key: str
    base_url: str
    site: str
    state_dir: Path
    interval_s: int = 900
    verify_tls: bool = True
    ca_file: Path | None = None
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    timeout_s: float = 15.0
    max_outbox: int = 20_000
    top_n: int = 20
    health_file: Path | None = None
    flows_file: Path | None = None
    threats_file: Path | None = None
    port_forwards_file: Path | None = None


def _absolute(value, field: str) -> Path:
    path = Path(str(value))
    if not path.is_absolute():
        raise ValueError(f"{field} must be an absolute path")
    return path


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    sensor, unifi = data.get("sensor", {}), data.get("unifi", {})
    exports = data.get("exports", {})

    key = read_secret_file(sensor["key_file"], "sensor.key_file", MAX_KEY_BYTES)
    api_key_file = unifi.get("api_key_file") or sensor.get("api_key_file")
    if not api_key_file:
        raise ValueError("unifi.api_key_file is required")
    api_key = read_secret_file(api_key_file, "unifi.api_key_file", MAX_KEY_BYTES)

    base_url = str(unifi.get("base_url", "")).rstrip("/")
    parts = urlsplit(base_url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("unifi.base_url must be an http or https URL")
    if parts.username or parts.password:
        raise ValueError("unifi.base_url must not carry credentials")

    interval = int(unifi.get("interval_s", 900))
    if not 60 <= interval <= 86400:
        raise ValueError("interval_s must be 60 to 86400 seconds")
    top_n = int(unifi.get("top_n", 20))
    if not 1 <= top_n <= 100:
        raise ValueError("top_n must be 1 to 100")
    timeout_s = float(unifi.get("timeout_s", 15.0))
    if not 1.0 <= timeout_s <= 120.0:
        raise ValueError("timeout_s must be 1 to 120 seconds")
    ca_file = unifi.get("ca_file")
    hub_url = sensor["hub_url"].rstrip("/")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    tlsclient.check_hub_url(hub_url, allow_plaintext)
    hub_ca_file = sensor.get("ca_file")
    cfg = Config(
        sensor_name=sensor["name"],
        hub_url=hub_url,
        key=key,
        api_key=api_key,
        base_url=base_url,
        site=str(unifi.get("site", "")),
        state_dir=_absolute(sensor.get("state_dir", "/var/lib/photophore-unifi"),
                            "sensor.state_dir"),
        interval_s=interval,
        verify_tls=bool(unifi.get("verify_tls", True)),
        ca_file=_absolute(ca_file, "unifi.ca_file") if ca_file else None,
        hub_ca_file=_absolute(hub_ca_file, "sensor.ca_file") if hub_ca_file else None,
        allow_plaintext=allow_plaintext,
        timeout_s=timeout_s,
        max_outbox=int(sensor.get("max_outbox", 20_000)),
        top_n=top_n,
        health_file=_absolute(exports["health_file"], "exports.health_file") if exports.get("health_file") else None,
        flows_file=_absolute(exports["flows_file"], "exports.flows_file") if exports.get("flows_file") else None,
        threats_file=_absolute(exports["threats_file"], "exports.threats_file") if exports.get("threats_file") else None,
        port_forwards_file=(_absolute(exports["port_forwards_file"], "exports.port_forwards_file")
                            if exports.get("port_forwards_file") else None),
    )
    return cfg
