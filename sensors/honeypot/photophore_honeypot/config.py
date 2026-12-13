"""Honeypot config: one TOML file. See honeypot.example.toml.

The hub key file must be mode 0600 or stricter; read_secret_file enforces that.
This sensor installs on its own with no SDK beside it, so secretfile.py is a
copy of sdk/photophore_sdk/secretfile.py (same repository); keep the two in sync.
"""
import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import tlsclient
from .secretfile import read_secret_file

MAX_KEY_BYTES = 8192

PERSONAS = ("ollama", "lmstudio", "openai")

DEFAULT_MODELS = [
    {"name": "llama3.1:8b", "family": "llama", "parameter_size": "8.0B", "quantization_level": "Q4_K_M", "size": 4920753328},
    {"name": "qwen2.5-coder:7b", "family": "qwen2", "parameter_size": "7.6B", "quantization_level": "Q4_K_M", "size": 4683087332},
    {"name": "mistral:7b", "family": "llama", "parameter_size": "7.2B", "quantization_level": "Q4_0", "size": 4113301824},
    {"name": "nomic-embed-text:latest", "family": "nomic-bert", "parameter_size": "137M", "quantization_level": "F16", "size": 274302450},
]


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    state_dir: Path
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    bind: str = "127.0.0.1"
    ports: dict = field(default_factory=lambda: {11434: "ollama"})
    models: list = field(default_factory=lambda: [dict(m) for m in DEFAULT_MODELS])
    ollama_version: str = "0.12.6"
    decoy_keys: dict = field(default_factory=dict)  # sha256 hex -> label
    known_sources: dict = field(default_factory=dict)  # ip -> label, e.g. your own scanner
    session_window_s: int = 1800
    max_sessions: int = 2000
    max_outbox: int = 50_000
    rate: float = 5.0
    burst: int = 30
    max_body: int = 64 * 1024
    session_raw_cap: int = 256 * 1024
    session_hit_cap: int = 100
    push_interval_s: int = 60


def check_bind(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if ip.is_unspecified:
        raise ValueError(f"{value} binds every interface; give the one address the honeypot answers on")
    return str(ip)


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text())
    sensor, pot = data.get("sensor", {}), data.get("honeypot", {})
    key = read_secret_file(sensor["key_file"], "sensor.key_file", MAX_KEY_BYTES)
    ports = {}
    for port, persona in pot.get("ports", {"11434": "ollama"}).items():
        if persona not in PERSONAS:
            raise ValueError(f"port {port}: persona must be one of {', '.join(PERSONAS)}")
        ports[int(port)] = persona
    decoys = {}
    for item in pot.get("decoy_keys", []):
        digest = item["sha256"].lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("decoy_keys: sha256 must be 64 hex characters")
        decoys[digest] = str(item.get("label", "decoy"))[:40]
    known = {}
    for item in pot.get("known_sources", []):
        known[str(ipaddress.ip_address(item["address"]))] = str(item.get("label", "known"))[:40]
    cfg = Config(
        sensor_name=sensor["name"],
        hub_url=sensor["hub_url"].rstrip("/"),
        key=key,
        state_dir=Path(sensor.get("state_dir", "/var/lib/photophore-honeypot")),
        hub_ca_file=None,
        allow_plaintext=bool(sensor.get("allow_plaintext", False)),
        bind=check_bind(pot.get("bind", "127.0.0.1")),
        ports=ports,
        decoy_keys=decoys,
        known_sources=known,
    )
    tlsclient.check_hub_url(cfg.hub_url, cfg.allow_plaintext)
    ca_file = sensor.get("ca_file")
    if ca_file is not None:
        ca_file = Path(str(ca_file))
        if not ca_file.is_absolute():
            raise ValueError("ca_file must be an absolute path")
        cfg.hub_ca_file = ca_file
    for name in ("ollama_version", "session_window_s", "max_sessions", "max_outbox", "rate", "burst", "max_body",
                 "session_raw_cap", "session_hit_cap", "push_interval_s"):
        if name in pot:
            setattr(cfg, name, type(getattr(cfg, name))(pot[name]))
    if "models" in pot:
        cfg.models = [dict(m) for m in pot["models"]]
    if cfg.max_body > 1024 * 1024:
        raise ValueError("max_body above 1 MiB is not allowed")
    return cfg
