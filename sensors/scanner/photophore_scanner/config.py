"""Scanner config: one TOML file. See scanner.example.toml."""
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .scope import Scope

DEFAULT_AI_PORTS = [1234, 3000, 5000, 5001, 7860, 8000, 8080, 8188, 8888, 9090, 11434]


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    state_dir: Path
    scope: Scope
    top_ports: int = 1000
    extra_ports: list[int] = field(default_factory=lambda: list(DEFAULT_AI_PORTS))
    max_rate: int = 300
    timing: int = 3
    http_timeout: float = 4.0
    checks_dir: Path = Path(__file__).resolve().parent.parent / "checks"
    nmap: str = "nmap"
    nmap_services: Path = Path("/usr/share/nmap/nmap-services")
    privileged: bool = True


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text())
    sensor = data.get("sensor", {})
    scan = data.get("scan", {})
    key_file = Path(sensor["key_file"])
    key = key_file.read_text().strip()
    if not key:
        raise ValueError(f"{key_file} is empty")
    if not 1 <= int(scan.get("timing", 3)) <= 4:
        raise ValueError("scan.timing must be 1 to 4 (nmap -T); 5 is not allowed")
    if not 10 <= int(scan.get("max_rate", 300)) <= 2000:
        raise ValueError("scan.max_rate must be 10 to 2000 packets per second")
    cfg = Config(
        sensor_name=sensor["name"],
        hub_url=sensor["hub_url"].rstrip("/"),
        key=key,
        state_dir=Path(sensor.get("state_dir", "/var/lib/photophore-scanner")),
        scope=Scope.from_dict(data.get("scope", {})),
        top_ports=int(scan.get("top_ports", 1000)),
        extra_ports=[int(p) for p in scan.get("extra_ports", DEFAULT_AI_PORTS)],
        max_rate=int(scan.get("max_rate", 300)),
        timing=int(scan.get("timing", 3)),
        http_timeout=float(scan.get("http_timeout", 4.0)),
        privileged=bool(scan.get("privileged", True)),
    )
    if "checks_dir" in scan:
        cfg.checks_dir = Path(scan["checks_dir"])
    if "nmap" in scan:
        cfg.nmap = scan["nmap"]
    return cfg
