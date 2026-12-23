"""Scanner config: one TOML file. See scanner.example.toml.

The hub key file must be mode 0600 or stricter; read_secret_file enforces that.
This sensor installs on its own with no SDK beside it, so secretfile.py is a
copy of sdk/photophore_sdk/secretfile.py (same repository); keep the two in sync.
"""
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .scope import Scope
from . import tlsclient
from .secretfile import read_secret_file

MAX_KEY_BYTES = 8192

DEFAULT_AI_PORTS = [1234, 3000, 5000, 5001, 7860, 8000, 8080, 8188, 8888, 9090, 9931, 11434]


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    state_dir: Path
    scope: Scope
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    top_ports: int = 1000
    extra_ports: list[int] = field(default_factory=lambda: list(DEFAULT_AI_PORTS))
    max_rate: int = 300
    timing: int = 3
    http_timeout: float = 4.0
    checks_dir: Path = Path(__file__).resolve().parent.parent / "checks"
    nmap: str = "nmap"
    nmap_services: Path = Path("/usr/share/nmap/nmap-services")
    privileged: bool = True
    # Native engine (sensors/scanner/photophore_scanner/native.py). Off by
    # default so an existing install keeps the nmap path until it opts in.
    native: bool = False
    native_timeout: float = 0.5
    native_workers: int = 64
    native_max_hosts: int = 4096
    # Web exposure checks (checks/web.toml). Opt out per target with an IP
    # or IP:PORT in web_opt_out.
    web_checks: bool = True
    web_opt_out: list[str] = field(default_factory=list)
    web_rate_per_host: int = 4
    web_max_requests_per_host: int = 60


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text())
    sensor = data.get("sensor", {})
    scan = data.get("scan", {})
    key = read_secret_file(sensor["key_file"], "sensor.key_file", MAX_KEY_BYTES)
    if not 1 <= int(scan.get("timing", 3)) <= 4:
        raise ValueError("scan.timing must be 1 to 4 (nmap -T); 5 is not allowed")
    if not 10 <= int(scan.get("max_rate", 300)) <= 2000:
        raise ValueError("scan.max_rate must be 10 to 2000 packets per second")
    hub_url = sensor["hub_url"].rstrip("/")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    tlsclient.check_hub_url(hub_url, allow_plaintext)
    ca_file = sensor.get("ca_file")
    if ca_file is not None:
        ca_file = Path(str(ca_file))
        if not ca_file.is_absolute():
            raise ValueError("ca_file must be an absolute path")
    cfg = Config(
        sensor_name=sensor["name"],
        hub_url=hub_url,
        key=key,
        state_dir=Path(sensor.get("state_dir", "/var/lib/photophore-scanner")),
        scope=Scope.from_dict(data.get("scope", {})),
        hub_ca_file=ca_file,
        allow_plaintext=allow_plaintext,
        top_ports=int(scan.get("top_ports", 1000)),
        extra_ports=[int(p) for p in scan.get("extra_ports", DEFAULT_AI_PORTS)],
        max_rate=int(scan.get("max_rate", 300)),
        timing=int(scan.get("timing", 3)),
        http_timeout=float(scan.get("http_timeout", 4.0)),
        privileged=bool(scan.get("privileged", True)),
        native=bool(scan.get("native", False)),
        native_timeout=float(scan.get("native_timeout", 0.5)),
        native_workers=int(scan.get("native_workers", 64)),
        native_max_hosts=int(scan.get("native_max_hosts", 4096)),
        web_checks=bool(scan.get("web_checks", True)),
        web_opt_out=[str(x) for x in scan.get("web_opt_out", [])],
        web_rate_per_host=int(scan.get("web_rate_per_host", 4)),
        web_max_requests_per_host=int(scan.get("web_max_requests_per_host", 60)),
    )
    if not 0.1 <= cfg.native_timeout <= 10:
        raise ValueError("scan.native_timeout must be 0.1 to 10 seconds")
    if not 1 <= cfg.native_workers <= 256:
        raise ValueError("scan.native_workers must be 1 to 256")
    if not 1 <= cfg.native_max_hosts <= 65536:
        raise ValueError("scan.native_max_hosts must be 1 to 65536")
    if not 1 <= cfg.web_rate_per_host <= 4:
        raise ValueError("scan.web_rate_per_host must be 1 to 4 requests per second")
    if not 1 <= cfg.web_max_requests_per_host <= 500:
        raise ValueError("scan.web_max_requests_per_host must be 1 to 500")
    if "checks_dir" in scan:
        cfg.checks_dir = Path(scan["checks_dir"])
    if "nmap" in scan:
        cfg.nmap = scan["nmap"]
    return cfg
