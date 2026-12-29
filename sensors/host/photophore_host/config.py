"""Host sensor config: one TOML file. See host.example.toml.

The hub key file must be mode 0600 or stricter; read_secret_file enforces that.
This sensor installs on its own with no SDK beside it, so secretfile.py is a
copy of sdk/photophore_sdk/secretfile.py (same repository); keep the two in sync.
"""
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import tlsclient
from .secretfile import read_secret_file

MAX_KEY_BYTES = 8192

# Ports that commonly serve a local AI stack. A listener or UFW allow rule on
# one of these gets the higher severity.
DEFAULT_AI_PORTS = (
    11434,  # Ollama
    1234,   # LM Studio server
    8000,   # OpenAI-style servers
    8080,   # generic web UI
    5000,   # Open WebUI default in some builds
    7860,   # Gradio, often ComfyUI or a notebook
    8188,   # ComfyUI
    8888,   # Jupyter
    9090,   # llama-swap and other proxies
    3000,   # web UIs
)


@dataclass
class Config:
    sensor_name: str
    hub_url: str
    key: str
    state_dir: Path
    hub_ca_file: Path | None = None
    allow_plaintext: bool = False
    interval_s: int = 900
    docker: bool = True
    docker_socket: Path = Path("/var/run/docker.sock")
    ufw: bool = True
    ai_ports: frozenset = field(default_factory=lambda: frozenset(DEFAULT_AI_PORTS))
    max_outbox: int = 20_000
    proc_root: Path = Path("/proc")
    timeout_s: float = 5.0
    # Direct construction leaves the file watch off, so tests and callers opt
    # in. load() turns it on for a real sensor unless the TOML says no.
    agent_watch: bool = False
    agent_homes: tuple = ("/home/*", "/root")
    agent_watch_max: int = 8000
    # More project folders, as globs under a home. The common ones are built in.
    agent_projects: tuple = ()
    # Machine-wide agent settings. None in tests, /etc in load().
    agent_etc: Path | None = None
    agent_units: bool = False
    systemd_root: Path = Path("/")
    # Jobs that start by themselves, and whether their code needs a model.
    automations: bool = False
    # Model directories to walk. Direct construction leaves the walk off, so
    # tests and callers opt in. load() turns it on when model_dirs is set.
    model_watch: bool = False
    model_dirs: tuple = ()
    model_watch_max: int = 500
    model_max_bytes: int = 256 * 1024 ** 3
    # "off", or "fanotify" together with the systemd drop-in.
    agent_writer: str = "off"


def _project_globs(value) -> tuple:
    globs = tuple(str(p) for p in value)
    for item in globs:
        if item.startswith("/") or ".." in item.split("/") or "**" in item or item.count("/") > 5 or not item:
            raise ValueError("agent_projects must be globs under a home, without .. or **, at most 6 levels")
    return globs


def _model_dirs(value) -> tuple:
    dirs = tuple(str(p) for p in value)
    if len(dirs) > 16:
        raise ValueError("model_dirs must have at most 16 directories")
    for item in dirs:
        if not item or "\0" in item or not item.startswith("/"):
            raise ValueError("model_dirs must be absolute paths")
        path = Path(item)
        if ".." in path.parts or len(item) > 512:
            raise ValueError("model_dirs must be plain absolute paths, without ..")
    return dirs


def load(path: str | Path) -> Config:
    data = tomllib.loads(Path(path).read_text())
    sensor, host = data.get("sensor", {}), data.get("host", {})
    key = read_secret_file(sensor["key_file"], "sensor.key_file", MAX_KEY_BYTES)
    interval = int(host.get("interval_s", 900))
    if not 60 <= interval <= 86400:
        raise ValueError("interval_s must be 60 to 86400 seconds")
    socket_path = Path(host.get("docker_socket", "/var/run/docker.sock"))
    if not socket_path.is_absolute():
        raise ValueError("docker_socket must be an absolute path")
    ports = frozenset(int(p) for p in host.get("ai_ports", DEFAULT_AI_PORTS))
    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise ValueError("ai_ports must be port numbers")
    homes = tuple(str(p) for p in host.get("agent_homes", ["/home/*", "/root"]))
    watch_max = int(host.get("agent_watch_max", 8000))
    if not 1 <= watch_max <= 20_000:
        raise ValueError("agent_watch_max must be 1 to 20000")
    model_dirs = _model_dirs(host.get("model_dirs", ()))
    model_watch = bool(host.get("model_watch", bool(model_dirs)))
    model_watch_max = int(host.get("model_watch_max", 500))
    if not 1 <= model_watch_max <= 5000:
        raise ValueError("model_watch_max must be 1 to 5000")
    model_max_bytes = int(host.get("model_max_bytes", 256 * 1024 ** 3))
    if not 1 <= model_max_bytes <= 2 ** 50:
        raise ValueError("model_max_bytes must be 1 byte to 1 PiB")
    writer = str(host.get("agent_writer", "off"))
    if writer not in ("off", "fanotify"):
        raise ValueError('agent_writer must be "off" or "fanotify"')
    hub_url = sensor["hub_url"].rstrip("/")
    allow_plaintext = bool(sensor.get("allow_plaintext", False))
    tlsclient.check_hub_url(hub_url, allow_plaintext)
    ca_file = sensor.get("ca_file")
    if ca_file is not None:
        ca_file = Path(str(ca_file))
        if not ca_file.is_absolute():
            raise ValueError("ca_file must be an absolute path")
    return Config(
        sensor_name=sensor["name"],
        hub_url=hub_url,
        key=key,
        state_dir=Path(sensor.get("state_dir", "/var/lib/photophore-host-sensor")),
        hub_ca_file=ca_file,
        allow_plaintext=allow_plaintext,
        interval_s=interval,
        docker=bool(host.get("docker", True)),
        docker_socket=socket_path,
        ufw=bool(host.get("ufw", True)),
        ai_ports=ports,
        max_outbox=int(host.get("max_outbox", 20_000)),
        proc_root=Path(host.get("proc_root", "/proc")),
        timeout_s=float(host.get("timeout_s", 5.0)),
        agent_watch=bool(host.get("agent_watch", True)),
        agent_homes=homes,
        agent_watch_max=watch_max,
        agent_projects=_project_globs(host.get("agent_projects", ())),
        agent_etc=Path("/etc"),
        agent_units=bool(host.get("agent_units", True)),
        automations=bool(host.get("automations", True)),
        model_watch=model_watch,
        model_dirs=model_dirs,
        model_watch_max=model_watch_max,
        model_max_bytes=model_max_bytes,
        agent_writer=writer,
    )
