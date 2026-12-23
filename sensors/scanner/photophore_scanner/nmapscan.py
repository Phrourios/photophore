"""Run nmap in two gentle phases and parse its XML.

Phase 1, discovery: host discovery plus a SYN scan of the top ports and the
AI ports. A SYN scan never completes a connection, so it cannot wake a
socket-activated service.

Phase 2, services: version detection (light) on each host's open ports,
minus its no_probe ports.
"""
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path


# A home device that drops SYNs must not stretch the nightly scan. Two
# retries and a per-host ceiling bound the run; the 2026-12-12 run spent 33
# minutes in this phase without them.
HOST_TIMEOUT = "8m"


@dataclass
class Port:
    port: int
    proto: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    tunnel: str = ""
    confidence: float = 0.0  # native fingerprints only; nmap leaves 0
    basis: str = ""


@dataclass
class Host:
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    ports: dict = field(default_factory=dict)  # port number -> Port
    complete: bool = True  # the scan of this host ended and one port gave an answer


def top_tcp_ports(services_file: Path, n: int) -> list[int]:
    """The n most frequent TCP ports from nmap-services, like --top-ports."""
    rows = []
    for line in services_file.read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or not parts[1].endswith("/tcp"):
            continue
        try:
            rows.append((float(parts[2]), int(parts[1].split("/")[0])))
        except ValueError:
            continue
    rows.sort(key=lambda r: (-r[0], r[1]))
    return [port for _, port in rows[:n]]


def port_spec(ports: list[int]) -> str:
    return ",".join(str(p) for p in sorted(set(ports)))


def port_ranges(ports) -> str:
    """The ports as short ranges, such as "22,80-81". The hub reads it to know
    which ports a run looked at."""
    out: list[list[int]] = []
    for port in sorted(set(ports)):
        if out and out[-1][1] == port - 1:
            out[-1][1] = port
        else:
            out.append([port, port])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def discovery_cmd(cfg, ports: list[int]) -> list[str]:
    cmd = [cfg.nmap, "-n", "-T", str(cfg.timing), "--max-rate", str(cfg.max_rate),
           "--max-retries", "2", "--max-rtt-timeout", "1s", "--host-timeout", HOST_TIMEOUT,
           "-oX", "-"]
    cmd += ["--privileged", "-sS"] if cfg.privileged else ["-sT"]
    cmd += ["-p", port_spec(ports)]
    excludes = cfg.scope.nmap_excludes()
    if excludes:
        cmd += ["--exclude", ",".join(excludes)]
    return cmd + cfg.scope.nmap_targets()


def services_cmd(cfg, ip: str, ports: list[int]) -> list[str]:
    cfg.scope.require(ip)
    cmd = [cfg.nmap, "-n", "-Pn", "-T", str(cfg.timing), "--max-rate", str(cfg.max_rate),
           "--max-retries", "2", "--max-rtt-timeout", "2s", "--host-timeout", HOST_TIMEOUT,
           "-sV", "--version-light", "-oX", "-"]
    cmd += ["--privileged", "-sS"] if cfg.privileged else ["-sT"]
    return cmd + ["-p", port_spec(ports), ip]


def run(cmd: list[str], timeout: int = 3600) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"nmap exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def parse(xml_text: str) -> dict:
    """Return {ip: Host} for hosts that are up, with their open TCP ports."""
    hosts: dict = {}
    root = ET.fromstring(xml_text)
    for h in root.findall("host"):
        status = h.find("status")
        if status is None or status.get("state") != "up":
            continue
        host = None
        for addr in h.findall("address"):
            if addr.get("addrtype") == "ipv4":
                host = Host(ip=addr.get("addr"))
        if host is None:
            continue
        for addr in h.findall("address"):
            if addr.get("addrtype") == "mac":
                host.mac = (addr.get("addr") or "").lower()
                host.vendor = addr.get("vendor") or ""
        hn = h.find("hostnames/hostname")
        if hn is not None:
            host.hostname = hn.get("name") or ""
        for p in h.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open" or p.get("protocol") != "tcp":
                continue
            svc = p.find("service")
            port = Port(port=int(p.get("portid")))
            if svc is not None:
                port.service = svc.get("name") or ""
                port.product = svc.get("product") or ""
                port.version = svc.get("version") or ""
                port.tunnel = svc.get("tunnel") or ""
            host.ports[port.port] = port
        # nmap lists a host that hit --host-timeout without its ports. A sleep
        # proxy or a firewall can also make a host look up while every port is
        # silent. Neither says that a port is closed.
        refused = any(s.get("state") == "closed" for s in h.findall("ports/extraports")) or any(
            s.get("state") == "closed" for s in h.findall("ports/port/state"))
        host.complete = h.get("timedout") != "true" and bool(host.ports or refused)
        hosts[host.ip] = host
    return hosts
